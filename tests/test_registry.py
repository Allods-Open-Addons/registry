import base64
import hashlib
import io
import json
import re
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from jsonschema import Draft202012Validator
from PIL import Image
from securesystemslib.signer import CryptoSigner
from tuf.api.exceptions import LengthOrHashMismatchError, UnsignedMetadataError

from aoa.common import digest, version
from aoa.github import Source
from aoa.manifest import SCHEMA, manifest, parse, validate
from aoa.packages import inspect
from aoa.paths import ROOT
from aoa.registry import recheck
from aoa.registry.catalog import addon_id, catalog, entries
from aoa.registry.integration import WrongForm, prepare, request
from aoa.registry.links import release_notes, resolve, reviewed_resources
from aoa.registry.publication import publish, verify
from aoa.resources import clean, resources
from aoa.statistics import collect, total
from aoa.tuf.metadata import ONLINE, root_document
from aoa.tuf.verification import chain
from tests.fixtures.addon import EXAMPLE, Fake, issue, package


class Tests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("aoa.registry.links.Source", Fake))
        self.enterContext(
            patch(
                "aoa.registry.links.api",
                return_value=dict(
                    tag_name="v1.0.0", body="# Release\n\n<script>test</script>"
                ),
            )
        )
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "policies").mkdir()
        for name in ["revoked", "operators"]:
            (self.root / f"policies/{name}.json").write_text("[]")

    def run_issue(self, *args):
        return prepare(issue(*args), self.root, Fake)

    @patch("aoa.github.api")
    @patch.object(Source, "get", return_value=b"license text")
    def test_gpl_license(self, get, api):
        src = Source.__new__(Source)
        src.prefix, src.commit = "repos/example/addon/", "a" * 40
        m = json.loads(EXAMPLE.read_bytes())
        for major in (2, 3):
            only = f"GPL-{major}.0-only"
            later = f"GPL-{major}.0-or-later"
            legacy = f"GPL-{major}.0"
            for declared, detected in (
                (only, only),
                (later, later),
                (later, only),
                (only, legacy),
                (later, legacy),
            ):
                m["license"] = dict(id=declared, file="LICENSE")
                validate(m)
                api.return_value = dict(path="LICENSE", license=dict(spdx_id=detected))
                self.assertEqual(src.license(m), "license text")
                self.assertEqual(m["license"]["id"], declared)
                get.assert_called_with("LICENSE", 512 * 1024)
            for declared, detected, path in (
                (later, only, "COPYING"),
                (later, legacy, "COPYING"),
                (later, f"GPL-{5 - major}.0", "LICENSE"),
                ("MIT", legacy, "LICENSE"),
                (later, f"GPL-{5 - major}.0-only", "LICENSE"),
                (later, "NOASSERTION", "LICENSE"),
                (only, later, "LICENSE"),
            ):
                m["license"]["id"] = declared
                api.return_value = dict(path=path, license=dict(spdx_id=detected))
                with self.assertRaisesRegex(ValueError, "GitHub license mismatch"):
                    src.license(m)

    @patch("aoa.statistics.api")
    def test_download_lifecycle(self, api):
        self.run_issue()
        key = addon_id(42)
        entry = entries(self.root)[key]
        asset = dict(
            id=321, name=entry["release"]["asset"], state="uploaded", download_count=17
        )
        release = dict(
            tag_name="v1.0.0",
            draft=False,
            assets=[asset, dict(asset, id=7, name="extra.txt")],
        )
        api.return_value = [
            release,
            dict(release, draft=True, assets=[dict(asset, id=55)]),
        ]
        initial = collect(self.root, {}, incremental=True)
        self.assertEqual(initial["addons"], {key: 17})
        api.reset_mock()
        self.assertEqual(
            collect(self.root, initial, incremental=True)["addons"], {key: 17}
        )
        api.assert_not_called()
        self.run_issue("Update", "v1.1.0")
        api.return_value = [
            dict(release, assets=[dict(asset, id=44)]),
            dict(release, tag_name="v1.1.0", assets=[dict(asset, download_count=3)]),
        ]
        updated = collect(self.root, initial, incremental=True)
        self.assertEqual(updated["addons"], {key: 20})
        api.return_value[1]["assets"][0]["download_count"] = 4
        self.assertEqual(
            collect(self.root, updated, incremental=False)["addons"], {key: 21}
        )
        self.run_issue("Unpublish", "End of support")
        self.assertEqual(collect(self.root, updated, incremental=True)["addons"], {})

    @patch("aoa.statistics.api")
    def test_download_pagination_and_failure(self, api):
        self.run_issue()
        key = addon_id(42)
        entry = entries(self.root)[key]
        asset = dict(
            id=321, name=entry["release"]["asset"], state="uploaded", download_count=5
        )
        release = dict(tag_name="v1.0.0", draft=False, assets=[asset])
        first = [release] + [dict(release, assets=[]) for _ in range(99)]
        second = [
            release,
            dict(
                release,
                tag_name="v0.1.0",
                assets=[dict(asset, id=5, name="Earlier.zip", download_count=7)],
            ),
        ]
        api.side_effect = [first, second]
        self.assertEqual(total(entry, [dict(version="0.1.0", asset="Earlier.zip")]), 12)
        self.assertTrue(api.call_args.args[0].endswith("&page=2"))
        api.side_effect = [first, OSError("offline")]
        previous = {"addons": {key: 99}}
        data = collect(self.root, previous, incremental=False)
        self.assertEqual(data["addons"], {key: 99})
        self.assertEqual(data["versions"], {})
        api.side_effect = [[]]
        self.assertEqual(collect(self.root, {}, incremental=True)["addons"], {})

    def test_catalog_excludes_old_downloads(self):
        self.run_issue()
        path = self.root / "addons" / addon_id(42) / "entry.json"
        entry = json.loads(path.read_bytes())
        entry["release"]["downloads"] = 123
        path.write_text(json.dumps(entry))
        self.assertNotIn(
            "downloads", catalog(self.root, "a" * 64, 1)["addons"][0]["release"]
        )

    def test_schema(self):
        Draft202012Validator.check_schema(SCHEMA)
        validate(SCHEMA["examples"][0])
        self.assertEqual(
            (ROOT / "schemas/1.0.0/addon-manifest.schema.json").read_bytes(),
            (ROOT / "schemas/latest/addon-manifest.schema.json").read_bytes(),
        )

        def walk(node):
            self.assertTrue(node["description"] and node["examples"])
            for n in node.get("properties", {}).values():
                walk(n)
            if "items" in node:
                walk(node["items"])

        walk(SCHEMA)
        for p in (ROOT / "examples").glob("*/*"):
            parse(p.read_bytes(), p.suffix)

    def test_forms(self):
        for f in (ROOT / ".github/ISSUE_TEMPLATE").glob("*.yml"):
            if f.name == "config.yml":
                continue
            form = yaml.safe_load(f.read_text("utf8"))
            data = issue()
            data.update(
                title=form["title"],
                body="\r\n\r\n".join(
                    "### "
                    + x["attributes"]["label"]
                    + "\r\n\r\n"
                    + x["attributes"]["placeholder"]
                    for x in form["body"]
                ),
            )
            self.assertIn(request(data)[0], form["title"])

    def test_invalid(self):
        for raw in [b"a: one\na: two", b"a: &a x", b"a: !!str x", b"a: *a", b"{}"]:
            with self.assertRaises((ValueError, yaml.YAMLError)):
                parse(raw, ".yaml")
        with self.assertRaises(ValueError):
            parse(b'{"a":1,"a":2}', ".json")
        for field, v in [
            ("foo", 1),
            ("name", "CON"),
            ("configs", ["../temp"]),
            ("tags", [{"ru": "a"}, {"ru": "a", "eng": "b"}]),
            ("replacement", "Other"),
            ("license", {"id": "Proprietary", "file": "LICENSE"}),
        ]:
            m = json.loads(EXAMPLE.read_bytes())
            m[field] = v
            with self.assertRaises(ValueError):
                validate(m)
        src = Fake("", "")
        src.files["addon-manifest.yml"] = b""
        with self.assertRaises(ValueError):
            manifest(src)
        self.assertLess(version("v1.0.0-beta.2"), version("1.0.0-beta.10"))
        self.assertLess(version("1.0.0-beta"), version("1.0.0"))

    def test_archives(self):
        m = json.loads(EXAMPLE.read_bytes())
        p = self.root / "package"
        for entry in [
            ("../bad.txt", ""),
            ("ExampleAddon/AUX.txt", ""),
            ("ExampleAddon/app.exe", ""),
            ("ExampleAddon/Sounds/project.fev", ""),
            ("ExampleAddon/Sounds/bank.fsb", ""),
            ("ExampleAddon/Sounds/sample.ogg", ""),
            ("ExampleAddon/Sounds/project.bev", b"MZ"),
            ("ExampleAddon/Sounds/bank.bsb", b"PK\x03\x04"),
            ("ExampleAddon/MAIN.lua", ""),
            ("Other/extra.txt", ""),
            ("ExampleAddon/test.lua", b"\x1bLJ"),
        ]:
            p.write_bytes(package(extra=entry))
            with self.assertRaises(ValueError):
                inspect(p, m, "v1.0.0")
        m["release"]["asset"] = "ExampleAddon.pak"
        for raw in (None, EXAMPLE.read_bytes()):
            p.write_bytes(
                package(prefix="Mods/Addons/ExampleAddon/", manifest_data=raw)
            )
            with self.assertRaises(ValueError):
                inspect(p, m, "v1.0.0")
        data = json.dumps(m).encode()
        p.write_bytes(package(prefix="Mods/Addons/ExampleAddon/", manifest_data=data))
        self.assertEqual(len(inspect(p, m, "v1.0.0")), 3)
        with self.assertRaises(ValueError):
            inspect(p, m, "v1.0.0", source=("addon-manifest.json", data + b" "))
        with self.assertRaises(ValueError):
            inspect(p, m, "v1.1.0")

    def test_sound_resources(self):
        sounds = {
            "Sounds/Alerts.bev": b"\x00events",
            "Sounds/Bells.bsb": b"\xff\x00bells",
            "Sounds/Voices.BSB": b"\xff\x00voices",
        }
        for ext, prefix in [
            ("zip", "ExampleAddon/"),
            ("pak", "Mods/Addons/ExampleAddon/"),
        ]:
            with self.subTest(ext=ext):
                m = json.loads(EXAMPLE.read_bytes())
                m["release"]["asset"] = f"ExampleAddon.{ext}"
                p = self.root / m["release"]["asset"]
                p.write_bytes(
                    package(prefix=prefix, manifest_data=json.dumps(m).encode())
                )
                with zipfile.ZipFile(p, "a") as archive:
                    for path, data in sounds.items():
                        archive.writestr(prefix + path, data)
                hashes = inspect(p, m, "v1.0.0")
                for path, data in sounds.items():
                    self.assertEqual(hashes[path], digest(data))

    def test_resources(self):
        src = Fake("", "")
        m = manifest(src)
        m["assets"] = {"images": {"icon": "icon.png"}}
        buf = io.BytesIO()
        Image.new("RGB", (256, 256)).save(buf, format="PNG")
        src.files["icon.png"] = buf.getvalue()
        self.assertIn("icon.png", resources(src, m)["images"])
        refs, _ = reviewed_resources(src, m)
        self.assertEqual(refs["images"], {"icon.png": digest(buf.getvalue())})
        text = clean(
            '# Test\n\n<script>test</script>\n\n<b onclick="test()">Demo</b>', "md"
        )
        self.assertIn("<h1>", text)
        self.assertNotIn("script", text)
        self.assertNotIn("onclick", text)

    def test_coverage(self):
        with self.assertRaisesRegex(WrongForm, "Integration"):
            self.run_issue("Update")
        self.run_issue("Integration", "v1.0.0", 55)
        with self.assertRaisesRegex(WrongForm, "Update"):
            self.run_issue("Integration", "v1.1.0", 123)
        for args in [
            ("Update", "v0.1.0"),
            ("Update", "v1.0.0"),
            ("Metadata", "short"),
        ]:
            with self.assertRaises(ValueError):
                self.run_issue(*args)
        self.run_issue("Update", "v1.1.0")
        self.run_issue("Metadata", "a" * 64)
        e = entries(self.root)[addon_id(42)]
        self.assertEqual(e["release"]["version"], "1.1.0")
        self.run_issue("Unpublish", "End of support")
        self.assertFalse(entries(self.root)[addon_id(42)]["enabled"])

    def test_only_references_stored_and_notes_sanitized_on_publish(self):
        self.run_issue()
        entry = entries(self.root)[addon_id(42)]
        self.assertNotIn("notes", entry["release"])
        self.assertEqual(set(entry["manifest"]), {"path", "digest"})
        refs = json.loads(
            (self.root / "addons" / entry["id"] / "resources.json").read_bytes()
        )
        self.assertEqual(refs["docs"], {"README.md": digest(b"# Example")})
        self.assertNotIn("fileHashes", refs)

        notes = release_notes(entry)
        bad = Fake("example/ExampleAddon", "v1.0.0")
        with patch("aoa.registry.links.Source", return_value=bad):
            bad.files["README.md"] = b"changed"
            with self.assertRaisesRegex(ValueError, "Resource mismatch"):
                resolve(entry, refs)
            bad.files["addon-manifest.json"] += b" "
            with self.assertRaisesRegex(ValueError, "Manifest mismatch"):
                resolve(entry, refs)
        self.assertIn("<h1>Release</h1>", notes)
        self.assertNotIn("script", notes)

    def test_changed_release_notes_block_signing(self):
        self.run_issue()
        with (
            patch(
                "aoa.registry.links.api",
                return_value=dict(tag_name="v1.0.0", body="edited"),
            ),
            patch("aoa.registry.publication.sign_release") as sign,
        ):
            with self.assertRaisesRegex(ValueError, "Release notes mismatch"):
                publish(self.root, self.root / "dist", "a" * 40, 1, "", {})
            sign.assert_not_called()

    def test_history(self):
        self.run_issue()
        folder = self.root / "addons" / addon_id(42)

        def snapshot():
            return dict(
                json.loads((folder / "resources.json").read_bytes()),
                fileHashes=json.loads((folder / "files.json").read_bytes()),
            )

        original = snapshot()
        prior = entries(self.root)[addon_id(42)]
        self.run_issue("Update", "v1.1.0")
        self.run_issue("Metadata", "a" * 64)
        history = snapshot()["history"]
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["version"], "1.0.0")
        self.assertEqual(history[0]["fileHashes"], original["fileHashes"])
        self.assertEqual(history[0]["digest"], prior["release"]["digest"])
        self.assertNotEqual(snapshot()["fileHashes"], original["fileHashes"])
        with (
            patch.object(recheck, "ROOT", self.root),
            patch.object(recheck, "previous_snapshot", return_value=(None, {})),
            patch(
                "aoa.registry.recheck.subprocess.check_output",
                return_value=f"addons/{addon_id(42)}/entry.json\0".encode(),
            ),
            self.assertRaisesRegex(ValueError, "Unapproved release history"),
        ):
            recheck.recheck("a" * 64)

    def test_package_recheck(self):
        self.run_issue()
        with (
            patch.object(recheck, "ROOT", self.root),
            patch.object(recheck, "previous_snapshot", return_value=(None, {})),
            patch(
                "aoa.registry.recheck.subprocess.check_output",
                return_value=f"addons/{addon_id(42)}/entry.json\0".encode(),
            ),
            patch("aoa.registry.recheck.read_url", return_value=package()) as download,
        ):
            recheck.recheck("a" * 64)
            download.return_value = package(extra=("ExampleAddon/change.txt", "change"))
            with self.assertRaisesRegex(ValueError, "Asset changed"):
                recheck.recheck("a" * 64)

    def test_local_links(self):
        for doc in [
            ROOT / "README.md",
            ROOT / "SECURITY.md",
            *(ROOT / "docs").glob("*.md"),
        ]:
            for link in re.findall(r"\]\(([^)]+)\)", doc.read_text("utf8")):
                if link.startswith("https://"):
                    continue
                name, _, anchor = link.partition("#")
                target = doc.parent / name if name else doc
                self.assertTrue(target.is_file(), link)
                if anchor:
                    titles = re.findall(r"^#+ (.+)$", target.read_text("utf8"), re.M)
                    self.assertIn(anchor, [s.lower().replace(" ", "-") for s in titles])

    def setup_keys(self):
        self.run_issue()
        self.folder = self.root / "roots"
        self.folder.mkdir()
        self.keys = [CryptoSigner.generate_ed25519() for _ in range(6)]
        self.bootstrap = self.rotate(1, self.keys, self.keys[:2])
        self.pin = hashlib.sha256(self.bootstrap).hexdigest()

    def rotate(self, v, keys, signers):
        md = root_document(v, [k.public_key for k in keys])
        for k in signers:
            md.sign(k, append=True)
        data = md.to_bytes()
        (self.folder / f"{v}.root.json").write_bytes(data)
        self.env: dict[str, str] = {}
        for role, k in zip(ONLINE, keys[3:], strict=True):
            private = load_pem_private_key(k.private_bytes, None)
            if not isinstance(private, Ed25519PrivateKey):
                raise TypeError("Expected Ed25519 test key")
            self.env[role.upper() + "_KEY"] = base64.b64encode(
                private.private_bytes_raw()
            ).decode("ascii")
        self.env["CURRENT_ROOT_PIN"] = hashlib.sha256(data).hexdigest()
        return data

    def test_publication(self):
        self.setup_keys()
        out = self.root / "dist"
        publish(self.root, out, "a" * 64, 1, self.pin, self.env)
        [published] = verify(out, self.bootstrap)["addons"]
        self.assertEqual(published["manifest"], json.loads(EXAMPLE.read_bytes()))
        self.assertIn("<h1>Release</h1>", published["release"]["notes"])
        self.assertNotIn("notesDigest", published["release"])
        snapshot = json.loads((out / f"resources-{published['id']}.json").read_bytes())
        self.assertIn("<h1>Example</h1>", snapshot["docs"]["README.md"])
        self.assertIn("main.lua", snapshot["fileHashes"])
        with self.assertRaises(ValueError):
            verify(out, self.bootstrap, 2)
        with self.assertRaises(ValueError):
            verify(out, self.bootstrap, 1, "wrong")
        verify(out, self.bootstrap, 1, digest((out / "index.json").read_bytes()))
        (out / "index.json").write_bytes(b"{}")
        with self.assertRaises(LengthOrHashMismatchError):
            verify(out, self.bootstrap)
        r = dict(id=addon_id(42), digest=digest(package()), reason="test")
        (self.root / "policies/revoked.json").write_text(json.dumps([r]))
        other = self.root / "other"
        publish(self.root, other, "f" * 40, 2, self.pin, self.env)
        self.assertEqual(verify(other, self.bootstrap, 1)["addons"], [])

    def test_rotation(self):
        self.setup_keys()
        new = [CryptoSigner.generate_ed25519() for _ in range(6)]
        old = self.env
        for keys in (new[:2], self.keys[:2], self.keys[:1] + new[:2]):
            self.rotate(2, new, keys)
            with self.assertRaises(UnsignedMetadataError):
                chain(self.folder, self.pin)
        self.rotate(2, new, self.keys[:2] + new[:2])
        old["CURRENT_ROOT_PIN"] = self.env["CURRENT_ROOT_PIN"]
        with self.assertRaises(UnsignedMetadataError):
            publish(self.root, self.root / "bad", "a" * 64, 2, self.pin, old)
        out = self.root / "dist"
        publish(self.root, out, "a" * 64, 2, self.pin, self.env)
        self.assertEqual(verify(out, self.bootstrap)["serial"], 2)
        with self.assertRaises(ValueError):
            chain(self.folder, "invalid")

    def test_expiration_and_tampering(self):
        from datetime import UTC, datetime, timedelta

        from tuf.api.exceptions import ExpiredMetadataError
        from tuf.api.metadata import Metadata

        self.setup_keys()
        out = self.root / "dist"
        publish(self.root, out, "a" * 64, 1, self.pin, self.env)
        resource = next(out.glob("resources-*"))
        resource.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "Changed resources"):
            verify(out, self.bootstrap)
        stamp = out / "timestamp.json"
        md = Metadata.from_bytes(stamp.read_bytes())
        md.signed.expires = datetime.now(UTC) - timedelta(days=1)
        md.sign(self.keys[-1])
        stamp.write_bytes(md.to_bytes())
        with self.assertRaises(ExpiredMetadataError):
            verify(out, self.bootstrap)
        md.sign(self.keys[-2])
        stamp.write_bytes(md.to_bytes())
        with self.assertRaises(UnsignedMetadataError):
            verify(out, self.bootstrap)

    def test_names_and_conflicts(self):
        self.run_issue()

        class Other(Fake):
            def __init__(self, repo, ref):
                super().__init__(repo, ref)
                self.info["id"] = 43
                m = json.loads(EXAMPLE.read_bytes())
                self.files["addon-manifest.json"] = json.dumps(m).encode()

        data = issue()
        data["body"] = data["body"].replace(
            "example/ExampleAddon", "other/ExampleAddon"
        )
        prepare(data, self.root, Other)
        items = {e["id"]: e for e in catalog(self.root, "a" * 64, 1)["addons"]}
        a, b = addon_id(42), addon_id(43)
        self.assertNotEqual(a, b)
        self.assertEqual(items[b]["incompatible"], [a])
        self.assertEqual(items[a]["incompatible"], [b])

    def test_shared_config_does_not_block_installation(self):
        class First(Fake):
            def __init__(self, repo, ref):
                super().__init__(repo, ref)
                self.files["addon-manifest.json"] = json.dumps(
                    dict(json.loads(EXAMPLE.read_bytes()), configs=["shared"])
                ).encode()

        prepare(issue(), self.root, First)
        data = issue()
        data["body"] = data["body"].replace("example/ExampleAddon", "other/Second")

        class Other(Fake):
            def __init__(self, repo, ref):
                super().__init__(repo, ref)
                self.info["id"] = 44
                m = json.loads(EXAMPLE.read_bytes())
                m["name"] = "Second"
                m["configs"] = ["Shared"]
                self.files["addon-manifest.json"] = json.dumps(m).encode()

        with patch(
            "aoa.registry.integration.inspect", return_value={"main.lua": "mock"}
        ):
            prepare(data, self.root, Other)
        entries_by_id = {
            item["id"]: item for item in catalog(self.root, "b" * 64, 1)["addons"]
        }
        self.assertEqual(entries_by_id[addon_id(42)]["incompatible"], [])

    def test_package_install_paths(self):
        def item(key, name, asset):
            return dict(
                id=key,
                enabled=True,
                installName=name,
                release=dict(digest="example", asset=asset),
            )

        rows = {
            "a": item("a", "Alpha", "Shared.pak"),
            "b": item("b", "Beta", "shared.pak"),
            "c": item("c", "alpha", "common.zip"),
            "d": item("d", "Delta", "common.zip"),
        }
        with patch("aoa.registry.catalog.entries", return_value=rows):
            index = catalog(self.root, "c" * 64, 1)
        self.assertEqual(
            {e["id"]: e["incompatible"] for e in index["addons"]},
            {"a": ["b", "c"], "b": ["a"], "c": ["a"], "d": []},
        )
