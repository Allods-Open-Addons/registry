import io
import json
import re
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import recheck

import yaml
from cryptography.hazmat.primitives.serialization import load_pem_private_key
import hashlib
import base64
from trust import root_document,chain,ONLINE,CryptoSigner
from tuf.api.exceptions import UnsignedMetadataError,LengthOrHashMismatchError
from PIL import Image

from registry import entries, prepare, publish, request, verify
from source import clean, manifest, resources
from validation import (
    ROOT,
    SCHEMA,
    Draft202012Validator,
    digest,
    inspect,
    parse,
    validate,
    version,
)

EXAMPLE = ROOT / "examples/minimal/addon-manifest.json"


def issue(kind="Integration", value="v1.0.0", author=123):
    first = (
        ("Repository", "example/ExampleAddon")
        if kind == "Integration"
        else ("Addon ID", "exampleaddon")
    )
    field = {"Metadata": "Commit", "Unpublish": "Reason"}.get(kind, "Release tag")
    return dict(
        number=1,
        user={"id": author},
        title=f"[{kind}] example",
        state="open",
        body=f"### {first[0]}\n\n{first[1]}\n\n### {field}\n\n{value}",
    )


def package(tag="v1.0.0", prefix="ExampleAddon/", extra=None):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(
            zipfile.ZipInfo(prefix + "AddonDesc.(UIAddon).xdb"),
            f"<UIAddon><Name>ExampleAddon</Name><userAddonInfo><version>{tag[1:]}</version></userAddonInfo></UIAddon>",
        )
        z.writestr(zipfile.ZipInfo(prefix + "main.lua"), "-- demo " + tag)
        if extra:
            z.writestr(*extra)
    return out.getvalue()


class Fake:
    def __init__(self, repo, ref):
        self.info = dict(id=42, owner=dict(id=123))
        self.commit = "a" * 64
        self.files = {
            "addon-manifest.json": EXAMPLE.read_bytes(),
            "README.md": b"# Example",
        }

    def get(self, p, limit):
        return self.files[p]

    def license(self, m):
        return "Test license"

    def release(self, tag, asset):
        data = package(tag)
        return data, dict(
            tag=tag,
            version=tag[1:],
            asset=asset,
            assetId=321,
            commit=self.commit,
            digest=digest(data),
            url=f"https://github.com/example/ExampleAddon/releases/download/{tag}/{asset}",
        )


class Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "policies").mkdir()
        for name in ["revoked", "operators"]:
            (self.root / f"policies/{name}.json").write_text("[]")

    def run_issue(self, *args):
        return prepare(issue(*args), self.root, Fake)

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
            ("ExampleAddon/MAIN.lua", ""),
            ("Other/extra.txt", ""),
            ("ExampleAddon/test.lua", b"\x1bLJ"),
        ]:
            p.write_bytes(package(extra=entry))
            with self.assertRaises(ValueError):
                inspect(p, m, "v1.0.0")
        m["release"]["asset"] = "ExampleAddon.pak"
        p.write_bytes(package(prefix="Mods/Addons/ExampleAddon/"))
        self.assertEqual(len(inspect(p, m, "v1.0.0")), 2)
        with self.assertRaises(ValueError):
            inspect(p, m, "v1.1.0")

    def test_resources(self):
        src = Fake("", "")
        m = manifest(src)
        m["assets"] = {"images": {"icon": "icon.png"}}
        buf = io.BytesIO()
        Image.new("RGB", (256, 256)).save(buf, format="PNG")
        src.files["icon.png"] = buf.getvalue()
        self.assertIn("icon.png", resources(src, m)["images"])
        text = clean(
            '# Test\n\n<script>test</script>\n\n<b onclick="test()">Demo</b>', "md"
        )
        self.assertIn("<h1>", text)
        self.assertNotIn("script", text)
        self.assertNotIn("onclick", text)

    def test_coverage(self):
        with self.assertRaises(ValueError):
            self.run_issue("Integration", "v1.0.0", 55)
        self.run_issue()
        for args in [
            (),
            ("Update", "v1.1.0", 55),
            ("Update", "v0.1.0"),
            ("Update", "v1.0.0"),
            ("Metadata", "short"),
        ]:
            with self.assertRaises(ValueError):
                self.run_issue(*args)
        self.run_issue("Update", "v1.1.0")
        self.run_issue("Metadata", "a" * 64)
        e = entries(self.root)["exampleaddon"]
        self.assertEqual(e["release"]["version"], "1.1.0")
        self.run_issue("Unpublish", "End of support")
        self.assertFalse(entries(self.root)["exampleaddon"]["enabled"])

    def test_package_recheck(self):
        self.run_issue()
        with (
            patch.object(recheck, "ROOT", self.root),
            patch(
                "recheck.subprocess.check_output",
                return_value=b"addons/exampleaddon/entry.json\0",
            ),
            patch("recheck.read_url", return_value=package()) as download,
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
        self.folder=self.root/"roots"
        self.folder.mkdir()
        self.keys=[CryptoSigner.generate_ed25519() for _ in range(6)]
        self.bootstrap=self.rotate(1,self.keys,self.keys[:2])
        self.pin=hashlib.sha256(self.bootstrap).hexdigest()

    def rotate(self,v,keys,signers):
        md=root_document(v,[k.public_key for k in keys])
        for k in signers:
            md.sign(k,append=True)
        data=md.to_bytes()
        (self.folder/f"{v}.root.json").write_bytes(data)
        self.env={role.upper()+"_KEY":base64.b64encode(load_pem_private_key(k.private_bytes,None).private_bytes_raw()) for role,k in zip(ONLINE,keys[3:])}
        self.env["CURRENT_ROOT_PIN"]=hashlib.sha256(data).hexdigest()
        return data

    def test_publication(self):
        self.setup_keys()
        out=self.root/"dist"
        publish(self.root,out,"a"*64,1,self.pin,self.env)
        self.assertEqual(len(verify(out,self.bootstrap)["addons"]),1)
        with self.assertRaises(ValueError):
            verify(out,self.bootstrap,2)
        with self.assertRaises(ValueError):
            verify(out,self.bootstrap,1,"wrong")
        verify(out,self.bootstrap,1,digest((out/"index.json").read_bytes()))
        (out/"index.json").write_bytes(b"{}")
        with self.assertRaises(LengthOrHashMismatchError):
            verify(out,self.bootstrap)
        r=dict(id="exampleaddon",digest=digest(package()),reason="test")
        (self.root/"policies/revoked.json").write_text(json.dumps([r]))
        other=self.root/"other"
        publish(self.root,other,"f"*40,2,self.pin,self.env)
        self.assertEqual(verify(other,self.bootstrap,1)["addons"],[])

    def test_rotation(self):
        self.setup_keys()
        new=[CryptoSigner.generate_ed25519() for _ in range(6)]
        old=self.env
        for keys in (new[:2],self.keys[:2],self.keys[:1]+new[:2]):
            self.rotate(2,new,keys)
            with self.assertRaises(UnsignedMetadataError):
                chain(self.folder,self.pin)
        self.rotate(2,new,self.keys[:2]+new[:2])
        old["CURRENT_ROOT_PIN"]=self.env["CURRENT_ROOT_PIN"]
        with self.assertRaises(UnsignedMetadataError):
            publish(self.root,self.root/"bad","a"*64,2,self.pin,old)
        out=self.root/"dist"
        publish(self.root,out,"a"*64,2,self.pin,self.env)
        self.assertEqual(verify(out,self.bootstrap)["serial"],2)
        with self.assertRaises(ValueError):
            chain(self.folder,"invalid")

    def test_expiration_and_tampering(self):
        from datetime import datetime, UTC, timedelta
        from tuf.api.exceptions import ExpiredMetadataError
        from tuf.api.metadata import Metadata
        self.setup_keys()
        out=self.root/"dist"
        publish(self.root,out,"a"*64,1,self.pin,self.env)
        resource=next(out.glob("resources-*"))
        resource.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError,"Changed resources"):
            verify(out,self.bootstrap)
        stamp=out/"timestamp.json"
        md=Metadata.from_bytes(stamp.read_bytes())
        md.signed.expires=datetime.now(UTC)-timedelta(days=1)
        md.sign(self.keys[-1])
        stamp.write_bytes(md.to_bytes())
        with self.assertRaises(ExpiredMetadataError):
            verify(out,self.bootstrap)
        md.sign(self.keys[-2])
        stamp.write_bytes(md.to_bytes())
        with self.assertRaises(UnsignedMetadataError):
            verify(out,self.bootstrap)
