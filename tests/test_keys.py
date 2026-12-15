"""Exercise the CLI with independent temporary storage and no live credentials."""

import hashlib
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from aoa.cli import tuf
from aoa.common import CheckError
from aoa.registry.publication import publish, verify
from aoa.tuf import audit, history, keys
from aoa.tuf.metadata import root_document


class Signing(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="registry trial ")
        self.addCleanup(tmp.cleanup)
        self.storage = Path(tmp.name).resolve()
        self.repo = self.storage / "public checkout"
        self.repo.mkdir()
        self.pw = "temporary test phrase"
        self.enterContext(patch("getpass.getpass", return_value=self.pw))
        self.enterContext(patch("builtins.input", return_value="yes"))
        self.root = self.repo / "roots/1.root.json"
        self.second = self.root.with_name("2.root.json")

    def call(self, *args, code=0):
        out, err = StringIO(), StringIO()
        status = 0
        with redirect_stdout(out), redirect_stderr(err):
            try:
                tuf.run(["--json", *map(str, args)], self.repo)
            except SystemExit as exc:
                status = int(exc.code or 0)
        log = out.getvalue() + err.getvalue()
        self.assertNotIn(self.pw, log)
        self.assertNotIn("BEGIN ENCRYPTED", log)
        for p in self.storage.glob("*.key"):
            if p.stat().st_size == 44:
                self.assertNotIn(p.read_text(), log)
        self.assertEqual(status, code, log)
        if not code:
            return json.loads(out.getvalue())
        self.assertFalse(out.getvalue())
        self.assertTrue(err.getvalue())

    def generate(self, role="root"):
        return self.call(role, "generate", "--out", self.storage)

    def initial(self):
        self.pairs = [
            self.generate(r) for r in ("root", "root", "root", *keys.ROLES[1:])
        ]
        self.call("root", "init")

    def sign(self, i, path=None, code=0):
        return self.call(
            "root",
            "sign",
            path or self.root,
            "--key",
            self.pairs[i]["private"],
            code=code,
        )

    def approved(self):
        self.initial()
        self.sign(0)
        self.sign(1)

    def test_storage(self):
        self.call("root", "generate", "--out", self.repo / "bad.key", code=1)
        self.call("root", "generate", "--out", self.storage, "--dry-run", "--no-color")
        self.assertFalse(any(self.repo.iterdir()))
        self.assertFalse(list(self.storage.glob("*.key")))
        pair = self.generate()
        private = Path(pair["private"])
        public = Path(pair["public"])
        self.assertEqual(public, self.repo / "keys/root" / (pair["keyid"] + ".pub"))
        self.assertTrue(
            private.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
        )
        self.call("root", "generate", "--out", private, code=1)
        public.unlink()
        self.assertEqual(self.call("check", private)["state"], "Unknown")
        for _ in range(2):
            self.assertEqual(
                self.call("root", "public", private)["keyid"], pair["keyid"]
            )
        self.assertEqual(
            self.call("root", "info", pair["keyid"][:8])["state"], "Pending"
        )
        self.call("targets", "info", pair["keyid"], code=1)
        self.call("root", "info", "aa", code=1)
        with self.assertRaises(ValueError):
            keys.find_id({"a" * 64: None, "a" * 63 + "b": None}, "aaaaaaaa", "root")
        self.call("root", "init", code=1)
        self.call("root", "sign", self.root, "--key-env", "BAD", code=2)
        self.call("root", "verify", self.root, code=3)
        public.rename(public.with_name("e" * 64 + ".pub"))
        self.call("list", code=1)

    def test_passphrase(self):
        with patch("getpass.getpass", side_effect=["one", "two"]):
            self.call("root", "generate", "--out", self.storage, code=1)
        pair = self.generate()
        path = Path(pair["private"])
        data = path.read_bytes()
        with patch("getpass.getpass", return_value="wrong"):
            self.call("root", "passwd", path, code=1)
        for fail in (True, False):
            with patch("getpass.getpass", side_effect=[self.pw, "new", "new"]):
                if fail:
                    with patch("os.replace", side_effect=OSError):
                        self.call("root", "passwd", path, code=3)
                    self.assertEqual(path.read_bytes(), data)
                else:
                    self.assertEqual(
                        self.call("root", "passwd", path)["keyid"], pair["keyid"]
                    )
        self.call("check", path, code=1)
        with patch("getpass.getpass", return_value="new"):
            self.assertEqual(self.call("check", path)["keyid"], pair["keyid"])

    def test_approval(self):
        self.initial()
        self.call("root", "init", code=1)
        raw = self.root.read_bytes()
        with patch("builtins.input", return_value="no"):
            self.sign(0, code=1)
        self.assertEqual(self.root.read_bytes(), raw)

        def edit():
            self.root.write_bytes(raw + b" ")
            return "yes"

        with patch("builtins.input", side_effect=edit):
            self.sign(0, code=1)
        self.assertEqual(self.root.read_bytes(), raw + b" ")
        first = self.sign(0)
        self.assertFalse(first["approved"])
        self.sign(0, code=1)
        self.call("root", "verify", self.root, code=1)
        self.assertTrue(self.sign(1)["approved"])
        self.sign(2, code=1)
        self.repo = self.storage / "empty checkout"
        verified = self.call("root", "verify", self.root)
        self.assertEqual(verified["signers"][:1], first["signers"])
        obj = json.loads(self.root.read_bytes())
        obj["signed"]["expires"] = "2025-01-01T00:00:00Z"
        self.root.write_text(json.dumps(obj))
        self.call("root", "verify", self.root, code=1)

    def test_rotation(self):
        self.approved()
        Path(self.pairs[0]["private"]).unlink()
        old = self.pairs[0]["keyid"]
        args = ("root", "rotate", old[:12], "--out", self.storage)
        new = self.call(*args)
        self.call(*args, code=1)
        self.assertEqual(self.call("root", "info", old)["state"], "Active")
        self.assertEqual(self.call("check", new["private"])["state"], "Pending")
        self.assertIn("roles", self.call("root", "diff")["changes"])
        self.sign(1, self.second)
        self.sign(2, self.second)
        self.assertEqual(self.call("root", "info", old)["state"], "Retired")
        self.assertEqual(self.call("check", new["private"])["state"], "Active")
        self.call("root", "renew", "--expires", "90d")
        self.call("root", "verify", self.second)
        self.root.unlink()
        self.call("root", "verify", self.second, code=1)

    def test_two_thresholds(self):
        self.approved()
        self.pairs.extend(self.generate() for _ in range(3))
        public = [
            keys.read_public(Path(self.pairs[i]["public"])) for i in (6, 7, 8, 3, 4, 5)
        ]
        self.second.write_bytes(root_document(2, public).to_bytes())
        for i in (6, 7, 0):
            self.assertFalse(self.sign(i, self.second)["approved"])
            self.call("root", "verify", self.second, code=1)
        self.assertEqual(
            self.sign(1, self.second)["counts"], {"previous": 2, "proposed": 2}
        )

    def test_expired(self):
        self.initial()
        md = history.parse_document(self.root.read_bytes(), "root")
        md.signed.expires = datetime.now(UTC) - timedelta(days=1)
        for i in (0, 1):
            md.sign(
                keys.unlock(Path(self.pairs[i]["private"]), lambda: self.pw.encode()),
                append=True,
            )
        self.root.write_bytes(md.to_bytes())
        self.call("root", "verify", self.root, code=1)
        self.call("root", "renew")
        self.sign(0, self.second)
        self.sign(1, self.second)
        self.call("root", "verify", self.second)

    def test_release(self):
        self.approved()
        dist = self.repo / "dist"
        dist.mkdir()
        (dist / self.root.name).write_bytes(self.root.read_bytes())
        now = datetime.now(UTC).replace(microsecond=0)
        index = dict(
            schema=1,
            serial=8,
            created=now.isoformat(),
            expires=(now + timedelta(days=1)).isoformat(),
            addons=[],
            revoked=[],
        )
        (dist / "index.json").write_text(json.dumps(index))
        self.call("targets", "init", "--serial", "7", code=1)
        self.call("targets", "init", "--serial", "8")
        self.call("snapshot", "init", code=1)
        self.call(
            "targets",
            "sign",
            dist / "targets.json",
            "--key",
            self.pairs[4]["private"],
            code=1,
        )
        for i, role in enumerate(keys.ROLES[1:], 3):
            doc = dist / (role + ".json")
            if i > 3:
                self.call(role, "init")
            private = Path(self.pairs[i]["private"])
            if i == 4:
                with patch("os.getenv", return_value=private.read_text()):
                    self.call(role, "sign", doc, "--key-env", "AOA_TEST")
            else:
                self.call(role, "sign", doc, "--key", private)
            self.assertTrue(self.call(role, "verify", doc)["approved"])
        subprocess.run(["git", "init", "-q"], cwd=self.repo, check=True)
        subprocess.run(
            ["git", "-c", "core.autocrlf=false", "add", "keys", "roots"],
            cwd=self.repo,
            check=True,
        )
        self.assertTrue(self.call("audit")["verified"])
        files = list(dist.iterdir())
        release = dict(
            id=12, assets=[dict(id=i, name=p.name) for i, p in enumerate(files)]
        )

        def download(url, *args, **kwargs):
            return files[int(url.split("/")[-1])].read_bytes()

        with (
            patch.object(audit.github, "api", return_value=release),
            patch.object(audit.github, "read_url", side_effect=download),
        ):
            self.assertTrue(self.call("audit", "--remote")["verified"])
            self.assertIn("github.com", self.call("status", "--remote")["source"])
        (dist / "index.json").write_text(json.dumps(index) + " ")
        self.call("timestamp", "verify", dist / "timestamp.json", code=1)
        self.call("audit", code=1)
        (dist / "index.json").unlink()
        self.call("audit", code=1)
        (self.repo / "leak.txt").write_bytes(private.read_bytes())
        subprocess.run(["git", "add", "leak.txt"], cwd=self.repo, check=True)
        (self.repo / "leak.txt").write_bytes(b"")
        with self.assertRaises(ValueError):
            audit.scan(self.repo)

    def test_git_scan(self):
        from aoa.paths import ROOT

        if (ROOT / ".git").exists():
            audit.scan(ROOT)

    def test_online_rotation_and_wrong_signer(self):
        self.approved()
        old = self.pairs[3]["keyid"]
        self.call("targets", "rotate", old, "--out", self.storage)
        self.pairs.append(self.generate())
        self.sign(6, self.second, code=1)
        self.sign(1, self.second)
        self.sign(2, self.second)
        self.assertEqual(self.call("targets", "info", old)["state"], "Retired")
        self.call("targets", "rotate", old, "--out", self.storage, code=1)

    def test_duplicate_signature_and_gap(self):
        self.approved()
        obj = json.loads(self.root.read_bytes())
        obj["signatures"].append(obj["signatures"][0])
        self.second.write_text(json.dumps(obj))
        self.call("root", "verify", self.root)
        self.call("root", "verify", self.second, code=1)
        self.second.rename(self.root.with_name("3.root.json"))
        self.call("root", "verify", self.root.with_name("3.root.json"), code=1)

    def test_first_catalog_and_online_rotations(self):
        self.approved()
        policy = self.repo / "policies/revoked.json"
        policy.parent.mkdir()
        policy.write_text("[]")
        pin = hashlib.sha256(self.root.read_bytes()).hexdigest()
        roles = keys.ROLES[1:]
        env = {
            role.upper() + "_KEY": Path(self.pairs[i]["private"]).read_text()
            for i, role in enumerate(roles, 3)
        }
        env["CURRENT_ROOT_PIN"] = pin

        def release(serial):
            dist = self.repo / f"catalog-{serial}"
            publish(self.repo, dist, "a" * 64, serial, pin, env)
            result = verify(dist, self.root.read_bytes(), serial - 1)
            self.assertEqual(result["addons"], [])
            self.assertEqual(result["serial"], serial)

        release(1)
        for version, role in enumerate(roles, 2):
            old = self.pairs[version + 1]["keyid"]
            replacement = self.call(role, "rotate", old, "--out", self.storage)
            doc = Path(replacement["document"])
            self.sign(0, doc)
            self.sign(1, doc)
            report = self.call("root", "verify", doc)
            self.assertEqual(report["version"], version)
            self.assertEqual(self.call(role, "info", old)["state"], "Retired")
            env[role.upper() + "_KEY"] = Path(replacement["private"]).read_text()
            with self.assertRaisesRegex(CheckError, "Unexpected current root"):
                publish(
                    self.repo,
                    self.repo / f"stale-{version}",
                    "a" * 64,
                    version,
                    pin,
                    env,
                )
            env["CURRENT_ROOT_PIN"] = report["file_sha256"]
            with self.assertRaisesRegex(CheckError, "Bootstrap pin mismatch"):
                publish(
                    self.repo,
                    self.repo / f"wrong-{version}",
                    "a" * 64,
                    version,
                    env["CURRENT_ROOT_PIN"],
                    env,
                )
            release(version)
