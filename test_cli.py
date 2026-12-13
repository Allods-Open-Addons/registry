"""Exercise the public-file handoff without shared private directories."""

import contextlib
import hashlib
import io
import tempfile
import unittest
from pathlib import Path

import aoa
import trust


class Handoff(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name) / "Обмен ключами"
        self.pub = self.base / "public"
        self.roots = self.base / "roots"
        self.devices = {}
        for role in ("root-a", "root-b", "root-c", "online"):
            dest = self.base / role
            dest.mkdir(parents=True)
            self.devices[role] = dest
            self.call("generate", role, "--private-dir", dest, "--public-dir", self.pub)
        self.assertEqual(len(list(self.pub.iterdir())), 6)
        self.history = ["--roots", self.roots]

    def call(self, *argv):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            aoa.run(list(map(str, argv)))
            return out.getvalue()

    def sign(self, role, digest):
        return self.call(
            "sign",
            self.devices[role] / (role + ".key"),
            *self.history,
            "--digest",
            digest,
        )

    def test_from_files_to_rotation(self):
        result = self.call("init", "--public-dir", self.pub, *self.history)
        first = self.roots / "1.root.json"
        digest = hashlib.sha256(
            trust.Metadata.from_bytes(first.read_bytes()).signed_bytes
        ).hexdigest()
        self.assertIn(digest, result)
        with self.assertRaises(ValueError):
            self.sign("root-a", "bad")
        with self.assertRaises(ValueError):
            self.call(
                "sign",
                self.devices["online"] / "targets.key",
                *self.history,
                "--digest",
                digest,
            )
        self.sign("root-a", digest)
        self.assertIn("2 of 2", self.sign("root-b", digest))
        fingerprint = hashlib.sha256(first.read_bytes()).hexdigest()
        self.assertIn(
            "ROOT_PIN=" + fingerprint, self.call("verify", "--bootstrap", *self.history)
        )
        for private in self.base.glob("*/*.key"):
            self.assertNotIn(private.read_bytes(), first.read_bytes())
            self.assertNotIn(private.read_text(), result)
        replacement = self.base / "new keys"
        replacement.mkdir()
        newpub = self.base / "exchange"
        self.call(
            "generate", "root-a", "--private-dir", replacement, "--public-dir", newpub
        )
        self.call(
            "rotate",
            "--replace",
            "root-a",
            "--pin",
            fingerprint,
            "--public-dir",
            newpub,
            *self.history,
        )
        second = self.roots / "2.root.json"
        digest = hashlib.sha256(
            trust.Metadata.from_bytes(second.read_bytes()).signed_bytes
        ).hexdigest()
        self.sign("root-b", digest)
        self.sign("root-c", digest)
        self.assertIn(
            "CURRENT_ROOT_PIN=" + hashlib.sha256(second.read_bytes()).hexdigest(),
            self.call("verify", "--pin", fingerprint, *self.history),
        )
        with self.assertRaises(ValueError):
            self.call("verify", "--bootstrap", *self.history)

    def test_exchange_errors(self):
        dest = self.devices["root-b"]
        with self.assertRaises(ValueError):
            self.call(
                "generate", "root-b", "--private-dir", dest, "--public-dir", self.pub
            )
        other = self.base / "recover"
        self.call("public", "root-b", "--private-dir", dest, "--public-dir", other)
        self.assertEqual(
            (other / "root-b.pub").read_bytes(), (self.pub / "root-b.pub").read_bytes()
        )
        (self.pub / "root-a.pub").write_bytes((self.pub / "root-b.pub").read_bytes())
        with self.assertRaises(ValueError):
            self.call("init", "--public-dir", self.pub, *self.history)
        self.assertFalse(self.roots.exists())
