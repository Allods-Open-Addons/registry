"""Check the operator commands with temporary keys only."""

import base64
import contextlib
import hashlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tuf.api.exceptions import UnsignedMetadataError

from aoa.cli import keygen, trust
from aoa.tuf.verification import chain


def invoke(module, *args):
    with (
        patch.object(sys, "argv", [module.__name__, *map(str, args)]),
        contextlib.redirect_stdout(io.StringIO()) as output,
    ):
        module.main()
        return output.getvalue().strip()


class KeyCommands(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.keys = [self.folder / f"{i}.key" for i in range(6)]
        self.public = [invoke(keygen, k) for k in self.keys]
        self.first = self.folder / "1.root.json"
        invoke(trust, "create", 1, self.first, *self.public)
        self.sign(self.first, 0, 1)
        self.pin = hashlib.sha256(self.first.read_bytes()).hexdigest()

    def sign(self, path, *indices):
        for i in indices:
            invoke(trust, "sign", path, self.keys[i])

    def test_public_recovery(self):
        before = self.keys[0].read_bytes()
        self.assertEqual(invoke(keygen, "--public-only", self.keys[0]), self.public[0])
        with self.assertRaises(FileExistsError):
            invoke(keygen, self.keys[0])
        self.assertEqual(self.keys[0].read_bytes(), before)
        self.assertNotIn(before, self.first.read_bytes())
        self.assertNotIn(
            base64.b64decode(before).hex().encode(), self.first.read_bytes()
        )
        self.assertIn("root-a " + self.public[0], invoke(trust, "show", self.first))

    def test_replace_and_renew(self):
        newroot = invoke(keygen, self.folder / "new-root.key")
        targets = invoke(keygen, self.folder / "new-targets.key")
        args = ["rotate", self.folder, self.pin]
        with self.assertRaises(ValueError):
            invoke(trust, *args, "--replace", "root-a", self.public[1])
        invoke(
            trust,
            *args,
            "--replace",
            "root-a",
            newroot,
            "--replace",
            "targets",
            targets,
        )
        second = self.folder / "2.root.json"
        self.sign(second, 1)
        with self.assertRaises(UnsignedMetadataError):
            chain(self.folder, self.pin)
        with self.assertRaises(ValueError):
            self.sign(second, 1)
        self.sign(second, 2)
        invoke(trust, "check", self.folder, self.pin)
        info = invoke(trust, "show", second)
        self.assertIn("root-a " + newroot, info)
        self.assertIn("targets " + targets, info)
        with self.assertRaises(ValueError):
            invoke(trust, *args, "--replace", "root-a", self.public[0])
        invoke(trust, *args, "--renew")
        third = self.folder / "3.root.json"
        self.sign(third, 1, 2)
        latest, _ = chain(self.folder, self.pin)
        self.assertEqual(latest.signed.version, 3)
        self.assertEqual(hashlib.sha256(self.first.read_bytes()).hexdigest(), self.pin)
