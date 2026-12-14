"""Exercise the public-file handoff without shared private directories."""

import contextlib
import hashlib
import io
import os
import subprocess
import sys
import sysconfig
import tempfile
import unittest
import venv
from pathlib import Path

from tuf.api.metadata import Metadata

from aoa.cli import main as cli
from aoa.paths import ROOT

ENV = ROOT / ".venv"
PYTHON = ENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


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
            cli.run(list(map(str, argv)))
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
            Metadata.from_bytes(first.read_bytes()).signed_bytes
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
            Metadata.from_bytes(second.read_bytes()).signed_bytes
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


class InstalledCLI(unittest.TestCase):
    def test_entry_points_outside_checkout(self):
        executable = Path(sysconfig.get_path("scripts")) / (
            "aoa.exe" if os.name == "nt" else "aoa"
        )
        manifest = ROOT / "examples/minimal/addon-manifest.json"
        with tempfile.TemporaryDirectory() as folder:
            for command in ([sys.executable, "-m", "aoa"], [str(executable)]):
                with self.subTest(command=command):
                    result = subprocess.run(
                        [*command, "registry", "check", str(manifest)],
                        cwd=folder,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("Valid manifest: ExampleAddon", result.stdout)

    def test_subdirectory(self):
        result = subprocess.run(
            [sys.executable, "-m", "aoa", "registry", "audit"],
            cwd=ROOT / "docs",
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("revocations", result.stdout)


class Launcher(unittest.TestCase):
    def test_clean_checkout_instructions(self):
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder) / "aoa.py"
            script.write_bytes((ROOT / "aoa.py").read_bytes())
            result = subprocess.run(
                [sys.executable, "-S", str(script), "status"],
                cwd=folder,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("venv .venv", result.stderr)
            self.assertIn("requirements.txt", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    @unittest.skipUnless(PYTHON.is_file(), "Requires local project environment")
    def test_launch_from_empty_environment(self):
        with tempfile.TemporaryDirectory() as folder:
            outer = Path(folder) / "empty environment"
            venv.create(outer, with_pip=False)
            exe = outer / PYTHON.relative_to(ENV)
            result = subprocess.run(
                [
                    str(exe),
                    str(ROOT / "aoa.py"),
                    "status",
                    "--roots",
                    "empty roots",
                    "--public-dir",
                    "empty exchange",
                ],
                cwd=folder,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("empty exchange", result.stdout)
