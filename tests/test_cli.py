"""Exercise the public-file handoff without shared private directories."""

import json
import os
import subprocess
import sys
import sysconfig
import tempfile
import unittest
import venv
from pathlib import Path

from aoa.paths import ROOT

ENV = ROOT / ".venv"
PYTHON = ENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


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

    def test_root_verification_from_empty_directory(self):
        from securesystemslib.signer import CryptoSigner

        from aoa.tuf.metadata import root_document

        signers = [CryptoSigner.generate_ed25519() for _ in range(6)]
        md = root_document(1, [s.public_key for s in signers])
        executable = Path(sysconfig.get_path("scripts")) / (
            "aoa.exe" if os.name == "nt" else "aoa"
        )
        with tempfile.TemporaryDirectory(prefix="public history ") as folder:
            doc = Path(folder) / "1.root.json"
            for signer, expected in zip(signers[:2], (1, 0), strict=True):
                md.sign(signer, append=True)
                doc.write_bytes(md.to_bytes())
                for entry in ([sys.executable, "-m", "aoa"], [str(executable)]):
                    result = subprocess.run(
                        [*entry, "tuf", "root", "verify", doc.name, "--json"],
                        cwd=folder,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(result.returncode, expected, result.stderr)
                    if expected:
                        self.assertEqual(result.stdout, "")
                        self.assertIn(
                            "Insufficient signatures",
                            json.loads(result.stderr)["error"],
                        )
                    else:
                        self.assertTrue(json.loads(result.stdout)["approved"])
                        self.assertEqual(result.stderr, "")
            self.assertEqual(list(Path(folder).iterdir()), [doc])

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
                ],
                cwd=folder,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Public keys", result.stdout)
