"""Command line for registry operators."""

import argparse
import re
from pathlib import Path

from aoa.tuf.keys import ROLES


def duration(value):
    if not re.fullmatch(r"[1-9]\d{0,2}d", value) or int(value[:-1]) > 365:
        raise argparse.ArgumentTypeError("Use 1d to 365d")
    return int(value[:-1])


def parse(argv):
    flags = argparse.ArgumentParser(add_help=False)
    for name, desc in [
        ("json", "Write JSON"),
        ("no-color", "Use plain text"),
        ("dry-run", "Show the operation without running it"),
    ]:
        flags.add_argument("--" + name, action="store_true", help=desc)
    options, argv = flags.parse_known_args(argv)
    parser = argparse.ArgumentParser(
        prog="aoa tuf",
        parents=[flags],
        description="Manage public keys and signed metadata in this checkout.",
    )
    groups = parser.add_subparsers(dest="role", required=True)
    for cmd in ("status", "audit"):
        groups.add_parser(
            cmd,
            help="Show next steps"
            if cmd == "status"
            else "Verify keys, history and release",
        ).add_argument(
            "--remote", action="store_true", help="Read the latest GitHub release"
        )
    groups.add_parser("list", help="List all public keys")
    groups.add_parser("check", help="Test a private key locally").add_argument(
        "private", type=Path
    )
    for role in ROLES:
        subs = groups.add_parser(
            role, help="Manage " + role + " keys and metadata"
        ).add_subparsers(dest="action", required=True)

        def command(name, help_text, group=subs):
            return group.add_parser(
                name, help=help_text, description=help_text, allow_abbrev=False
            )

        command("generate", "Create a key pair").add_argument(
            "--out",
            type=Path,
            required=True,
            help="Private file or existing directory outside Git",
        )
        public = command("public", "Export a public key")
        public.add_argument("private", type=Path)
        public.add_argument("--out", type=Path)
        command("list", "List public keys")
        command("info", "Show a public key and its history").add_argument("keyid")
        rotate = command("rotate", "Replace one active key and prepare a new root")
        rotate.add_argument("keyid")
        rotate.add_argument("--out", required=True, type=Path)
        init = command("init", "Prepare unsigned metadata")
        if role == "targets":
            init.add_argument("--serial", type=int, required=True)
        if role == "root":
            command("renew", "Prepare a new root with the same keys").add_argument(
                "--expires", type=duration, default=365
            )
            command("passwd", "Change the root passphrase").add_argument(
                "private", type=Path
            )
        sign = command("sign", "Sign the specified document")
        sign.add_argument("document", type=Path)
        sources = sign.add_mutually_exclusive_group(required=True)
        sources.add_argument("--key", type=Path)
        if role != "root":
            sources.add_argument("--key-env", help="Environment variable name")
        command("verify", "Verify signatures, expiration and references").add_argument(
            "document", type=Path
        )
        diff = command("diff", "Compare two local documents")
        diff.add_argument("files", type=Path, nargs="*")
    a = parser.parse_args(argv, namespace=options)
    if a.role not in ROLES:
        a.action, a.role = a.role, None
    if a.action == "diff" and len(a.files) not in (0, 2):
        parser.error("diff requires OLD NEW or no files")
    return a
