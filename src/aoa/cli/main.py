"""Allods Open Addons Registry."""

import argparse
import sys

from securesystemslib.exceptions import UnverifiedSignatureError
from tuf.api.exceptions import RepositoryError

from aoa.cli import keygen, registry, trust, tuf


def run(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    actions = {
        "tuf": tuf.run,
        "registry": registry.main,
        "keygen": keygen.main,
        "trust": trust.main,
    }
    if args and args[0] in actions:
        return actions[args[0]](args[1:])
    # Preserve the original top-level signing commands for existing scripts.
    if args and args[0] in (
        "status",
        "generate",
        "public",
        "init",
        "sign",
        "verify",
        "rotate",
    ):
        return tuf.run(args)
    parser = argparse.ArgumentParser(prog="aoa", description=__doc__)
    groups = parser.add_subparsers()
    groups.add_parser("tuf", help="Prepare, sign and verify roots")
    groups.add_parser(
        "registry", help="Check packages, process issues and publish catalogs"
    )
    groups.add_parser("keygen", help="Generate or inspect an offline key")
    groups.add_parser("trust", help="Use low-level root operations")
    if args:
        parser.parse_args(args)
    parser.print_help()


def main():
    try:
        run()
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RepositoryError,
        UnverifiedSignatureError,
        EOFError,
    ) as exc:
        raise SystemExit(f"Error: {exc}") from None
