"""Allods Open Addons Registry."""

import argparse
import sys

from securesystemslib.exceptions import UnverifiedSignatureError
from tuf.api.exceptions import RepositoryError

from aoa.cli import registry, tuf


def run(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if "--version" in args:
        print("aoa 0.1.0.dev0")
        return
    if args and args[0] == "registry":
        return registry.main(args[1:])
    if "tuf" in args:
        args.remove("tuf")
        return tuf.run(args)
    if args and args[0] == "status":
        return tuf.run(args)
    parser = argparse.ArgumentParser(prog="aoa", description=__doc__)
    parser.add_argument("--version", action="version", version="aoa 0.1.0.dev0")
    groups = parser.add_subparsers()
    groups.add_parser("tuf", help="Manage keys and signed metadata")
    groups.add_parser("registry", help="Check packages and publish catalogs")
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
