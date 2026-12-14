"""Create an Ed25519 key pair or print the public key for a private file."""

import argparse
from pathlib import Path

from aoa.tuf.keys import load_or_create


def main(argv=None):
    parser = argparse.ArgumentParser(prog="aoa keygen", description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument(
        "--public-only",
        action="store_true",
        help="Read an existing private key without changing it.",
    )
    args = parser.parse_args(argv)
    print(load_or_create(args.file, args.public_only))
