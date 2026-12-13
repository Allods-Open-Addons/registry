"""Create an Ed25519 key pair or print the public key for a private file."""

import argparse
import base64
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def load_or_create(path, public_only=False):
    path = path.resolve()
    if path.is_relative_to(Path(__file__).resolve().parent):
        raise ValueError("Select a private directory outside the repository.")
    if public_only:
        key = Ed25519PrivateKey.from_private_bytes(
            base64.b64decode(path.read_bytes(), validate=True)
        )
    else:
        key = Ed25519PrivateKey.generate()
        with open(path, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as out:
            out.write(base64.b64encode(key.private_bytes_raw()))
    return base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument(
        "--public-only",
        action="store_true",
        help="Read an existing private key without changing it.",
    )
    args = parser.parse_args()
    print(load_or_create(args.file, args.public_only))


if __name__ == "__main__":
    main()
