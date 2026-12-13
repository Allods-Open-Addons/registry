"""Create an offline signing key outside the checkout."""

import argparse
import base64
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    path = parser.parse_args().file.resolve()
    if path.is_relative_to(Path(__file__).resolve().parent):
        parser.error("Select a private directory outside the repository.")
    key = Ed25519PrivateKey.generate()
    with open(path, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as out:
        out.write(base64.b64encode(key.private_bytes_raw()))
    print(base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii"))


if __name__ == "__main__":
    main()
