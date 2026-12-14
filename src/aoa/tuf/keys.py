"""Key material and public key identifiers."""

import base64
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from securesystemslib.signer import CryptoSigner, SSlibKey

from aoa.paths import ROOT


def load_or_create(path, public_only=False):
    path = path.resolve()
    if path.is_relative_to(ROOT):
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


def signer(encoded):
    return CryptoSigner(
        Ed25519PrivateKey.from_private_bytes(base64.b64decode(encoded, validate=True))
    )


def public_key(value):
    return SSlibKey.from_crypto(
        Ed25519PublicKey.from_public_bytes(base64.b64decode(value, validate=True))
    )
