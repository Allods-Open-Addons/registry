"""Ed25519 key storage. Only online roles use raw Base64 credentials."""

import base64
import json
import os
import re
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from securesystemslib.signer import CryptoSigner, SSlibKey

from aoa.common import CheckError, check

ROLES = ("root", "targets", "snapshot", "timestamp")


def private_path(repo, path):
    path = path.expanduser()
    check(not path.is_symlink(), "Refusing a private key symlink")
    path = path.resolve()
    check(
        not path.is_relative_to(repo.resolve()),
        "Keep private keys outside the registry",
    )
    check(
        not any((parent / ".git").exists() for parent in (path, *path.parents)),
        "Keep private keys outside Git",
    )
    return path


def signer(encoded):
    return CryptoSigner(
        Ed25519PrivateKey.from_private_bytes(base64.b64decode(encoded, validate=True))
    )


def encode(key, password):
    if password is None:
        return base64.b64encode(key.private_bytes_raw())
    check(bool(password), "Empty passphrase")
    return key.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(password)
    )


def decrypt(data, password):
    try:
        key = ser.load_pem_private_key(data, password)
    except TypeError, ValueError:
        raise CheckError("Wrong passphrase or damaged key") from None
    check(isinstance(key, Ed25519PrivateKey), "Expected Ed25519")
    return key


def unlock(path, password, role=None):
    data = path.read_bytes()
    if data.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
        check(role in (None, "root"), "Expected an online credential")
        return CryptoSigner(decrypt(data, password()))
    check(role != "root", "Root keys require encrypted PKCS#8")
    return signer(data)


def create(path, data):
    with open(
        path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)
    ) as stream:
        stream.write(data)


def replace(path, data, original, validate):
    """Check the replacement on disk before swapping a signature or passphrase."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        stream.write(data)
    try:
        validate(tmp.read_bytes())
        check(path.read_bytes() == original, "File changed during approval")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def passwd(path, ask, new_password):
    original = path.read_bytes()
    check(
        original.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"),
        "Only encrypted root keys support passwd",
    )
    old = ask()
    key = decrypt(original, old)
    new = new_password()
    check(old != new, "Choose a different passphrase")
    kid = CryptoSigner(key).public_key.keyid

    def verify(data):
        check(
            CryptoSigner(decrypt(data, new)).public_key.keyid == kid, "Key ID changed"
        )

    replace(path, encode(key, new), original, verify)
    return kid


def read_public(path):
    obj = json.loads(path.read_bytes())
    key = SSlibKey.from_crypto(
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(obj["keyval"]["public"]))
    )
    check(
        path.name == key.keyid + ".pub" and key.to_dict() == obj,
        "Invalid public key or file name",
    )
    return key


def inventory(repo):
    result = {}
    for path in sorted((repo / "keys").glob("*/*.pub")):
        role = path.parent.name
        check(
            role in ROLES and path.resolve().is_relative_to(repo / "keys"),
            "Unexpected key path",
        )
        key = read_public(path)
        check(key.keyid not in result, "A key cannot belong to two roles")
        result[key.keyid] = (role, key)
    return result


def find_id(index, prefix, role):
    check(
        re.fullmatch(r"[a-fA-F0-9]{8,64}", prefix),
        "Supply at least eight hexadecimal digits",
    )
    matches = [k for k in index if k.startswith(prefix.lower())]
    check(len(matches) == 1, "Unknown or ambiguous key ID")
    check(index[matches[0]][0] == role, "Wrong key role")
    return matches[0]


def destination(path, kid, suffix):
    path = path.expanduser()
    result = path / (kid + suffix) if path.is_dir() else path
    check(result.parent.is_dir(), "Output directory does not exist")
    return result


def export(repo, role, key, out=None):
    pub = key.public_key
    folder = repo / "keys" / role
    for r in ROLES:
        if r != role:
            check(
                not (repo / "keys" / r / (pub.keyid + ".pub")).exists(),
                "Key already assigned to another role",
            )
    if out is None:
        check(folder.resolve().is_relative_to(repo), "Unsafe key directory")
        folder.mkdir(exist_ok=True, parents=True)
        out = folder
    path = destination(out, pub.keyid, ".pub")
    data = pub.to_dict()
    if path.exists():
        check(
            json.loads(path.read_bytes()) == data, "Different public key at destination"
        )
    else:
        create(path, json.dumps(data, indent=2, sort_keys=True).encode() + b"\n")
    return {"keyid": pub.keyid, "role": role, "public": str(path)}


def generate(repo, role, out, new_password):
    out = private_path(repo, out)
    secret = Ed25519PrivateKey.generate()
    signed = CryptoSigner(secret)
    kid = signed.public_key.keyid
    private = destination(out, kid, ".key")
    public = repo / "keys" / role / (kid + ".pub")
    check(
        not private.exists()
        and not public.exists()
        and public.resolve().is_relative_to(repo),
        "Invalid or occupied key destination",
    )
    check(
        not public.parent.exists() or public.parent.is_dir(),
        "Invalid public key directory",
    )
    password = new_password() if role == "root" else None
    create(private, encode(secret, password))
    try:
        result = export(repo, role, signed)
    except (ValueError, OSError) as exc:
        raise CheckError(
            f"Private key saved at {private}. Retry public export."
        ) from exc
    return signed.public_key, dict(result, private=str(private))
