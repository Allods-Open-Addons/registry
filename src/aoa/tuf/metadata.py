"""Create and inspect public root metadata."""

from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from securesystemslib.signer import SSlibKey
from tuf.api.metadata import Metadata, Root

from aoa.common import check

ONLINE = ("targets", "snapshot", "timestamp")


def root_document(version, keys):
    check(len(keys) == 6 and len({k.keyid for k in keys}) == 6, "Use six distinct keys")
    r = Root(
        version=version,
        expires=datetime.now(UTC) + timedelta(days=365),
        consistent_snapshot=False,
    )
    for key in keys[:3]:
        r.add_key(key, "root")
    r.roles["root"].threshold = 2
    for role, key in zip(ONLINE, keys[3:], strict=True):
        r.add_key(key, role)
    return Metadata(r)


def policy(md, version):
    r = md.signed
    check(
        isinstance(r, Root) and r.version == version and not r.consistent_snapshot,
        "Invalid root version or layout",
    )
    ids = []
    for role in ("root", *ONLINE):
        spec = r.roles[role]
        check(
            (spec.threshold, len(spec.keyids))
            == ((2, 3) if role == "root" else (1, 1)),
            "Invalid role policy",
        )
        for kid in spec.keyids:
            k = r.keys[kid]
            check(k.keytype == k.scheme == "ed25519", "Use Ed25519")
            value = bytes.fromhex(k.keyval["public"])
            check(
                SSlibKey.from_crypto(Ed25519PublicKey.from_public_bytes(value)).keyid
                == kid,
                "Invalid key ID",
            )
            ids.append(value)
    check(len(set(ids)) == 6, "Duplicate role key")


SLOTS = ("root-a", "root-b", "root-c", *ONLINE)


def slots(md):
    policy(md, md.signed.version)
    keys = [
        md.signed.keys[kid]
        for role in ("root", *ONLINE)
        for kid in md.signed.roles[role].keyids
    ]
    return dict(zip(SLOTS, keys, strict=True))


def save_new(path, md):
    payload = md.to_bytes()
    with path.open("xb") as f:
        f.write(payload)
