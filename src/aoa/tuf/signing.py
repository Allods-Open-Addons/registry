"""Sign a root or a catalog with the authorized keys."""

import hashlib
import os
import tempfile
from datetime import UTC, datetime, timedelta

from tuf.api.metadata import (
    Metadata,
    MetaFile,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)

from aoa.common import check

from .keys import signer
from .metadata import policy
from .verification import chain


def sign_release(folder, dist, serial, pin, secrets):
    root, paths = chain(folder, pin)
    check(
        hashlib.sha256(paths[-1].read_bytes()).hexdigest()
        == secrets["CURRENT_ROOT_PIN"],
        "Unexpected current root",
    )
    for p in paths:
        (dist / p.name).write_bytes(p.read_bytes())
    now = datetime.now(UTC)

    def write(role, obj):
        md = Metadata(obj)
        md.sign(signer(secrets[role.upper() + "_KEY"]))
        root.signed.verify_delegate(role, md.signed_bytes, md.signatures)
        data = md.to_bytes()
        (dist / (role + ".json")).write_bytes(data)
        return MetaFile.from_data(serial, data, ["sha256"])

    def exp(days):
        return min(root.signed.expires, now + timedelta(days=days))

    targets = Targets(version=serial, expires=exp(30))
    for p in [dist / "index.json", *dist.glob("resources-*.json")]:
        targets.targets[p.name] = TargetFile.from_data(
            p.name, p.read_bytes(), ["sha256"]
        )
    info = write("targets", targets)
    snapshot = write(
        "snapshot",
        Snapshot(version=serial, expires=exp(14), meta={"targets.json": info}),
    )
    write(
        "timestamp", Timestamp(version=serial, expires=exp(7), snapshot_meta=snapshot)
    )


def sign_file(file, private, expected=None):
    md = Metadata.from_file(str(file))
    check(isinstance(md.signed, Root), "Only sign root documents")
    policy(md, md.signed.version)
    check(not md.signed.is_expired(), "Expired root")
    if expected is not None:
        check(
            hashlib.sha256(md.signed_bytes).hexdigest() == expected,
            "Signed content changed",
        )
    key = signer(private.read_bytes())
    check(
        key.public_key.keyid not in md.signatures,
        "Key already signed this document",
    )
    md.sign(key, append=True)
    with tempfile.NamedTemporaryFile(dir=file.parent, delete=False) as tmp:
        tmp.write(md.to_bytes())
    os.replace(tmp.name, file)
