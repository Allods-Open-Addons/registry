"""Prepare and verify the three release documents."""

import json
import re
from datetime import UTC, datetime, timedelta

from tuf.api.metadata import (
    Metadata,
    MetaFile,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)

from aoa.common import ID, check, digest

from .history import parse_document

LIMIT = {"targets": 30, "snapshot": 14, "timestamp": 7}


def prepare(role, dist, root, serial=None):
    expiry = min(root.signed.expires, datetime.now(UTC) + timedelta(days=LIMIT[role]))
    if role == "targets":
        raw = (dist / "index.json").read_bytes()
        index = json.loads(raw)
        check(
            type(index["serial"]) is int and index["serial"] == serial and serial > 0,
            "Index serial mismatch",
        )
        targets = Targets(version=serial, expires=expiry)
        targets.targets["index.json"] = TargetFile.from_data(
            "index.json", raw, ["sha256"]
        )
        for entry in index["addons"]:
            check(re.fullmatch(ID, entry["id"]), "Invalid addon ID")
            name = "resources-" + entry["id"] + ".json"
            data = (dist / name).read_bytes()
            check(
                name not in targets.targets and digest(data) == entry["resources"],
                "Duplicate or changed resources",
            )
            targets.targets[name] = TargetFile.from_data(name, data, ["sha256"])
        return Metadata(targets)
    child = "targets" if role == "snapshot" else "snapshot"
    data = (dist / (child + ".json")).read_bytes()
    md = validate(child, data, dist, root)
    version = md.signed.version
    info = MetaFile.from_data(version, data, ["sha256"])
    if role == "snapshot":
        return Metadata(
            Snapshot(version=version, expires=expiry, meta={"targets.json": info})
        )
    return Metadata(Timestamp(version=version, expires=expiry, snapshot_meta=info))


def validate(role, raw, dist, root, *, unsigned=False):
    md = parse_document(raw, role)
    expected = prepare(role, dist, root, md.signed.version)
    check(
        not md.signed.is_expired() and md.signed.expires <= expected.signed.expires,
        "Invalid expiration for " + role,
    )
    expected.signed.expires = md.signed.expires
    check(
        expected.signed_bytes == md.signed_bytes,
        "Changed references or version in " + role,
    )
    if not unsigned or md.signatures:
        check(
            list(md.signatures) == root.signed.roles[role].keyids,
            "Wrong or missing signer for " + role,
        )
        root.signed.verify_delegate(role, md.signed_bytes, md.signatures)
    return md
