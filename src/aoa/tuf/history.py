"""Root history checks for a stateless checkout."""

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from securesystemslib.exceptions import UnverifiedSignatureError
from tuf.api.metadata import Metadata, Root

from aoa.common import CheckError, check

from .metadata import ONLINE, policy, root_document

SCOPE = "Repository history only. Initial root identity not verified."


def unique(items):
    doc = dict(items)
    check(len(doc) == len(items), "Duplicate JSON field")
    return doc


def parse_document(raw, role):
    obj = json.loads(raw, object_pairs_hook=unique)
    check(obj["signed"]["_type"] == role, "Wrong metadata role")
    check(
        type(obj["signed"]["version"]) is int and obj["signed"]["version"] > 0,
        "Invalid metadata version",
    )
    ids = [s["keyid"] for s in obj["signatures"]]
    check(len(ids) == len(set(ids)), "Duplicate signature")
    check(all(re.fullmatch(r"[0-9a-f]{64}", k) for k in ids), "Invalid signer ID")
    md = Metadata.from_bytes(raw)
    check(
        json.loads(md.signed_bytes) == obj["signed"], "Metadata changed during decoding"
    )
    return md


def fingerprint(md):
    return hashlib.sha256(md.signed_bytes).hexdigest()


@dataclass
class Record:
    path: Path
    md: Metadata[Root]
    counts: dict[str, int]

    @property
    def approved(self):
        return min(self.counts.values()) >= 2

    def report(self):
        return dict(
            document=str(self.path),
            version=self.md.signed.version,
            expires=self.md.signed.expires.isoformat(),
            signers=list(self.md.signatures),
            required=2,
            counts=self.counts,
            approved=self.approved,
            content_sha256=fingerprint(self.md),
            scope=SCOPE,
        )


def assess(path, md, previous):
    policy(md, md.signed.version)
    check(
        md.signed.expires <= datetime.now(UTC) + timedelta(days=365),
        "Root validity exceeds 365 days",
    )
    authorities = {"proposed": md}
    if previous:
        authorities["previous"] = previous
    authorized = {
        kid: d.signed.keys[kid]
        for d in authorities.values()
        for kid in d.signed.roles["root"].keyids
    }
    for kid, sig in md.signatures.items():
        check(kid in authorized, "Unauthorized root signature")
        try:
            authorized[kid].verify_signature(sig, md.signed_bytes)
        except UnverifiedSignatureError as exc:
            raise CheckError(f"Invalid signature on {path.name} from {kid}") from exc
    counts = {
        name: len(set(doc.signed.roles["root"].keyids) & md.signatures.keys())
        for name, doc in authorities.items()
    }
    return Record(path, md, counts)


def paths(folder):
    files = list(folder.glob("*.root.json"))
    check(
        all(re.fullmatch(r"[1-9][0-9]*\.root\.json", p.name) for p in files),
        "Invalid root filename",
    )
    return sorted(files, key=lambda p: int(p.name.split(".")[0]))


def history(folder, until=None, *, pending=False):
    files = paths(folder)
    if until is not None:
        check(until in files, "Expected N.root.json in the root history")
        files = files[: files.index(until) + 1]
    result: list[Record] = []
    for v, path in enumerate(files, 1):
        check(path.name == f"{v}.root.json", "Missing predecessor in root history")
        md = parse_document(path.read_bytes(), "root")
        policy(md, v)
        record = assess(path, md, result[-1].md if result else None)
        if not pending or v < len(files):
            check(
                record.approved,
                f"Insufficient signatures on {path.name}: {record.counts}",
            )
        result.append(record)
    if not pending:
        check(result, "Missing root history")
        check(not result[-1].md.signed.is_expired(), "Expired final root")
    return result


def memberships(md):
    return {
        kid: role for role in ("root", *ONLINE) for kid in md.signed.roles[role].keyids
    }


def describe_keys(index, records):
    approved = [r for r in records if r.approved]
    active = memberships(approved[-1].md) if approved else {}
    versions: dict[str, list[int]] = {}
    for r in records:
        for kid, role in memberships(r.md).items():
            check(
                kid in index and index[kid][0] == role,
                "Missing or misfiled public key " + kid,
            )
            if r.approved:
                versions.setdefault(kid, []).append(r.md.signed.version)
    return [
        dict(
            role=role,
            keyid=k,
            state="Active"
            if k in active
            else "Retired"
            if k in versions
            else "Pending",
            versions=versions.get(k, []),
            path=f"keys/{role}/{k}.pub",
        )
        for k, (role, _) in index.items()
    ]


def initialize(index):
    ordered = []
    for role, count in [("root", 3), *((r, 1) for r in ONLINE)]:
        keys = [key for name, key in index.values() if name == role]
        check(len(keys) == count, f"Expected {count} {role} keys")
        ordered.extend(keys)
    return root_document(1, ordered)


def successor(previous, days=365, old=None, new=None):
    check(1 <= days <= 365, "Expiration must be 1 to 365 days")
    keys = [new if k == old else previous.signed.keys[k] for k in memberships(previous)]
    md = root_document(previous.signed.version + 1, keys)
    md.signed.expires = datetime.now(UTC) + timedelta(days=days)
    return md
