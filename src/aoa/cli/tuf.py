"""Run stateless signing operations."""

import hashlib
import json
import os
import secrets
import sys

from aoa.common import CheckError, check
from aoa.paths import ROOT
from aoa.tuf import audit, keys, online
from aoa.tuf import history as h
from aoa.tuf.metadata import save_new

from . import arguments, output


def changes(before, after):
    def fields(md):
        return md.signed.to_dict() if md else {}

    a, b = fields(before), fields(after)
    return {
        k: {"old": a.get(k), "new": b.get(k)}
        for k in sorted(a.keys() | b.keys())
        if a.get(k) != b.get(k) and k != "keys"
    }


def compare(repo, role, files):
    if not files:
        if role == "root":
            files = h.paths(repo / "roots")[-2:]
        else:
            candidates = (repo / "dist").rglob(role + ".json")
            versions = {
                h.parse_document(p.read_bytes(), role).signed.version: p
                for p in candidates
            }
            files = [versions[k] for k in sorted(versions)[-2:]]
    check(len(files) == 2, "Need two local versions. Supply OLD NEW.")
    old, new = [h.parse_document(p.read_bytes(), role) for p in files]
    return dict(old=str(files[0]), new=str(files[1]), changes=changes(old, new))


def key_source(repo, a):
    if a.key:
        return keys.unlock(keys.private_path(repo, a.key), output.password, a.role)
    check(a.key_env.isidentifier(), "Expected an environment variable name")
    value = os.getenv(a.key_env)
    if not value:
        raise OSError("Signer unavailable")
    return keys.signer(value)


def root_action(repo, a):
    path = a.document.absolute()
    check(not path.is_symlink(), "Invalid document path")
    path = path.resolve()
    original = path.read_bytes()
    signing = a.action == "sign"
    records = h.history(path.parent, path, pending=signing)
    current = records[-1]
    check(
        current.md.to_bytes() == h.parse_document(original, "root").to_bytes(),
        "Root changed during review",
    )
    if not signing:
        return dict(current.report(), file_sha256=hashlib.sha256(original).hexdigest())
    check(not current.approved, "Root already approved")
    check(not current.md.signed.is_expired(), "Expired root")
    previous = records[-2].md if len(records) > 1 else None
    signer = key_source(repo, a)
    kid = signer.public_key.keyid
    check(kid not in current.md.signatures, "Duplicate signer")
    check(
        any(
            kid in item.signed.roles["root"].keyids
            for item in (previous, current.md)
            if item
        ),
        "Unauthorized signer",
    )
    output.confirm(
        dict(
            current.report(),
            signer=kid,
            roles={
                name: spec.to_dict() for name, spec in current.md.signed.roles.items()
            },
            changes=changes(previous, current.md),
        )
    )
    current.md.sign(signer, append=True)
    result = h.assess(path, current.md, previous)

    def validate(data):
        record = h.assess(path, h.parse_document(data, "root"), previous)
        check(record.report() == result.report(), "Root write failed")

    keys.replace(path, current.md.to_bytes(), original, validate)
    return dict(
        result.report(),
        next="Verify the signed root"
        if result.approved
        else "Pass this file to another root custodian",
    )


def online_action(repo, a):
    role = a.role
    root = h.history(repo / "roots")[-1].md
    if a.action == "init":
        path = repo / "dist" / (role + ".json")
        md = online.prepare(role, path.parent, root, getattr(a, "serial", None))
        save_new(path, md)
    else:
        path = a.document.absolute()
        check(not path.is_symlink(), "Invalid document path")
        raw = path.read_bytes()
        md = online.validate(role, raw, path.parent, root, unsigned=a.action == "sign")
        if a.action == "sign":
            check(not md.signatures, "Already signed")
            signer = key_source(repo, a)
            check(
                signer.public_key.keyid in root.signed.roles[role].keyids,
                "Unauthorized signer",
            )
            md.sign(signer)
            keys.replace(
                path,
                md.to_bytes(),
                raw,
                lambda data: online.validate(role, data, path.parent, root),
            )
    return dict(
        document=str(path),
        version=md.signed.version,
        expires=md.signed.expires.isoformat(),
        signers=list(md.signatures),
        required=1,
        approved=bool(md.signatures),
        scope=h.SCOPE,
    )


def proposal(repo, a, index, records):
    folder = repo / "roots"
    check(folder.resolve().is_relative_to(repo), "Unsafe root directory")
    extra = {}
    if a.action == "init":
        check(not records, "Root history already exists")
        md = h.initialize(index)
    else:
        check(
            records and records[-1].approved,
            "Need an approved root with no pending successor",
        )
        previous = records[-1].md
        if a.action == "renew":
            md = h.successor(previous, a.expires)
        else:
            old = keys.find_id(index, a.keyid, a.role)
            check(h.memberships(previous).get(old) == a.role, "Inactive key")
            key, extra = keys.generate(repo, a.role, a.out, output.new_password)
            md = h.successor(previous, old=old, new=key)
    folder.mkdir(exist_ok=True)
    path = folder / f"{md.signed.version}.root.json"
    try:
        save_new(path, md)
    except OSError as exc:
        if extra:
            raise CheckError(
                f"Pair saved at {extra['private']} and {extra['public']}. Could not create {path}."
            ) from exc
        raise
    return dict(
        extra,
        document=str(path),
        version=md.signed.version,
        approved=False,
        next=f'aoa tuf root sign "{path}" --key FILE',
    )


def execute(a, repo):
    role, cmd = a.role, a.action
    if a.dry_run:
        return dict(
            dry_run=True,
            operation=cmd,
            inputs={
                k: str(v)
                for k, v in vars(a).items()
                if k
                in (
                    "out",
                    "document",
                    "private",
                    "keyid",
                    "serial",
                    "expires",
                    "remote",
                )
            },
        )
    if cmd in ("status", "audit"):
        return audit.inspect(repo, cmd == "audit", a.remote)
    if cmd == "generate":
        return keys.generate(repo, role, a.out, output.new_password)[1]
    if cmd == "public":
        key = keys.unlock(keys.private_path(repo, a.private), output.password, role)
        return keys.export(repo, role, key, a.out)
    if cmd == "passwd":
        return dict(
            keyid=keys.passwd(
                keys.private_path(repo, a.private), output.password, output.new_password
            )
        )
    if cmd == "diff":
        return compare(repo, role, a.files)
    if cmd in ("sign", "verify") or (cmd == "init" and role != "root"):
        return root_action(repo, a) if role == "root" else online_action(repo, a)
    index = keys.inventory(repo)
    records = h.history(repo / "roots", pending=True)
    all_keys = h.describe_keys(index, records)
    if cmd == "check":
        key = keys.unlock(keys.private_path(repo, a.private), output.password)
        challenge = secrets.token_bytes(32)
        key.public_key.verify_signature(key.sign(challenge), challenge)
        kid = key.public_key.keyid
        return next(
            (row for row in all_keys if row["keyid"] == kid),
            dict(state="Unknown", keyid=kid),
        )
    if cmd == "list":
        return {
            "keys": [row for row in all_keys if role is None or row["role"] == role]
        }
    if cmd == "info":
        kid = keys.find_id(index, a.keyid, role)
        return dict(
            next(row for row in all_keys if row["keyid"] == kid),
            public=index[kid][1].to_dict(),
        )
    return proposal(repo, a, index, records)


def run(argv, repo=ROOT):
    a = arguments.parse(argv)
    try:
        result = execute(a, repo)
        if a.role:
            result.setdefault("role", a.role)
        print(json.dumps(result) if a.json else output.render(result))
    except (Exception, KeyboardInterrupt) as exc:
        code = (
            3 if isinstance(exc, (OSError, EOFError, KeyboardInterrupt, Warning)) else 1
        )
        message = (
            "Input or service unavailable"
            if code == 3
            else "Invalid key, signature or metadata"
        )
        if isinstance(exc, CheckError):
            message = str(exc)
        if isinstance(exc, FileNotFoundError):
            message = "File not found"
        error = {"role": a.role, "operation": a.action, "error": message}
        if hasattr(a, "document"):
            error["document"] = str(a.document)
        print(json.dumps(error) if a.json else output.render(error), file=sys.stderr)
        raise SystemExit(code) from None
