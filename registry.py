"""Build a candidate from one issue. Build a catalog from approved candidates."""

import argparse
import base64
import json
import os
import re
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from source import Source, manifest, resources
from validation import (
    ID,
    REPO,
    ROOT,
    SHA,
    check,
    digest,
    inspect,
    parse,
    validate,
    version,
)


def load(file):
    return json.loads(file.read_text("utf8"))


def dump(file, obj):
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(
        (
            json.dumps(
                obj, indent=2, ensure_ascii=False, sort_keys=True, allow_nan=False
            )
            + "\n"
        ).encode()
    )


def utc():
    return datetime.now(UTC).replace(microsecond=0)


def request(issue):
    check(
        not issue.get("pull_request") and issue["state"] == "open", "Use an open issue"
    )
    body = (issue["body"] or "").replace("\r", "").strip()
    kinds = {
        "Integration": ["Repository", "Release tag"],
        "Update": ["Addon ID", "Release tag"],
        "Metadata": ["Addon ID", "Commit"],
        "Unpublish": ["Addon ID", "Reason"],
    }
    for kind, fields in kinds.items():
        if not issue["title"].startswith("[" + kind + "]"):
            continue
        pattern = r"\n+".join("### " + field + r"\n+([^\n]+)" for field in fields)
        values = re.fullmatch(pattern, body)
        check(values, "Invalid issue form")
        name, ref = map(str.strip, values.groups())
        check(
            re.fullmatch(REPO if kind == "Integration" else ID, name),
            "Invalid repository or ID",
        )
        if kind == "Metadata":
            check(re.fullmatch(SHA, ref), "Use the full commit ID")
        elif kind == "Unpublish":
            check(0 < len(ref) <= 240, "Invalid reason")
        else:
            version(ref)
        return kind, name, ref
    raise ValueError("Unknown issue type")


def entries(root):
    result = {}
    owners = {}
    for p in sorted((root / "addons").glob("*/entry.json")):
        e = load(p)
        m = e["manifest"]
        validate(m)
        id = p.parent.name
        check(
            re.fullmatch(ID, id) and id == e["id"] == m["name"].lower(), "ID mismatch"
        )
        r = e["release"]
        version(r["tag"])
        check(
            r["asset"] == m["release"]["asset"]
            and r["version"] == r["tag"].removeprefix("v"),
            "Release mismatch",
        )
        check(
            re.fullmatch(SHA, r["commit"])
            and re.fullmatch(r"sha256:[a-f0-9]{64}", r["digest"]),
            "Invalid release data",
        )
        check(
            re.fullmatch(REPO, e["repository"])
            and r["url"]
            == f"https://github.com/{e['repository']}/releases/download/{r['tag']}/{r['asset']}",
            "Invalid package URL",
        )
        for key in ("resources", "files"):
            check(
                e[key] == digest((p.parent / (key + ".json")).read_bytes()),
                "Snapshot mismatch",
            )
        for folder in [id, *m["configs"]]:
            check(
                owners.setdefault(folder.lower(), id) == id,
                "Name or configuration folder in use",
            )
        check(
            not any(x["repositoryId"] == e["repositoryId"] for x in result.values()),
            "Repository already in use",
        )
        result[id] = e
    return result


def revoked(root):
    rows = load(root / "policies/revoked.json")
    check(isinstance(rows, list), "Invalid revocation list")
    for row in rows:
        check(
            re.fullmatch(ID, row["id"])
            and re.fullmatch(r"sha256:[a-f0-9]{64}", row["digest"])
            and row["reason"],
            "Invalid revocation",
        )
    return rows


def prepare(issue, root=ROOT, factory=Source):
    kind, name, ref = request(issue)
    author = issue["user"]["id"]
    current = entries(root)
    operator = author in load(root / "policies/operators.json")
    old = None
    if kind == "Integration":
        repo = name
    else:
        old = current.get(name)
        check(old and old["enabled"], "Unknown or inactive addon")
        check(operator or author in old["maintainers"], "Not a maintainer")
        repo = old["repository"]
        if kind == "Unpublish":
            old.update(enabled=False, issue=issue["number"], withdrawal=ref)
            dump(root / "addons" / name / "entry.json", old)
            return name
    src = factory(repo, ref)
    info = src.info
    if old:
        check(
            info["id"] == old["repositoryId"] and info["owner"]["id"] == old["ownerId"],
            "Source identity changed",
        )
    else:
        check(
            operator or author == info["owner"]["id"],
            "Ask the repository owner or a registry operator to open the issue",
        )
    m = manifest(src)
    id = m["name"].lower()
    folder = root / "addons" / id
    check(
        (old and m["name"] == old["manifest"]["name"])
        or (not old and id not in current),
        "Name mismatch or duplicate",
    )
    if kind == "Metadata":
        for field in ["name", "release", "configs", "license", "conflicts"]:
            check(
                m.get(field) == old["manifest"].get(field),
                "Use an update for package changes",
            )
        release = old["release"]
        files = load(folder / "files.json")
    else:
        if old:
            check(
                version(ref) > version(old["release"]["tag"]), "Version must increase"
            )
        package, release = src.release(ref, m["release"]["asset"])
        check(digest(package) == release["digest"], "Package mismatch")
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp) / "input"
            tmp.write_bytes(package)
            files = inspect(tmp, m, ref)
    check(
        release["digest"] not in {x["digest"] for x in revoked(root)}, "Revoked package"
    )
    snapshot = resources(src, m)
    if old and kind == "Metadata":
        check(
            snapshot["license"] == load(folder / "resources.json")["license"],
            "License changed",
        )
    before = load(folder / "files.json") if old else {}
    report = {
        k: sum(1 for p in keys if k != "changed" or before[p] != files[p])
        for k, keys in [
            ("added", files.keys() - before.keys()),
            ("removed", before.keys() - files.keys()),
            ("changed", files.keys() & before.keys()),
        ]
    }
    dump(folder / "resources.json", snapshot)
    dump(folder / "files.json", files)
    check(
        (folder / "resources.json").stat().st_size <= 45 * 1024**2,
        "Snapshot exceeds 45 MiB",
    )
    entry = dict(
        id=id,
        enabled=True,
        issue=issue["number"],
        ownerId=info["owner"]["id"],
        repositoryId=info["id"],
        repository=repo,
        maintainers=old["maintainers"] if old else [author],
        manifest=m,
        manifestCommit=src.commit,
        release=release,
        addedAt=old["addedAt"] if old else utc().isoformat(),
        changes=report,
        files=digest((folder / "files.json").read_bytes()),
        resources=digest((folder / "resources.json").read_bytes()),
    )
    dump(folder / "entry.json", entry)
    entries(root)
    return id


def catalog(root, revision, serial):
    check(re.fullmatch(SHA, revision) and serial > 0, "Missing revision or serial")
    denied = revoked(root)
    blocked = {r["digest"] for r in denied}
    visible = [
        e
        for e in entries(root).values()
        if e["enabled"] and e["release"]["digest"] not in blocked
    ]
    now = utc()
    return dict(
        schema=1,
        serial=serial,
        revision=revision,
        created=now.isoformat(),
        expires=(now + timedelta(days=30)).isoformat(),
        revoked=denied,
        addons=visible,
    )


def publish(root, dist, revision, serial, key):
    index = catalog(root, revision, serial)
    dump(dist / "index.json", index)
    for e in index["addons"]:
        data = (root / "addons" / e["id"] / "resources.json").read_bytes()
        (dist / ("resources-" + e["id"] + ".json")).write_bytes(data)
    sig = key.sign((dist / "index.json").read_bytes())
    (dist / "index.sig").write_bytes(sig)


def verify(dist, key, last):
    payload = (dist / "index.json").read_bytes()
    key.verify((dist / "index.sig").read_bytes(), payload)
    index = json.loads(payload)
    check(
        index["schema"] == 1
        and index["serial"] >= last
        and datetime.fromisoformat(index["expires"]) > utc(),
        "Old or expired catalog",
    )
    for e in index["addons"]:
        check(
            re.fullmatch(ID, e["id"])
            and digest((dist / ("resources-" + e["id"] + ".json")).read_bytes()) == e["resources"],
            "Changed resources",
        )
    return index


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="action", required=True)
    p = sub.add_parser("check")
    p.add_argument("manifest", type=Path)
    p.add_argument("--package", type=Path)
    p.add_argument("--tag")
    sub.add_parser("audit")
    sub.add_parser("issue")
    p = sub.add_parser("publish")
    p.add_argument("revision")
    p.add_argument("serial", type=int)
    p = sub.add_parser("verify")
    p.add_argument("public")
    p.add_argument("--last", type=int, default=0)
    args = ap.parse_args()
    if args.action == "check":
        m = parse(args.manifest.read_bytes(), args.manifest.suffix)
        if args.package:
            check(
                args.tag and args.package.name == m["release"]["asset"],
                "Supply the tag and the correct package",
            )
            print(
                len(inspect(args.package, m, args.tag)),
                "files",
                digest(args.package.read_bytes()),
            )
        print("Valid manifest:", m["name"])
    elif args.action == "issue":
        event = load(Path(os.environ["GITHUB_EVENT_PATH"]))
        check(
            event["action"] == "opened"
            and event["sender"]["id"] == event["issue"]["user"]["id"],
            "Invalid event",
        )
        id = prepare(event["issue"])
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8") as f:
            print("addon=" + id, file=f)
    elif args.action == "audit":
        print(len(entries(ROOT)), "entries;", len(revoked(ROOT)), "revocations")
    elif args.action == "publish":
        dist = ROOT / "dist"
        check(not dist.exists(), "Use a new output directory")
        key = Ed25519PrivateKey.from_private_bytes(
            base64.b64decode(os.environ["SIGNING_KEY"], validate=True)
        )
        check(
            base64.b64encode(key.public_key().public_bytes_raw()).decode()
            == os.environ["PUBLIC_KEY"],
            "Signing key mismatch",
        )
        publish(ROOT, dist, args.revision, args.serial, key)
        verify(dist, key.public_key(), args.serial)
    else:
        key = Ed25519PublicKey.from_public_bytes(
            base64.b64decode(args.public, validate=True)
        )
        print("Verified serial:", verify(ROOT / "dist", key, args.last)["serial"])


if __name__ == "__main__":
    main()
