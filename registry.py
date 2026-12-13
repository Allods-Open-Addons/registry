"""Build a candidate from one issue. Build a catalog from approved candidates."""

import argparse
import json
import os
import re
import tempfile
from uuid import NAMESPACE_URL, uuid5
from datetime import UTC, datetime, timedelta
from pathlib import Path

from trust import authenticated_index, sign_release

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
    for kind in ("Integration", "Update", "Metadata", "Unpublish"):
        if not issue["title"].startswith("[" + kind + "]"):
            continue
        if kind == "Unpublish":
            match = re.fullmatch(
                r"### Repository URL\n+https://github\.com/("
                + REPO
                + r")/?\n+### Reason\n+([^\n]{1,240})",
                body,
            )
        else:
            label, path = (
                ("Commit", "commit")
                if kind == "Metadata"
                else ("Release", "releases/tag")
            )
            match = re.fullmatch(
                r"### "
                + label
                + r" URL\n+https://github\.com/("
                + REPO
                + ")/"
                + path
                + r"/([^/\n]+)/?",
                body,
            )
        check(match, "Invalid issue form")
        repo, ref = match.groups()
        if kind == "Metadata":
            check(re.fullmatch(SHA, ref), "Use the full commit ID")
        elif kind != "Unpublish":
            version(ref)
        return kind, repo, ref
    raise ValueError("Unknown issue type")


def addon_id(number):
    check(type(number) is int and number > 0, "Invalid repository ID")
    return str(uuid5(NAMESPACE_URL, f"https://api.github.com/repositories/{number}"))


class WrongForm(ValueError):
    pass


def references(m, current, own):
    by_url = {
        "https://github.com/" + e["repository"].lower(): key
        for key, e in current.items()
    }

    def resolve(url):
        key = by_url.get(url.lower())
        check(
            key and key != own and current[key]["enabled"],
            "Use another registered repository: " + url,
        )
        return key

    result = {
        "conflicts": [
            dict(id=resolve(c["repository"]), severity=c["severity"])
            for c in m.get("conflicts", [])
        ]
    }
    if m.get("replacement"):
        result["replacement"] = resolve(m["replacement"])
    return result


def entries(root):
    result = {}
    urls = set()
    for p in sorted((root / "addons").glob("*/entry.json")):
        e = load(p)
        m = e["manifest"]
        validate(m)
        id = p.parent.name
        check(
            re.fullmatch(ID, id) and id == e["id"] == addon_id(e["repositoryId"]),
            "ID mismatch",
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
        check(e["repository"].lower() not in urls, "Duplicate repository URL")
        urls.add(e["repository"].lower())
        result[id] = e
    for key, entry in result.items():
        links = entry["references"]
        for ref in links["conflicts"]:
            check(
                ref["id"] in result
                and ref["id"] != key
                and ref["severity"] in {"warning", "incompatible"},
                "Invalid conflict",
            )
        if "replacement" in links:
            check(
                links["replacement"] in result and links["replacement"] != key,
                "Invalid replacement",
            )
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
    current = entries(root)
    repo = name
    if kind == "Unpublish":
        old = next(
            (e for e in current.values() if e["repository"].lower() == name.lower()),
            None,
        )
        check(old and old["enabled"], "Unknown or inactive addon")
        old.update(enabled=False, issue=issue["number"], withdrawal=ref)
        dump(root / "addons" / old["id"] / "entry.json", old)
        return old["id"]
    src = factory(repo, ref)
    info = src.info
    id = addon_id(info["id"])
    old = current.get(id)
    if old and kind == "Integration":
        raise WrongForm("Update" if old["enabled"] else "Inactive")
    if not old and kind != "Integration":
        raise WrongForm("Integration")
    if old:
        check(
            old["enabled"] and info["owner"]["id"] == old["ownerId"],
            "Inactive addon or new owner",
        )
    m = manifest(src)
    links = old["references"] if kind == "Metadata" else references(m, current, id)
    folder = root / "addons" / id
    if old:
        check(
            m.get("installName", m["name"])
            == old["manifest"].get("installName", old["manifest"]["name"]),
            "Installation name changed",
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
        references=links,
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
    groups = {}
    for e in visible:
        m = e["manifest"]
        install = m.get("installName", m["name"])
        for path in [
            "addons/" + install,
            "addons/" + m["release"]["asset"],
            *["configs/" + x for x in m["configs"]],
        ]:
            if path.endswith(".zip") and path.startswith("addons/"):
                continue
            groups.setdefault(path.casefold(), set()).add(e["id"])
    blocked_pairs = {e["id"]: set() for e in visible}
    for e in visible:
        for c in e["references"]["conflicts"]:
            if c["severity"] == "incompatible" and c["id"] in blocked_pairs:
                blocked_pairs[e["id"]].add(c["id"])
                blocked_pairs[c["id"]].add(e["id"])
    for e in visible:
        e["incompatible"] = sorted(
            blocked_pairs[e["id"]].union(*(g for g in groups.values() if e["id"] in g))
            - {e["id"]}
        )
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


def publish(root, dist, revision, serial, pin, secrets):
    index = catalog(root, revision, serial)
    dump(dist / "index.json", index)
    for e in index["addons"]:
        data = (root / "addons" / e["id"] / "resources.json").read_bytes()
        (dist / ("resources-" + e["id"] + ".json")).write_bytes(data)
    sign_release(root / "roots", dist, serial, pin, secrets)


def verify(dist, bootstrap, last=0, previous_digest=None):
    payload, serial = authenticated_index(dist, bootstrap)
    index = json.loads(payload)
    check(
        index["schema"] == 1
        and index["serial"] == serial
        and (serial > last or (serial == last and digest(payload) == previous_digest))
        and datetime.fromisoformat(index["created"])
        <= utc()
        < datetime.fromisoformat(index["expires"]),
        "Old, inconsistent or expired catalog",
    )
    blocked = {row["digest"] for row in index["revoked"]}
    for e in index["addons"]:
        check(e["release"]["digest"] not in blocked, "Revoked package")
        check(
            re.fullmatch(ID, e["id"])
            and digest((dist / ("resources-" + e["id"] + ".json")).read_bytes())
            == e["resources"],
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
    p.add_argument("bootstrap", type=Path)
    p.add_argument("--previous-digest")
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
        try:
            id = prepare(event["issue"])
        except WrongForm as error:
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8") as f:
                print("redirect=" + str(error), file=f)
            return
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8") as f:
            print("addon=" + id, file=f)
    elif args.action == "audit":
        print(len(entries(ROOT)), "entries;", len(revoked(ROOT)), "revocations")
    elif args.action == "publish":
        dist = ROOT / "dist"
        check(not dist.exists(), "Use a new output directory")
        pin = os.environ["ROOT_PIN"]
        publish(ROOT, dist, args.revision, args.serial, pin, os.environ)
        verify(dist, (ROOT / "roots/1.root.json").read_bytes(), args.serial - 1)
    else:
        print(
            "Verified serial:",
            verify(
                ROOT / "dist",
                args.bootstrap.read_bytes(),
                args.last,
                args.previous_digest,
            )["serial"],
        )


if __name__ == "__main__":
    main()
