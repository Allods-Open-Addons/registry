"""Prepare an entry for review from a GitHub issue."""

import re
import tempfile
from pathlib import Path

from aoa.common import REPO, SHA, check, digest, version
from aoa.github import Source
from aoa.packages import inspect
from aoa.paths import ROOT
from aoa.resources import clean

from .catalog import addon_id, dump, encode, entries, load, prior_releases, revoked, utc
from .links import package_fields, read_manifest, reviewed_resources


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
        if match is None:
            raise ValueError("Invalid issue form")
        repo, ref = match.groups()
        if kind == "Metadata":
            check(re.fullmatch(SHA, ref), "Use the full commit ID")
        elif kind != "Unpublish":
            version(ref)
        return kind, repo, ref
    raise ValueError("Unknown issue type")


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

    result = {}
    if m.get("replacement"):
        result["replacement"] = resolve(m["replacement"])
    return result


def prepare(issue, root=ROOT, factory=Source):
    kind, name, ref = request(issue)
    current = entries(root)
    repo = name
    if kind == "Unpublish":
        old = next(
            (e for e in current.values() if e["repository"].lower() == name.lower()),
            None,
        )
        if old is None or not old["enabled"]:
            raise ValueError("Unknown or inactive addon")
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
    m, link, raw = read_manifest(src)
    links = old["references"] if kind == "Metadata" else references(m, current, id)
    folder = root / "addons" / id
    if old:
        check(
            m.get("installName", m["name"]) == old["installName"],
            "Installation name changed",
        )
    if kind == "Metadata":
        check(
            package_fields(m) == old["packageFields"],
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
        if "notes" in release:
            release["notesDigest"] = digest(clean(release.pop("notes"), "md").encode())
        check(digest(package) == release["digest"], "Package mismatch")
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp) / "input"
            tmp.write_bytes(package)
            files = inspect(tmp, m, ref, source=(link["path"], raw))
    check(
        release["digest"] not in {x["digest"] for x in revoked(root)}, "Revoked package"
    )
    refs, snapshot = reviewed_resources(src, m)
    if old and kind == "Metadata":
        check(
            refs["license"] == load(folder / "resources.json")["license"],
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
    refs["history"] = prior_releases(
        old,
        dict(load(folder / "resources.json"), fileHashes=before) if old else {},
        release,
    )
    snapshot.update(fileHashes=files, history=refs["history"])
    check(
        len(encode(snapshot)) <= 45 * 1024**2,
        "Snapshot exceeds 45 MiB",
    )
    dump(folder / "resources.json", refs)
    dump(folder / "files.json", files)
    entry = dict(
        id=id,
        enabled=True,
        issue=issue["number"],
        ownerId=info["owner"]["id"],
        repositoryId=info["id"],
        repository=repo,
        references=links,
        manifest=link,
        installName=m.get("installName", m["name"]),
        packageFields=package_fields(m),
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
