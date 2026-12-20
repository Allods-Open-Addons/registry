"""Resolve reviewed source paths only against the pinned GitHub commit."""

import json

from aoa.common import check, digest
from aoa.github import Source, api
from aoa.manifest import manifest_source
from aoa.resources import clean, resources


def read_manifest(src):
    m, path, data = manifest_source(src)
    return m, dict(path=path, digest=digest(data)), data


def package_fields(m):
    fields = {k: m.get(k) for k in ("name", "release", "configs", "license")}
    return digest(json.dumps(fields, sort_keys=True).encode())


def reviewed_resources(src, m):
    hashes: dict[str, str] = {}
    snapshot = resources(src, m, hashes)
    refs = dict(
        license={m["license"]["file"]: digest(snapshot["license"].encode())},
        docs={p: hashes[p] for p in snapshot["docs"]},
        images={p: hashes[p] for p in snapshot["images"]},
    )
    return refs, snapshot


def resolve(entry, refs):
    src = Source(entry["repository"], entry["manifestCommit"])
    check(
        src.info["id"] == entry["repositoryId"]
        and src.info["owner"]["id"] == entry["ownerId"],
        "Repository identity changed",
    )
    m, link, _ = read_manifest(src)
    check(
        link == entry["manifest"]
        and package_fields(m) == entry["packageFields"]
        and m.get("installName", m["name"]) == entry["installName"]
        and m["release"]["asset"] == entry["release"]["asset"],
        "Manifest mismatch",
    )
    links, snapshot = reviewed_resources(src, m)
    check(dict(links, history=refs["history"]) == refs, "Resource mismatch")
    return m, snapshot


def release_notes(entry):
    r = entry["release"]
    data = api(f"repos/{entry['repository']}/releases/{int(r['releaseId'])}")
    notes = clean((data["body"] or "")[:65536], "md")
    check(
        data["tag_name"] == r["tag"] and digest(notes.encode()) == r["notesDigest"],
        "Release notes mismatch",
    )
    return notes
