"""Read the registry and construct the approved catalog."""

import json
import re
from datetime import UTC, datetime, timedelta
from uuid import NAMESPACE_URL, uuid5

from aoa.common import ID, REPO, SHA, check, digest, path_ok, version
from aoa.manifest import FILES

from .conflicts import apply_conflicts


def load(file):
    return json.loads(file.read_text("utf8"))


def dump(file, obj):
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(encode(obj))


def encode(obj):
    return (
        json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True, allow_nan=False)
        + "\n"
    ).encode()


def utc():
    return datetime.now(UTC).replace(microsecond=0)


def addon_id(number):
    check(type(number) is int and number > 0, "Invalid repository ID")
    return str(uuid5(NAMESPACE_URL, f"https://api.github.com/repositories/{number}"))


def prior_releases(previous, snapshot, release):
    if not previous:
        return []
    history = list(snapshot.get("history", []))
    old = previous["release"]
    if old["digest"] != release["digest"]:
        check(version(old["tag"]) < version(release["tag"]), "Invalid release order")
        history.append(
            dict(
                version=old["version"],
                asset=old["asset"],
                digest=old["digest"],
                fileHashes=snapshot["fileHashes"],
            )
        )
    return history


def entries(root):
    result = {}
    urls = set()
    for p in sorted((root / "addons").glob("*/entry.json")):
        e = load(p)
        m = e["manifest"]
        check(
            set(m) == {"path", "digest"}
            and m["path"] in FILES
            and re.fullmatch(SHA, e["manifestCommit"]),
            "Invalid manifest reference",
        )
        path_ok(e["installName"])
        id = p.parent.name
        check(
            re.fullmatch(ID, id) and id == e["id"] == addon_id(e["repositoryId"]),
            "ID mismatch",
        )
        r = e["release"]
        version(r["tag"])
        path_ok(r["asset"])
        check(
            "/" not in r["asset"]
            and "notes" not in r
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
        refs = load(p.parent / "resources.json")
        check(
            set(refs) == {"docs", "images", "license", "history"}
            and len(refs["license"]) == 1,
            "Invalid resource references",
        )
        hashes = [m["digest"], e["packageFields"]]
        if "notesDigest" in r:
            hashes.append(r["notesDigest"])
        for kind in ("docs", "images", "license"):
            for path, value in refs[kind].items():
                path_ok(path)
                hashes.append(value)
        check(
            all(re.fullmatch(r"sha256:[a-f0-9]{64}", h) for h in hashes),
            "Invalid reference digest",
        )
        check(e["repository"].lower() not in urls, "Duplicate repository URL")
        urls.add(e["repository"].lower())
        result[id] = e
    for key, entry in result.items():
        links = entry["references"]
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


def catalog(root, revision, serial):
    check(re.fullmatch(SHA, revision) and serial > 0, "Missing revision or serial")
    denied = revoked(root)
    blocked = {r["digest"] for r in denied}
    visible = [
        e
        for e in entries(root).values()
        if e["enabled"] and e["release"]["digest"] not in blocked
    ]
    for entry in visible:
        entry["release"].pop("downloads", None)
    apply_conflicts(visible)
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
