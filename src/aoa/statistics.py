"""Collect unsigned download counts from public GitHub releases."""

import json
import os
import re
from datetime import UTC, datetime
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError

from aoa.common import ID, REPO, check
from aoa.github import api


def total(entry, history):
    repo = entry["repository"]
    check(re.fullmatch(REPO, repo), "Invalid repository")
    names = {item["version"]: item["asset"] for item in history}
    current = entry["release"]
    names[current["version"]] = current["asset"]
    count = 0
    seen = set()
    found = False
    page = 1
    while True:
        releases = api(f"repos/{repo}/releases?per_page=100&page={page}")
        check(isinstance(releases, list), "Invalid release list")
        for release in releases:
            if release["draft"]:
                continue
            tag = release["tag_name"].removeprefix("v")
            name = names.get(tag, current["asset"])
            for asset in release["assets"]:
                if asset["name"] != name or asset["state"] != "uploaded":
                    continue
                if asset["id"] in seen:
                    continue
                seen.add(asset["id"])
                found |= asset["id"] == current["assetId"]
                n = asset["download_count"]
                check(type(n) is int and n >= 0, "Invalid download count")
                count += n
        if len(releases) < 100:
            break
        page += 1
    check(found, "The registered release asset is missing")
    return count


def collect(root, previous, *, incremental):
    counts = {}
    versions = {}
    blocked = {
        item["digest"]
        for item in json.loads((root / "policies/revoked.json").read_bytes())
    }
    limited = False
    for path in sorted((root / "addons").glob("*/entry.json")):
        entry = json.loads(path.read_bytes())
        key = entry["id"]
        check(key == path.parent.name and re.fullmatch(ID, key), "Invalid addon ID")
        if not entry["enabled"] or entry["release"]["digest"] in blocked:
            continue
        old = previous.get("addons", {}).get(key)
        version = entry["release"]["version"]
        if type(old) is int and old >= 0:
            counts[key] = old
            if incremental and previous.get("versions", {}).get(key) == version:
                versions[key] = version
                continue
        if limited:
            continue
        try:
            history = json.loads((path.parent / "resources.json").read_bytes()).get(
                "history", []
            )
            counts[key] = total(entry, history)
            versions[key] = version
        except (HTTPException, OSError, ValueError, KeyError, TypeError) as error:
            print(f"::warning::Cannot refresh {key}. {type(error).__name__}.")
            if isinstance(error, HTTPError) and error.code in (403, 429):
                limited = True
                print("::warning::GitHub refused requests. Stop this collection.")
    return {
        "updatedAt": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "addons": counts,
        "versions": versions,
    }


if __name__ == "__main__":
    output = Path("work/downloads.json")
    output.parent.mkdir(exist_ok=True)
    previous = json.loads(output.read_bytes()) if output.exists() else {}
    data = collect(
        Path.cwd(), previous, incremental=os.getenv("GITHUB_EVENT_NAME") == "push"
    )
    output.write_text(
        json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf8"
    )
