"""Verify the package for each changed entry without running addon code."""

import json
import re
import subprocess
import tempfile
from pathlib import Path

from aoa.common import SHA, check, digest
from aoa.github import read_url
from aoa.packages import inspect
from aoa.paths import ROOT

from .catalog import entries, load, prior_releases
from .links import release_notes, resolve


def previous_snapshot(base, id):
    git = ["git", "-C", str(ROOT)]
    folder = f"addons/{id}"
    if not subprocess.check_output([*git, "ls-tree", base, "--", folder]):
        return None, {}

    def read(name):
        return json.loads(
            subprocess.check_output([*git, "show", f"{base}:{folder}/{name}.json"])
        )

    return read("entry"), dict(read("resources"), fileHashes=read("files"))


def recheck(base):
    check(re.fullmatch(SHA, base), "Invalid base revision")
    names = (
        subprocess.check_output(
            [
                "git",
                "-C",
                str(ROOT),
                "diff",
                "--name-only",
                "-z",
                base,
                "HEAD",
                "--",
                "addons",
            ]
        )
        .decode()
        .split("\0")
    )
    changed = {s.split("/")[1] for s in names if s.startswith("addons/")}
    current = entries(ROOT)
    for id in changed:
        check(id in current, "Use the unpublish form")
        entry = current[id]
        if not entry["enabled"]:
            continue
        r = entry["release"]
        prior, snapshot = previous_snapshot(base, id)
        refs = load(ROOT / "addons" / id / "resources.json")
        actual = refs["history"]
        check(
            actual == prior_releases(prior, snapshot, r), "Unapproved release history"
        )
        m, _ = resolve(entry, refs)
        if "notesDigest" in r:
            release_notes(entry)
        url = (
            "https://api.github.com/repos/"
            + entry["repository"]
            + "/releases/assets/"
            + str(int(r["assetId"]))
        )
        data = read_url(url, 50 * 1024**2, True)
        check(digest(data) == r["digest"], "Asset changed after intake")
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "input"
            path.write_bytes(data)
            check(
                inspect(
                    path,
                    m,
                    r["tag"],
                    reviewed=json.loads(
                        (ROOT / "addons" / id / "files.json").read_bytes()
                    )
                    if entry["manifestCommit"] != r["commit"]
                    else None,
                )
                == json.loads((ROOT / "addons" / id / "files.json").read_bytes()),
                "File list mismatch",
            )
