"""Inspect one local checkout and optionally one published release."""

import re
import subprocess
import tempfile
from pathlib import Path

from aoa import github
from aoa.common import ID, check
from aoa.registry.publication import verify

from .history import describe_keys, history
from .keys import ROLES, inventory
from .online import validate


def scan(repo):
    def git(*args):
        return subprocess.run(["git", "-C", str(repo), *args], capture_output=True)

    files = git("ls-files", "-z", "--cached")
    check(files.returncode == 0, "Cannot inspect Git index")
    check(
        not any(
            name.lower().endswith(
                (b".key", b".p8", b".p12", b".pfx", b".pem", b".pkcs8", b".env")
            )
            for name in files.stdout.split(b"\0")
        ),
        "Possible tracked credential file",
    )
    pattern = r"^[[:space:]]*-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----|^[[:space:]]*[a-zA-Z0-9+/]{43}=[[:space:]]*$|^[[:space:]]*(TARGETS_KEY|SNAPSHOT_KEY|TIMESTAMP_KEY|PASSPHRASE|PASSWORD)[[:space:]]*[:=][[:space:]]*[^$[:space:]]+"
    for flags in [[], ["--cached"]]:
        result = git("grep", *flags, "-q", "-I", "-E", "-e", pattern, "--")
        check(
            result.returncode == 1, "Credential scan failed or found private material"
        )


def download(folder):
    base = "repos/Allods-Open-Addons/registry/releases"
    release = github.api(base + "/latest")
    remaining = 256 * github.MB
    for asset in release["assets"]:
        name = asset["name"]
        if not re.fullmatch(
            r"(?:[1-9]\d*\.root|index|timestamp|snapshot|targets|resources-"
            + ID
            + r")\.json",
            name,
        ):
            continue
        check(
            type(asset["id"]) is int and not (folder / name).exists(), "Invalid asset"
        )
        data = github.read_url(
            f"https://api.github.com/{base}/assets/{asset['id']}",
            min(remaining, 32 * github.MB),
            binary=True,
        )
        remaining -= len(data)
        (folder / name).write_bytes(data)
    return f"https://api.github.com/{base}/{int(release['id'])}"


def inspect(repo, audit, remote):
    if audit:
        scan(repo)
    index = inventory(repo)
    records = history(repo / "roots", pending=not audit)
    describe_keys(index, records)
    counts = {role: sum(r == role for r, _ in index.values()) for role in ROLES}
    with tempfile.TemporaryDirectory() as tmp:
        dist = Path(tmp) if remote else repo / "dist"
        source = download(dist) if remote else str(dist)
        missing = [
            name
            for name in [
                "index.json",
                "targets.json",
                "snapshot.json",
                "timestamp.json",
                *(r.path.name for r in records),
            ]
            if not (dist / name).is_file()
        ]
        report = {
            "source": source,
            "public_keys": counts,
            "root": records[-1].report() if records else None,
            "missing": missing,
        }
        if not records:
            step = (
                "aoa tuf root init"
                if list(counts.values()) == [3, 1, 1, 1]
                else "Collect three root keys and one key per online role"
            )
        elif records[-1].md.signed.is_expired():
            step = "Expired root. Review recovery and renew."
        elif not records[-1].approved:
            step = f'aoa tuf root sign "{records[-1].path}" --key FILE'
        elif missing:
            step = "Prepare release files"
        else:
            step = "aoa tuf audit" + (" --remote" if remote else "")
        if not audit:
            return dict(report, next=step)
        check(not missing, "Missing release files: " + ", ".join(missing))
        check(
            [r.path.read_bytes() for r in history(dist)]
            == [r.path.read_bytes() for r in records],
            "Release root history differs",
        )
        validate(
            "timestamp", (dist / "timestamp.json").read_bytes(), dist, records[-1].md
        )
        catalog = verify(dist, records[0].path.read_bytes())
        return dict(report, serial=catalog["serial"], verified=True)
