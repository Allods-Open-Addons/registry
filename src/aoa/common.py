"""Shared input checks and digest helpers."""

import hashlib
import re

ID = r"[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
REPO = r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}"
SHA = r"(?:[0-9a-f]{40}|[0-9a-f]{64})"
TAG = r"v?(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"


class CheckError(ValueError):
    pass


def check(ok, msg):
    if not ok:
        raise CheckError(msg)


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def version(tag):
    check(len(tag) < 100 and re.fullmatch(TAG, tag), "Invalid release tag")
    core, sep, pre = tag.removeprefix("v").partition("-")
    parts = []
    for n in pre.split(".") if sep else []:
        check(not (n.isdigit() and n != str(int(n))), "Invalid prerelease number")
        parts.append((0, int(n)) if n.isdigit() else (1, n))
    return (*map(int, core.split(".")), not sep, parts)


def path_ok(path):
    check(
        0 < len(path) <= 500 and not re.search(r'[\x00-\x1f\\:*?"<>|]', path),
        "Invalid path",
    )
    for p in path.split("/"):
        check(
            p
            and p == p.strip()
            and not p.endswith(".")
            and not re.fullmatch(
                r"(?i:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])",
                p.split(".")[0].rstrip(),
            ),
            "Invalid Windows path",
        )
    return path
