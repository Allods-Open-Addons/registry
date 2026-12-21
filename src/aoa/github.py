"""Read public GitHub data. Do not import or run code from an addon."""

import base64
import json
import os
import re
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from aoa.common import REPO, SHA, check, digest, path_ok, version

MB = 1024**2


class Redirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urlsplit(newurl)
        check(
            u.scheme == "https"
            and u.hostname
            in {
                "release-assets.githubusercontent.com",
                "objects.githubusercontent.com",
                "media.githubusercontent.com",
                "raw.githubusercontent.com",
            }
            and not u.username
            and u.port in (None, 443),
            "Unexpected redirect",
        )
        # Never forward credentials to asset storage.
        return Request(newurl, headers={"User-Agent": "Allods-Open-Addons"})


def read_url(url, limit, binary=False):
    headers = {"User-Agent": "Allods-Open-Addons"}
    if url.startswith("https://api.github.com/"):
        headers["Accept"] = (
            "application/octet-stream" if binary else "application/vnd.github+json"
        )
        if os.getenv("GH_TOKEN"):
            headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    with build_opener(Redirect()).open(Request(url, headers=headers), timeout=35) as r:
        data = r.read(limit + 1)
    check(len(data) <= limit, "Download exceeds size limit")
    return data


def api(route):
    return json.loads(read_url("https://api.github.com/" + route, 12 * MB))


class Source:
    def __init__(self, repo, ref):
        check(re.fullmatch(REPO, repo), "Invalid repository")
        if not re.fullmatch(SHA, ref):
            version(ref)
        self.repo = repo
        self.prefix = "repos/" + repo + "/"
        self.info = api(self.prefix[:-1])
        check(
            not self.info["private"] and self.info["full_name"].lower() == repo.lower(),
            "The repository must be public",
        )
        commit = api(self.prefix + "commits/" + ref)
        self.commit = commit["sha"]
        check(
            re.fullmatch(SHA, self.commit)
            and (not re.fullmatch(SHA, ref) or self.commit == ref),
            "Unexpected commit",
        )
        result = api(
            self.prefix
            + "git/trees/"
            + commit["commit"]["tree"]["sha"]
            + "?recursive=1"
        )
        check(not result["truncated"], "Incomplete tree")
        self.files = {
            x["path"]: x for x in result["tree"] if x["mode"] in ("100644", "100755")
        }

    def get(self, path, limit):
        entry = self.files.get(path_ok(path))
        if entry is None or entry["size"] > limit:
            raise ValueError("Missing or large resource: " + path)
        obj = api(self.prefix + "git/blobs/" + entry["sha"])
        check(obj["encoding"] == "base64", "Invalid Git blob")
        raw = base64.b64decode(obj["content"])
        if raw.startswith(b"version https://git-lfs.github.com/spec/v1"):
            pointer = re.fullmatch(
                rb"version https://git-lfs.github.com/spec/v1\noid sha256:([a-f0-9]{64})\nsize ([0-9]+)\n?",
                raw,
            )
            if pointer is None or int(pointer[2]) > limit:
                raise ValueError("Invalid LFS pointer")
            raw = read_url(
                "https://media.githubusercontent.com/media/"
                + self.repo
                + "/"
                + self.commit
                + "/"
                + quote(path),
                limit,
            )
            check(
                digest(raw) == "sha256:" + pointer[1].decode()
                and len(raw) == int(pointer[2]),
                "Invalid LFS object",
            )
        check(len(raw) <= limit, "Large file")
        return raw

    def license(self, m):
        data = api(self.prefix + "license?ref=" + self.commit)
        spec = m["license"]
        # The standard GPL text alone cannot establish the author's later-version grant.
        declared = spec["id"]
        detected = data["license"]["spdx_id"]
        # GitHub also returns legacy SPDX IDs for the standard GPL texts.
        if detected in ("GPL-2.0", "GPL-3.0"):
            detected += "-only"
        matches = detected == declared or (declared, detected) in (
            ("GPL-2.0-or-later", "GPL-2.0-only"),
            ("GPL-3.0-or-later", "GPL-3.0-only"),
        )
        check(
            data["path"] == spec["file"] and matches,
            "GitHub license mismatch",
        )
        return self.get(spec["file"], 512 * 1024).decode("utf-8-sig")

    def release(self, tag, asset):
        version(tag)
        r = api(self.prefix + "releases/tags/" + tag)
        check(r["tag_name"] == tag and not r["draft"], "Release is not public")
        check(
            api(self.prefix + "commits/" + tag)["sha"] == self.commit,
            "Release tag changed",
        )
        assets = [
            a for a in r["assets"] if a["name"] == asset and a["state"] == "uploaded"
        ]
        check(len(assets) == 1, "Missing release file")
        a = assets[0]
        check(
            0 < a["size"] <= 50 * MB
            and re.fullmatch(r"sha256:[a-f0-9]{64}", a.get("digest") or ""),
            "Missing digest or invalid size",
        )
        pkg = read_url(
            "https://api.github.com/" + self.prefix + "releases/assets/" + str(a["id"]),
            50 * MB,
            True,
        )
        check(
            len(pkg) == a["size"] and digest(pkg) == a["digest"],
            "Release digest mismatch",
        )
        return pkg, dict(
            tag=tag,
            version=tag.removeprefix("v"),
            commit=self.commit,
            releaseId=r["id"],
            assetId=a["id"],
            digest=a["digest"],
            asset=asset,
            size=a["size"],
            url="https://github.com/"
            + self.repo
            + "/releases/download/"
            + tag
            + "/"
            + asset,
            updatedAt=r["published_at"],
            prerelease=r["prerelease"],
            immutable=r.get("immutable", False),
            notes=(r["body"] or "")[:65536],
        )
