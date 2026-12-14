"""Read public GitHub data. Do not import or run code from an addon."""

import base64
import io
import json
import os
import re
from pathlib import Path
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import nh3
from markdown_it import MarkdownIt
from PIL import Image

from validation import FILES, REPO, SHA, check, digest, parse, path_ok, version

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
        check(
            data["path"] == spec["file"] and data["license"]["spdx_id"] == spec["id"],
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
            downloads=a["download_count"],
            prerelease=r["prerelease"],
            immutable=r.get("immutable", False),
            notes=clean((r["body"] or "")[:65536], "md"),
        )


def manifest(src):
    files = [p for p in FILES if p in src.files]
    check(len(files) == 1, "Supply exactly one root manifest")
    return parse(src.get(files[0], 65536), Path(files[0]).suffix)


def clean(text, ext):
    html = (
        MarkdownIt("commonmark", {"html": True}).enable("table").render(text)
        if ext == "md"
        else text
    )
    return nh3.clean(
        html,
        tags=set(
            [
                "p",
                "br",
                "h1",
                "h2",
                "h3",
                "h4",
                "h5",
                "h6",
                "hr",
                "strong",
                "b",
                "i",
                "em",
                "del",
                "s",
                "pre",
                "code",
                "div",
                "span",
                "ul",
                "ol",
                "li",
                "kbd",
                "table",
                "thead",
                "tbody",
                "tr",
                "th",
                "td",
                "blockquote",
                "details",
                "summary",
                "a",
            ]
        ),
        attributes={"a": {"href", "title"}},
        url_schemes={"https"},
        attribute_filter=lambda tag, key, v: (
            v if key != "href" or v.startswith("https://") else None
        ),
        clean_content_tags={
            "script",
            "style",
            "iframe",
            "object",
            "form",
            "svg",
            "math",
            "template",
            "head",
        },
    )


def resources(src, m):
    out = {"license": src.license(m), "docs": {}, "images": {}}
    a = m.get("assets", {})
    docs = a.get("docs", {})
    paths = set(m["description"].get("full", {}).values()) | set(
        m.get("changelog", {}).values()
    )
    if "readme" in docs:
        paths.add(docs["readme"])
    elif "README.md" in src.files:
        paths.add("README.md")
    for p in sorted(paths):
        out["docs"][p] = clean(
            src.get(p, 512 * 1024).decode("utf-8-sig"), p.rsplit(".", 1)[-1]
        )
    imgs = a.get("images", {})
    image_paths = [imgs.get("main"), imgs.get("icon"), *imgs.get("carousel", [])]
    for p in filter(None, image_paths):
        limit = (
            MB // 2
            if p == imgs.get("icon")
            else 3 * MB
            if p == imgs.get("main")
            else 5 * MB
        )
        data = src.get(p, limit)
        with Image.open(io.BytesIO(data), formats=["PNG", "JPEG", "WEBP"]) as img:
            check(
                img.width * img.height <= 12000000 and getattr(img, "n_frames", 1) == 1,
                "Invalid image size or animation",
            )
            img.load()
            if p == imgs.get("icon"):
                check(img.size == (256, 256), "Use a 256 x 256 icon")
            buf = io.BytesIO()
            img.convert("RGBA").save(buf, format="PNG")
            check(buf.tell() <= 12 * MB, "Large decoded image")
            out["images"][p] = base64.b64encode(buf.getvalue()).decode("ascii")
    return out
