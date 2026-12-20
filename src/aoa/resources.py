"""Sanitize addon documents and normalize images."""

import base64
import io

import nh3
from markdown_it import MarkdownIt
from PIL import Image

from aoa.common import check, digest

MB = 1024**2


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


def resources(src, m, hashes=None):
    def read(path, limit):
        data = src.get(path, limit)
        if hashes is not None:
            hashes[path] = digest(data)
        return data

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
            read(p, 512 * 1024).decode("utf-8-sig"), p.rsplit(".", 1)[-1]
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
        data = read(p, limit)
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
