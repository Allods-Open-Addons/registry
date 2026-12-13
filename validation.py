import hashlib
import json
import re
import stat
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from defusedxml.ElementTree import fromstring
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent
SCHEMA = json.loads(
    (ROOT / "schemas/1.0.0/addon-manifest.schema.json").read_text("utf8")
)
FILES = ["addon-manifest." + ext for ext in ("yml", "yaml", "json")]
ID = r"[a-z0-9][a-z0-9_-]{1,63}"
REPO = r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}"
SHA = r"(?:[0-9a-f]{40}|[0-9a-f]{64})"
TAG = r"v?(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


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


def pairs(items):
    d = {}
    for k, v in items:
        check(type(k) is str and k not in d, "Duplicate or invalid key")
        d[k] = v
    return d


class Loader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        return pairs(
            (self.construct_object(k), self.construct_object(v)) for k, v in node.value
        )


def parse(raw, ext):
    check(len(raw) <= 65536, "Manifest exceeds 64 KiB")
    text = raw.decode("utf-8-sig")
    if ext == ".json":
        data = json.loads(text, object_pairs_hook=pairs)
    else:
        check(ext in (".yaml", ".yml"), "Invalid extension")
        for token in yaml.scan(text):
            check(
                not isinstance(
                    token,
                    (
                        yaml.tokens.AnchorToken,
                        yaml.tokens.AliasToken,
                        yaml.tokens.TagToken,
                    ),
                ),
                "No YAML tags or anchors",
            )
        data = yaml.load(text, Loader=Loader)
    validate(data)
    return data


def unique(seq):
    a = [x.casefold() for x in seq]
    check(len(a) == len(set(a)), "Duplicate item")


def validate(m):
    err = next(Draft202012Validator(SCHEMA).iter_errors(m), None)
    if err:
        raise ValueError(
            "Invalid field " + err.json_path + " (" + str(err.validator) + ")"
        )

    def clean(o):
        if isinstance(o, str):
            check(
                o == o.strip() and not re.search(r"[\x00-\x1f\x7f]", o), "Invalid text"
            )
        elif isinstance(o, (dict, list)):
            for child in o.values() if isinstance(o, dict) else o:
                clean(child)

    clean(m)
    for lang in ["ru", "eng"]:
        words = [t[lang] for t in m["tags"] if lang in t]
        unique(words)
        check(all(t == t.lower() for t in words), "Use lowercase tags")
    name = path_ok(m["name"])
    unique([name] + [c["name"] for c in m.get("conflicts", [])])
    check(m.get("replacement", "").casefold() != name.casefold(), "Self replacement")
    unique(m["configs"])
    for p in m["configs"] + [m["license"]["file"], m["release"]["asset"]]:
        path_ok(p)
    a = m.get("assets", {})
    imgs = a.get("images", {})
    docs = a.get("docs", {})
    for p in [
        imgs.get("main"),
        imgs.get("icon"),
        *imgs.get("carousel", []),
        docs.get("readme"),
        *m["description"].get("full", {}).values(),
        *m.get("changelog", {}).values(),
    ]:
        if p:
            path_ok(p)
    for link in docs.get("links", []) + m.get("donation", []):
        u = urlsplit(link["url"])
        check(
            u.scheme == "https"
            and u.hostname
            and not u.username
            and not u.password
            and "\\" not in u.netloc
            and u.port in (None, 443),
            "Invalid HTTPS link",
        )


def inspect(file, m, tag):
    version(tag)
    name = m["name"]
    base = (
        ("Mods/Addons/" if m["release"]["asset"].endswith(".pak") else "") + name + "/"
    )
    descriptor = "AddonDesc.(UIAddon).xdb"
    seen = set()
    hashes = {}
    total = 0
    check(Path(file).stat().st_size <= 50 * 1024**2, "Large package")
    with zipfile.ZipFile(file) as z:
        check(len(z.infolist()) <= 10000, "Too many entries")
        for member in z.infolist():
            key = member.filename
            check(
                member.orig_filename == key and key.casefold().rstrip("/") not in seen,
                "Duplicate or ambiguous path",
            )
            seen.add(key.casefold().rstrip("/"))
            path_ok(key.removesuffix("/"))
            check(
                stat.S_IFMT(member.external_attr >> 16)
                in (0, stat.S_IFDIR if member.is_dir() else stat.S_IFREG)
                and not member.flag_bits & 1,
                "Invalid file type",
            )
            if member.is_dir():
                check(base.startswith(key) or key.startswith(base), "Foreign directory")
                continue
            check(key.startswith(base), "Foreign file")
            rel = key[len(base) :]
            total += member.file_size
            check(
                total <= 150 * 1024**2 and member.file_size <= 16 * 1024**2,
                "Large content",
            )
            suffix = Path(rel).suffix.lower()
            check(suffix in {".txt", ".bin", ".xdb", ".lua"}, "Unapproved file type")
            data = z.read(member)
            check(
                not data.startswith((b"MZ", b"PK\x03\x04", b"\x7fELF")),
                "Unexpected binary",
            )
            if suffix == ".lua":
                check(
                    not data.startswith(b"\x1b") and b"\0" not in data, "Unreadable Lua"
                )
            if suffix == ".xdb":
                root = fromstring(data, forbid_dtd=True)
                if rel == descriptor:
                    check(
                        root.tag == "UIAddon"
                        and root.findtext("Name") == name
                        and root.findtext("userAddonInfo/version")
                        == tag.removeprefix("v"),
                        "Name or version mismatch",
                    )
            hashes[rel] = digest(data)
    check(
        descriptor in hashes and any(p.lower().endswith(".lua") for p in hashes),
        "Incomplete addon",
    )
    return dict(sorted(hashes.items()))
