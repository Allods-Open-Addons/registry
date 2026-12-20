"""Read and validate the addon manifest."""

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from jsonschema import Draft202012Validator

from aoa.common import check, path_ok

# The wheel includes the same schema as the source checkout.
_schema = Path(__file__).with_name("addon-manifest.schema.json")
if not _schema.is_file():
    _schema = (
        Path(__file__).resolve().parents[2] / "schemas/1.0.0/addon-manifest.schema.json"
    )
SCHEMA = json.loads(_schema.read_bytes())
FILES = ["addon-manifest." + ext for ext in ("yml", "yaml", "json")]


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
    path_ok(m.get("installName", m["name"]))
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


def manifest_source(src):
    files = [p for p in FILES if p in src.files]
    check(len(files) == 1, "Supply exactly one root manifest")
    path = files[0]
    data = src.get(path, 65536)
    return parse(data, Path(path).suffix), path, data


def manifest(src):
    return manifest_source(src)[0]
