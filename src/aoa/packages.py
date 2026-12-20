"""Check an archive before installation without extracting it."""

import stat
import zipfile
from pathlib import Path

from defusedxml.ElementTree import fromstring

from aoa.common import check, digest, path_ok, version
from aoa.manifest import FILES, parse


def inspect(file, m, tag, *, source=None, reviewed=None):
    embedded = None
    version(tag)
    name = m.get("installName", m["name"])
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
            if rel in FILES:
                check(embedded is None, "Multiple package manifests")
                embedded = rel
                check(member.file_size <= 65536, "Large manifest")
                raw = z.read(member)
                if reviewed is not None:
                    check(reviewed.get(rel) == digest(raw), "Changed package manifest")
                else:
                    check(parse(raw, Path(rel).suffix) == m, "Wrong package manifest")
                if source is not None:
                    check(
                        source == (rel, raw),
                        "Copy the original manifest without changes",
                    )
                hashes[rel] = digest(raw)
                continue
            suffix = Path(rel).suffix.lower()
            check(
                suffix in {".txt", ".bin", ".xdb", ".lua", ".bev", ".bsb"},
                "Unapproved file type",
            )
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
    check(embedded is not None, "Missing package manifest")
    return dict(sorted(hashes.items()))
