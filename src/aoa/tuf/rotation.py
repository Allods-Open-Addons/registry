"""Prepare the next root only after verification of the existing chain."""

from tuf.api.metadata import Metadata

from aoa.common import check

from .keys import public_key
from .metadata import root_document, save_new, slots
from .verification import chain


def rotate(folder, pin, replacements):
    previous, paths = chain(folder, pin)
    keys = slots(previous)
    used = {kid for path in paths for kid in Metadata.from_file(str(path)).signed.keys}
    changed = set()
    for slot, value in replacements:
        check(slot in keys and slot not in changed, "Unknown or repeated role")
        key = public_key(value)
        check(key.keyid not in used, "Use a fresh key")
        keys[slot] = key
        changed.add(slot)
    v = previous.signed.version + 1
    md = root_document(v, list(keys.values()))
    save_new(folder / f"{v}.root.json", md)
    return md
