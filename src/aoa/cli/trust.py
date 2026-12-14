"""Low-level root operations for offline custodians."""

import argparse
import base64
import hashlib
from pathlib import Path

from tuf.api.metadata import Metadata, Root

from aoa.common import check
from aoa.tuf.keys import public_key
from aoa.tuf.metadata import SLOTS, root_document, save_new, slots
from aoa.tuf.rotation import rotate
from aoa.tuf.signing import sign_file
from aoa.tuf.verification import chain


def describe(md):
    print("Root", md.signed.version, "expires", md.signed.expires)
    for slot, key in slots(md).items():
        print(
            slot, base64.b64encode(bytes.fromhex(key.keyval["public"])).decode("ascii")
        )
    print("Signed content SHA-256", hashlib.sha256(md.signed_bytes).hexdigest())


def main(argv=None):
    ap = argparse.ArgumentParser(prog="aoa trust")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("create")
    p.add_argument("version", type=int)
    p.add_argument("output", type=Path)
    p.add_argument("public", nargs=6)
    p = sub.add_parser(
        "show",
        help="Display public keys for independent comparison. This does not verify signatures.",
    )
    p.add_argument("file", type=Path)
    p = sub.add_parser(
        "rotate", help="Create the next unsigned root from a verified chain."
    )
    p.add_argument("folder", type=Path)
    p.add_argument("pin")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--replace",
        nargs=2,
        action="append",
        metavar=("ROLE", "PUBLIC"),
        help="Repeat for each changed role: " + ", ".join(SLOTS),
    )
    group.add_argument(
        "--renew",
        action="store_true",
        help="Keep all public keys and renew the expiration.",
    )
    p = sub.add_parser("sign")
    p.add_argument("file", type=Path)
    p.add_argument("key", type=Path)
    p = sub.add_parser("check")
    p.add_argument("folder", type=Path)
    p.add_argument("pin")
    a = ap.parse_args(argv)
    if a.cmd == "create":
        check(a.version == 1, "Use rotate for later versions")
        save_new(a.output, root_document(1, [public_key(x) for x in a.public]))
    elif a.cmd == "show":
        md = Metadata.from_file(str(a.file))
        check(isinstance(md.signed, Root), "Expected root")
        describe(md)
    elif a.cmd == "rotate":
        describe(rotate(a.folder, a.pin, a.replace or []))
    elif a.cmd == "sign":
        sign_file(a.file, a.key)
    else:
        latest, _ = chain(a.folder, a.pin)
        print("Verified root", latest.signed.version, "expires", latest.signed.expires)
