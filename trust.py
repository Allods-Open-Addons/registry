"""Offline root ceremonies and local verification of TUF releases."""

import argparse
import base64
import hashlib
import os
import re
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from securesystemslib.signer import CryptoSigner, SSlibKey
from tuf.api.exceptions import DownloadHTTPError
from tuf.api.metadata import (
    Metadata,
    MetaFile,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.ngclient import Updater
from tuf.ngclient.fetcher import FetcherInterface

from validation import check

ONLINE = ("targets", "snapshot", "timestamp")


def signer(encoded):
    return CryptoSigner(
        Ed25519PrivateKey.from_private_bytes(base64.b64decode(encoded, validate=True))
    )


def root_document(version, keys):
    check(len(keys) == 6 and len({k.keyid for k in keys}) == 6, "Use six distinct keys")
    r = Root(
        version=version,
        expires=datetime.now(UTC) + timedelta(days=365),
        consistent_snapshot=False,
    )
    for key in keys[:3]:
        r.add_key(key, "root")
    r.roles["root"].threshold = 2
    for role, key in zip(ONLINE, keys[3:], strict=True):
        r.add_key(key, role)
    return Metadata(r)


def policy(md, version):
    r = md.signed
    check(
        isinstance(r, Root) and r.version == version and not r.consistent_snapshot,
        "Invalid root version or layout",
    )
    ids = []
    for role in ("root", *ONLINE):
        spec = r.roles[role]
        check(
            (spec.threshold, len(spec.keyids))
            == ((2, 3) if role == "root" else (1, 1)),
            "Invalid role policy",
        )
        for kid in spec.keyids:
            k = r.keys[kid]
            check(k.keytype == k.scheme == "ed25519", "Use Ed25519")
            value = bytes.fromhex(k.keyval["public"])
            check(
                SSlibKey.from_crypto(Ed25519PublicKey.from_public_bytes(value)).keyid
                == kid,
                "Invalid key ID",
            )
            ids.append(value)
    check(len(set(ids)) == 6, "Duplicate role key")


def chain(folder, pin):
    paths = sorted(folder.glob("*.root.json"), key=lambda p: int(p.name.split(".")[0]))
    previous = None
    for v, path in enumerate(paths, 1):
        data = path.read_bytes()
        check(path.name == f"{v}.root.json", "Missing root version")
        if v == 1:
            check(hashlib.sha256(data).hexdigest() == pin, "Bootstrap pin mismatch")
        md = Metadata.from_bytes(data)
        policy(md, v)
        if previous:
            previous.signed.verify_delegate("root", md.signed_bytes, md.signatures)
        md.signed.verify_delegate("root", md.signed_bytes, md.signatures)
        previous = md
    if previous is None:
        raise ValueError("Missing offline root")
    check(not previous.signed.is_expired(), "Expired root")
    return previous, paths


def sign_release(folder, dist, serial, pin, secrets):
    root, paths = chain(folder, pin)
    check(
        hashlib.sha256(paths[-1].read_bytes()).hexdigest()
        == secrets["CURRENT_ROOT_PIN"],
        "Unexpected current root",
    )
    for p in paths:
        (dist / p.name).write_bytes(p.read_bytes())
    now = datetime.now(UTC)

    def write(role, obj):
        md = Metadata(obj)
        md.sign(signer(secrets[role.upper() + "_KEY"]))
        root.signed.verify_delegate(role, md.signed_bytes, md.signatures)
        data = md.to_bytes()
        (dist / (role + ".json")).write_bytes(data)
        return MetaFile.from_data(serial, data, ["sha256"])

    def exp(days):
        return min(root.signed.expires, now + timedelta(days=days))

    targets = Targets(version=serial, expires=exp(30))
    for p in [dist / "index.json", *dist.glob("resources-*.json")]:
        targets.targets[p.name] = TargetFile.from_data(
            p.name, p.read_bytes(), ["sha256"]
        )
    info = write("targets", targets)
    snapshot = write(
        "snapshot",
        Snapshot(version=serial, expires=exp(14), meta={"targets.json": info}),
    )
    write(
        "timestamp", Timestamp(version=serial, expires=exp(7), snapshot_meta=snapshot)
    )


class Local(FetcherInterface):
    def __init__(self, folder):
        self.folder = folder

    def _fetch(self, url):
        name = url.rsplit("/", 1)[-1]
        check(
            re.fullmatch(r"(?:[0-9]+\.root|timestamp|targets|snapshot)\.json", name),
            "Unexpected metadata",
        )
        path = self.folder / name
        if not path.is_file():
            raise DownloadHTTPError("Missing metadata", 404)
        with path.open("rb") as f:
            while block := f.read(65536):
                yield block


def authenticated_index(dist, bootstrap):
    with tempfile.TemporaryDirectory() as tmp:
        client = Updater(
            tmp, "https://local.invalid/", fetcher=Local(dist), bootstrap=bootstrap
        )
        client.refresh()
        target = client.get_targetinfo("index.json")
        if target is None:
            raise ValueError("Missing index")
        data = (dist / "index.json").read_bytes()
        target.verify_length_and_hashes(data)
        return data, Metadata.from_file(str(Path(tmp) / "targets.json")).signed.version


SLOTS = ("root-a", "root-b", "root-c", *ONLINE)


def public_key(value):
    return SSlibKey.from_crypto(
        Ed25519PublicKey.from_public_bytes(base64.b64decode(value, validate=True))
    )


def slots(md):
    policy(md, md.signed.version)
    keys = [
        md.signed.keys[kid]
        for role in ("root", *ONLINE)
        for kid in md.signed.roles[role].keyids
    ]
    return dict(zip(SLOTS, keys, strict=True))


def describe(md):
    print("Root", md.signed.version, "expires", md.signed.expires)
    for slot, key in slots(md).items():
        print(
            slot, base64.b64encode(bytes.fromhex(key.keyval["public"])).decode("ascii")
        )
    print("Signed content SHA-256", hashlib.sha256(md.signed_bytes).hexdigest())


def save_new(path, md):
    payload = md.to_bytes()
    with path.open("xb") as f:
        f.write(payload)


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
    describe(md)


def sign_file(file, private, expected=None):
    md = Metadata.from_file(str(file))
    check(isinstance(md.signed, Root), "Only sign root documents")
    policy(md, md.signed.version)
    check(not md.signed.is_expired(), "Expired root")
    if expected is not None:
        check(
            hashlib.sha256(md.signed_bytes).hexdigest() == expected,
            "Signed content changed",
        )
    key = signer(private.read_bytes())
    check(
        key.public_key.keyid not in md.signatures,
        "Key already signed this document",
    )
    md.sign(key, append=True)
    with tempfile.NamedTemporaryFile(dir=file.parent, delete=False) as tmp:
        tmp.write(md.to_bytes())
    os.replace(tmp.name, file)


def main():
    ap = argparse.ArgumentParser()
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
    a = ap.parse_args()
    if a.cmd == "create":
        check(a.version == 1, "Use rotate for later versions")
        save_new(a.output, root_document(1, [public_key(x) for x in a.public]))
    elif a.cmd == "show":
        md = Metadata.from_file(str(a.file))
        check(isinstance(md.signed, Root), "Expected root")
        describe(md)
    elif a.cmd == "rotate":
        rotate(a.folder, a.pin, a.replace or [])
    elif a.cmd == "sign":
        sign_file(a.file, a.key)
    else:
        latest, _ = chain(a.folder, a.pin)
        print("Verified root", latest.signed.version, "expires", latest.signed.expires)


if __name__ == "__main__":
    main()
