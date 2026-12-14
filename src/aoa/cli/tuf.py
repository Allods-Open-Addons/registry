"""Prepare and sign the registry root."""

import argparse
import hashlib
import json
from pathlib import Path

from tuf.api.metadata import Metadata, Root

from aoa.common import check
from aoa.paths import ROOT as BASE
from aoa.tuf import keys, metadata
from aoa.tuf.rotation import rotate
from aoa.tuf.signing import sign_file
from aoa.tuf.verification import chain

PUBLIC = BASE / "work" / "public"
ROOTS = BASE / "roots"


def exchange(role, value):
    return dict(role=role, public=value, keyid=keys.public_key(value).keyid)


def read_public(folder, role):
    file = folder / f"{role}.pub"
    data = json.loads(file.read_bytes())
    check(
        isinstance(data, dict) and data == exchange(role, data.get("public", "")),
        f"Wrong role or invalid public key in {file}",
    )
    return data["public"]


def generate(args):
    roles = metadata.ONLINE if args.role == "online" else [args.role]
    private = args.private_dir.expanduser().resolve()
    public = args.public_dir.resolve()
    check(
        private.is_dir(), "Select an existing private directory on an encrypted device."
    )
    check(not private.is_relative_to(BASE), "Keep private keys outside the checkout.")
    check(
        private != public,
        "Use separate directories for private keys (.key) and public keys (.pub).",
    )
    public.mkdir(parents=True, exist_ok=True)
    for role in roles:
        key = private / f"{role}.key"
        pub = public / f"{role}.pub"
        if args.command == "public":
            check(key.is_file(), f"Missing {key}")
        else:
            check(
                not key.exists(),
                f"{key} exists. Use the public command to export the matching public key.",
            )
        check(not pub.exists(), f"{pub} exists. Choose a different --public-dir.")
    for role in roles:
        key = private / f"{role}.key"
        pub = public / f"{role}.pub"
        value = keys.load_or_create(key, args.command == "public")
        data = exchange(role, value)
        with pub.open("x", encoding="utf8", newline="\n") as out:
            json.dump(data, out, indent=2)
        print(f"{role}   {data['keyid']}")
        print(
            "  Private key (.key):",
            key,
            "(keep offline)"
            if role.startswith("root-")
            else f"(publication secret {role.upper()}_KEY)",
        )
        print("  Public key (.pub):", pub, "(give this file to the coordinator)")


def versions(folder):
    return sorted(folder.glob("*.root.json"), key=lambda f: int(f.name.split(".")[0]))


def inspect_root(folder):
    files = versions(folder)
    check(files, "No root yet. Collect all six public keys (.pub) and run init.")
    file = files[-1]
    md = Metadata.from_file(str(file))
    check(
        isinstance(md.signed, Root)
        and file.name == f"{len(files)}.root.json"
        and md.signed.version == len(files),
        "Check the numbered root history.",
    )
    root_keys = metadata.slots(md)
    digest = hashlib.sha256(md.signed_bytes).hexdigest()
    print("Public trust document:", file)
    print("Expires:", md.signed.expires)
    for role, key in root_keys.items():
        print(f"  {role:10} {key.keyid}")
    print("Content SHA-256 (compare before signing):", digest)
    groups = {"proposed": md}
    if len(files) > 1:
        groups["previous"] = Metadata.from_file(str(files[-2]))
    allowed = set()
    for label, doc in groups.items():
        metadata.policy(doc, len(files) - (label == "previous"))
        ids = doc.signed.roles["root"].keyids
        allowed.update(ids)
        count = 0
        for kid in ids:
            if kid in md.signatures:
                doc.signed.keys[kid].verify_signature(
                    md.signatures[kid], md.signed_bytes
                )
                count += 1
        print(f"Valid {label} root signatures: {count} of 2 required")
    check(set(md.signatures) <= allowed, "Unknown root signer")
    return file, md, digest, allowed


def status(args):
    if versions(args.roots):
        inspect_root(args.roots)
        print("Use verify to check the chain against a trusted fingerprint.")
        return
    print("Public keys (.pub) in", args.public_dir)
    missing = []
    for role in metadata.SLOTS:
        if (args.public_dir / f"{role}.pub").is_file():
            print(
                f"  {role + '.pub':16} {keys.public_key(read_public(args.public_dir, role)).keyid}"
            )
        else:
            missing.append(role)
            print(f"  {role + '.pub':16} missing")
    print(
        "Place the missing public keys here. Keep private keys (.key) outside the repository.\nFor a new key pair, run: aoa tuf generate --help"
        if missing
        else "Next: aoa tuf init"
    )


def run(argv=None):
    parser = argparse.ArgumentParser(
        prog="aoa tuf",
        description=__doc__,
        epilog="Start with status. Use COMMAND --help for options.",
    )
    sub = parser.add_subparsers(dest="command")
    defaults = argparse.ArgumentParser(add_help=False)
    defaults.add_argument(
        "--public-dir",
        type=Path,
        default=PUBLIC,
        help="Directory for public keys (.pub). Default: work/public",
    )
    roots = argparse.ArgumentParser(add_help=False)
    roots.add_argument(
        "--roots", type=Path, default=ROOTS, help="Public root history (default: roots)"
    )
    for cmd, help_text in [
        ("generate", "Generate a signing key pair (.key and .pub)"),
        ("public", "Export the public key (.pub) from an existing private key (.key)"),
    ]:
        p = sub.add_parser(cmd, parents=[defaults], help=help_text)
        p.add_argument(
            "role",
            choices=(*metadata.SLOTS, "online"),
            help="online selects targets, snapshot and timestamp",
        )
        p.add_argument(
            "--private-dir",
            type=Path,
            required=True,
            help="Directory for private signing keys (.key) outside the repository",
        )
    sub.add_parser(
        "status",
        parents=[defaults, roots],
        help="List missing public keys or show the latest root",
    )
    sub.add_parser(
        "init",
        parents=[defaults, roots],
        help="Combine six public keys into unsigned 1.root.json",
    )
    p = sub.add_parser("sign", parents=[roots], help="Add one offline root signature")
    p.add_argument("key", type=Path, help="Path to the private root file")
    p.add_argument(
        "--digest", help="Independently approved SHA-256 of the signed content"
    )
    p = sub.add_parser(
        "verify", parents=[roots], help="Check public root history and report pins"
    )
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--pin", help="Trusted SHA-256 of the complete signed first root"
    )
    group.add_argument(
        "--bootstrap",
        action="store_true",
        help="First ceremony only. Compare output independently.",
    )
    p = sub.add_parser(
        "rotate", parents=[roots, defaults], help="Prepare the next public root"
    )
    p.add_argument("--pin", required=True)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--replace", nargs="+", choices=metadata.SLOTS)
    group.add_argument("--renew", action="store_true")
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return
    if args.command in ("generate", "public"):
        generate(args)
        return
    folder = args.roots.resolve()
    if args.command == "status":
        status(args)
    elif args.command == "init":
        check(not versions(folder), "Root history exists. Use rotate.")
        public_keys = [
            keys.public_key(read_public(args.public_dir, role))
            for role in metadata.SLOTS
        ]
        folder.mkdir(parents=True, exist_ok=True)
        metadata.save_new(
            folder / "1.root.json", metadata.root_document(1, public_keys)
        )
        inspect_root(folder)
    elif args.command == "sign":
        file, _, digest, allowed = inspect_root(folder)
        check(
            not args.key.resolve().is_relative_to(BASE),
            "Keep private keys outside this checkout.",
        )
        check(
            keys.signer(args.key.read_bytes()).public_key.keyid in allowed,
            "This key is not an authorized root key.",
        )
        expected = (
            args.digest
            or input("Enter the independently approved content SHA-256: ").strip()
        )
        check(expected.lower() == digest, "Content digest mismatch")
        sign_file(file, args.key, digest)
        print("Signed. Transfer this updated public document to the next custodian.")
        inspect_root(folder)
    elif args.command == "rotate":
        replacements = [
            (r, read_public(args.public_dir, r)) for r in args.replace or []
        ]
        rotate(folder, args.pin.lower(), replacements)
        inspect_root(folder)
    else:
        if args.bootstrap:
            check(len(versions(folder)) == 1, "Use --pin after the first ceremony.")
            pin = hashlib.sha256((folder / "1.root.json").read_bytes()).hexdigest()
            print(
                "Initial setup only. Confirm this fingerprint independently before trust."
            )
        else:
            pin = args.pin.lower()
        _, files = chain(folder, pin)
        inspect_root(folder)
        print("ROOT_PIN=" + pin)
        print("CURRENT_ROOT_PIN=" + hashlib.sha256(files[-1].read_bytes()).hexdigest())
