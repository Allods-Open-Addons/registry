"""Commands for registry automation and validation."""

import argparse
import os
from pathlib import Path

from aoa.common import check, digest
from aoa.manifest import parse
from aoa.packages import inspect
from aoa.paths import ROOT
from aoa.registry.catalog import entries, load, revoked
from aoa.registry.integration import WrongForm, prepare
from aoa.registry.publication import publish, verify
from aoa.registry.recheck import recheck


def main(argv=None):
    ap = argparse.ArgumentParser(prog="aoa registry")
    sub = ap.add_subparsers(dest="action", required=True)
    p = sub.add_parser("check")
    p.add_argument("manifest", type=Path)
    p.add_argument("--package", type=Path)
    p.add_argument("--tag")
    sub.add_parser("audit")
    sub.add_parser("issue")
    p = sub.add_parser("publish")
    p.add_argument("revision")
    p.add_argument("serial", type=int)
    p = sub.add_parser("verify")
    p.add_argument("bootstrap", type=Path)
    p.add_argument("--previous-digest")
    p.add_argument("--last", type=int, default=0)
    sub.add_parser("recheck").add_argument("base")
    args = ap.parse_args(argv)
    if args.action == "recheck":
        recheck(args.base)
        return
    if args.action == "check":
        m = parse(args.manifest.read_bytes(), args.manifest.suffix)
        if args.package:
            check(
                args.tag and args.package.name == m["release"]["asset"],
                "Supply the tag and the correct package",
            )
            print(
                len(
                    inspect(
                        args.package,
                        m,
                        args.tag,
                        source=(args.manifest.name, args.manifest.read_bytes()),
                    )
                ),
                "files",
                digest(args.package.read_bytes()),
            )
        print("Valid manifest:", m["name"])
    elif args.action == "issue":
        event = load(Path(os.environ["GITHUB_EVENT_PATH"]))
        check(
            event["action"] == "opened"
            and event["sender"]["id"] == event["issue"]["user"]["id"],
            "Invalid event",
        )
        try:
            id = prepare(event["issue"])
        except WrongForm as error:
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8") as f:
                print("redirect=" + str(error), file=f)
            return
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8") as f:
            print("addon=" + id, file=f)
    elif args.action == "audit":
        print(len(entries(ROOT)), "entries;", len(revoked(ROOT)), "revocations")
    elif args.action == "publish":
        dist = ROOT / "dist"
        check(not dist.exists(), "Use a new output directory")
        pin = os.environ["ROOT_PIN"]
        publish(ROOT, dist, args.revision, args.serial, pin, os.environ)
        verify(dist, (ROOT / "roots/1.root.json").read_bytes(), args.serial - 1)
    else:
        print(
            "Verified serial:",
            verify(
                ROOT / "dist",
                args.bootstrap.read_bytes(),
                args.last,
                args.previous_digest,
            )["serial"],
        )
