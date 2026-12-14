"""Validate the signed root chain and index."""

import hashlib
import re
import tempfile
from pathlib import Path

from tuf.api.exceptions import DownloadHTTPError
from tuf.api.metadata import Metadata
from tuf.ngclient import Updater
from tuf.ngclient.fetcher import FetcherInterface

from aoa.common import check

from .history import assess, parse_document


def chain(folder, pin):
    paths = sorted(folder.glob("*.root.json"), key=lambda p: int(p.name.split(".")[0]))
    previous = None
    for v, path in enumerate(paths, 1):
        data = path.read_bytes()
        check(path.name == f"{v}.root.json", "Missing root version")
        if v == 1:
            check(hashlib.sha256(data).hexdigest() == pin, "Bootstrap pin mismatch")
        md = parse_document(data, "root")
        check(md.signed.version == v, "Root version mismatch")
        if previous:
            previous.signed.verify_delegate("root", md.signed_bytes, md.signatures)
        md.signed.verify_delegate("root", md.signed_bytes, md.signatures)
        assess(path, md, previous)
        previous = md
    if previous is None:
        raise ValueError("Missing offline root")
    check(not previous.signed.is_expired(), "Expired root")
    return previous, paths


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
