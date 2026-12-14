"""Sign the catalog and verify a downloaded release."""

import json
import re
from datetime import datetime

from aoa.common import ID, check, digest
from aoa.tuf.signing import sign_release
from aoa.tuf.verification import authenticated_index

from .catalog import catalog, dump, utc


def publish(root, dist, revision, serial, pin, secrets):
    index = catalog(root, revision, serial)
    dump(dist / "index.json", index)
    for e in index["addons"]:
        data = (root / "addons" / e["id"] / "resources.json").read_bytes()
        (dist / ("resources-" + e["id"] + ".json")).write_bytes(data)
    sign_release(root / "roots", dist, serial, pin, secrets)


def verify(dist, bootstrap, last=0, previous_digest=None):
    payload, serial = authenticated_index(dist, bootstrap)
    index = json.loads(payload)
    check(
        index["schema"] == 1
        and index["serial"] == serial
        and (serial > last or (serial == last and digest(payload) == previous_digest))
        and datetime.fromisoformat(index["created"])
        <= utc()
        < datetime.fromisoformat(index["expires"]),
        "Old, inconsistent or expired catalog",
    )
    blocked = {row["digest"] for row in index["revoked"]}
    for e in index["addons"]:
        check(e["release"]["digest"] not in blocked, "Revoked package")
        check(
            re.fullmatch(ID, e["id"])
            and digest((dist / ("resources-" + e["id"] + ".json")).read_bytes())
            == e["resources"],
            "Changed resources",
        )
    return index
