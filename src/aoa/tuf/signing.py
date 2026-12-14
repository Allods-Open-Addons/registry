"""Sign a root or a catalog with the authorized keys."""

import hashlib

from aoa.common import check

from .keys import signer
from .online import prepare
from .verification import chain


def sign_release(folder, dist, serial, pin, secrets):
    root, paths = chain(folder, pin)
    check(
        hashlib.sha256(paths[-1].read_bytes()).hexdigest()
        == secrets["CURRENT_ROOT_PIN"],
        "Unexpected current root",
    )
    for p in paths:
        (dist / p.name).write_bytes(p.read_bytes())
    for role in ("targets", "snapshot", "timestamp"):
        md = prepare(role, dist, root, serial)
        md.sign(signer(secrets[role.upper() + "_KEY"]))
        root.signed.verify_delegate(role, md.signed_bytes, md.signatures)
        (dist / (role + ".json")).write_bytes(md.to_bytes())
