"""Construct an addon and GitHub responses without contacting the network."""

import io
import zipfile

from aoa.common import digest
from aoa.paths import ROOT

EXAMPLE = ROOT / "examples/minimal/addon-manifest.json"


def issue(kind="Integration", value="v1.0.0", author=123):
    url = "https://github.com/example/ExampleAddon"
    body = f"### Release URL\n\n{url}/releases/tag/{value}"
    if kind == "Metadata":
        body = f"### Commit URL\n\n{url}/commit/{value}"
    if kind == "Unpublish":
        body = f"### Repository URL\n\n{url}\n\n### Reason\n\n{value}"
    return dict(
        number=1,
        user={"id": author},
        title=f"[{kind}] example",
        state="open",
        body=body,
    )


DEFAULT_MANIFEST = EXAMPLE.read_bytes()


def package(
    tag="v1.0.0", prefix="ExampleAddon/", extra=None, manifest_data=DEFAULT_MANIFEST
):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(
            zipfile.ZipInfo(prefix + "AddonDesc.(UIAddon).xdb"),
            f"<UIAddon><Name>ExampleAddon</Name><userAddonInfo><version>{tag[1:]}</version></userAddonInfo></UIAddon>",
        )
        z.writestr(zipfile.ZipInfo(prefix + "main.lua"), "-- demo " + tag)
        if manifest_data is not None:
            z.writestr(zipfile.ZipInfo(prefix + "addon-manifest.json"), manifest_data)
        if extra:
            z.writestr(*extra)
    return out.getvalue()


class Fake:
    def __init__(self, repo, ref):
        self.repo = repo
        self.info = dict(id=42, owner=dict(id=123))
        self.commit = "a" * 64
        self.files = {
            "addon-manifest.json": EXAMPLE.read_bytes(),
            "README.md": b"# Example",
        }

    def get(self, p, limit):
        return self.files[p]

    def license(self, m):
        return "Test license"

    def release(self, tag, asset):
        data = package(tag, manifest_data=self.files["addon-manifest.json"])
        return data, dict(
            tag=tag,
            version=tag[1:],
            asset=asset,
            assetId=321,
            releaseId=1234,
            notes="# Release\n\n<script>test</script>",
            commit=self.commit,
            digest=digest(data),
            url=f"https://github.com/{self.repo}/releases/download/{tag}/{asset}",
        )
