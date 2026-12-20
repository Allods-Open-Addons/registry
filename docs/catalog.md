# Catalog format

The registry uses [TUF](https://theupdateframework.github.io/specification/latest/).
Each release has a tag of the form `catalog-<serial>`.
Use one release for each download session. Retry the entire refresh if publication changes during a download.

| File | Function |
| --- | --- |
| `N.root.json` | Each numbered root from 1 to the current version |
| `timestamp.json` | Authenticity and freshness of the snapshot |
| `snapshot.json` | Version, length and digest of the targets metadata |
| `targets.json` | Length and SHA-256 digest of the index and each resource file |
| `index.json` | Catalog entries and revocations |
| `resources-<id>.json` | License data, sanitized HTML and Base64 PNG images |

The files above are release artifacts. The [registry checkout](operations.md#review-a-request) stores source references and hashes.
During publication the resource digest in each index entry is computed over the generated resource file distributed with that release.

## Index fields

| Field | Meaning |
| --- | --- |
| `schema` | Catalog format number. This version uses 1. |
| `serial` | Positive publication number. Gaps are possible. |
| `revision` | Full Git commit ID of the registry |
| `created`, `expires` | UTC times in ISO 8601 format. The validity period is 30 days. |
| `revoked` | List of blocked package digests with addon IDs and reasons |
| `addons` | Active entries without blocked packages |

Each entry includes the source repository, numeric account IDs, manifest, manifest commit and release data.
The field `resources` gives the SHA-256 digest of the resource file.
The field `files` gives the digest of the file inventory in the registry repository.
The fields `docs` and `images` in the resource file use repository paths as keys.
Each registry digest has the prefix `sha256:` and 64 lowercase hexadecimal digits.


The registry uses UUIDv5 with the standard URL namespace.
The input is `https://api.github.com/repositories/<decimal repository ID>`.
The first integration pull request contains this ID. The merge makes the ID official.
The same numeric repository ID always gives the same UUID.
This ID identifies the repository. It gives no permission to publish.
Check owner changes separately. Never move an existing entry to a different repository ID.

The references object can contain a replacement ID.
The incompatible list contains IDs with the same installation directory or PAK file.
Check the list and the actual game directory before each installation or update.

## Check a downloaded release

1. Put all release files in `dist`.
2. Get the initial root from an independent trusted copy of the Manager distribution.
3. Set `$trusted` to the path of that local root file.
4. Run this command for a first check.

~~~powershell
.\.venv\Scripts\python.exe -m aoa registry verify $trusted
~~~

For a later check, add `--last N --previous-digest sha256:HEX` with the last accepted serial and index digest.
The command checks one release in a temporary TUF directory. It does not save trust state or download packages.
Never use a root from the unverified download as the initial trust anchor.

## Manager requirements

1. Use a TUF client with persistent metadata and an embedded trusted root.
2. Keep the highest trusted root, timestamp, snapshot and targets versions across restarts.
3. Reject expired metadata, rollback attempts and changes to an accepted index at the same serial.
4. Verify the index as a TUF target before use.
5. Require the catalog serial to match the targets version.
6. Check the schema, creation time, expiration and revocations.
7. Check each resource against the approved index before display.
8. Save the index, digest and serial together.
9. Download each approved package to a temporary file over HTTPS.
10. Check the size and SHA-256 digest against the approved entry before installation.
11. Block revoked digests during installation and recovery.
12. Stop on a failed check. Keep scripts disabled in the document viewer.
