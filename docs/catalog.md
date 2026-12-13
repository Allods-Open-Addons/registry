# Catalog format

Each release uses the tag `catalog-<serial>`.
The registry supplies one UTF-8 index, one binary signature and one resource file for each visible addon.
The registry does not copy the addon packages.

| File | Contents |
| --- | --- |
| `index.json` | Signed catalog data |
| `index.sig` | Raw Ed25519 signature of the exact index bytes |
| `resources-<id>.json` | License data, sanitized HTML documents and Base64 PNG images |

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
Each digest has the prefix `sha256:` and 64 lowercase hexadecimal digits.

## Check a downloaded release

1. Get the public key from a trusted source.
2. Put the index, signature and resource files from one release in `dist`.
3. Set `$publicKey` to the trusted Base64 public key.
4. Set `$last` to the highest accepted serial on this computer.
5. Use zero for the first check.
6. Run the command in the registry directory.

~~~powershell
.\.venv\Scripts\python.exe registry.py verify $publicKey --last $last
~~~

The command checks the signature, schema number, serial, expiry time and resource digests.
It does not download packages or save the serial.

## Client requirements

1. Verify the signature before you parse the index.
2. Reject an unknown schema, an expired index or a lower serial.
3. Reject different index bytes for an accepted serial.
4. Verify each resource digest before use.
5. Save the accepted index and serial together.
6. Block each revoked digest for all addons.
7. Download the exact asset at `release.url`.
8. Compare the file size and SHA-256 digest with `release.size` and `release.digest`.
9. Stop the installation if a check fails.

Keep scripts disabled in the document viewer.
Use the approved resource files for display.
Do not replace missing files with data from the default branch.
