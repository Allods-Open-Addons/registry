# Registry signing CLI integration specification

**Draft 1.0 for implementation review.** The examples specify the proposed interface.
Use the [current CLI procedure](cli.md) to run the existing code.

## Scope

The administrative CLI prepares keys and signs or verifies registry metadata on Windows and macOS.
Run `aoa` or `python -m aoa` from a registry checkout.
Both entry points must give the same results. Use free dependencies and standard public repository runners only.

The CLI reads explicit inputs and repository files. It has no machine identity or local trust store.
A new checkout must work without registration. Do not create a user profile or remember key locations.
No command commits, pushes, uploads credentials or changes GitHub settings.
Only an explicit `--remote` request can read GitHub.

The CLI checks consistency within the supplied history. It cannot authenticate a complete replacement of that history.
The operators approve the first root independently. The publication job enforces its approved fingerprints.
The future Manager needs an authenticated initial root and persistent update state. These are separate client requirements.

## Integration boundaries

| Component | Current implementation | Target |
| --- | --- | --- |
| Signing commands | `aoa tuf status` | `aoa tuf` with explicit role subcommands |
| Public exchange | `work/public/<slot>.pub` outside Git | Tracked `keys/<role>/<keyid>.pub` |
| Root private key | Raw bytes in Base64 | Encrypted PKCS#8 PEM |
| Signing | Latest root selected automatically | Explicit document and signer |
| Root verification | `--bootstrap` or `--pin` | Automatic history discovery and a clear verification scope |
| Publication | `aoa registry publish` and GitHub Actions | Keep the release layout and independent CI checks |

Reuse the TUF library for signing, serialization and verification.
Keep the [catalog format](catalog.md) and [addon submission process](developer.md) compatible.
Addon authors need no registry signing key.

## Files and roles

| Role | Private key location | Signatures required | Signed document | Maximum validity |
| --- | --- | --- | --- | --- |
| `root` | Three separate offline custodians | Any two of three | `roots/N.root.json` | 365 days |
| `targets` | Environment secret `TARGETS_KEY` | One | `dist/targets.json` | 30 days |
| `snapshot` | Environment secret `SNAPSHOT_KEY` | One | `dist/snapshot.json` | 14 days |
| `timestamp` | Environment secret `TIMESTAMP_KEY` | One | `dist/timestamp.json` | 7 days |

Use Ed25519 and separate keys for each role. This policy has no post-quantum protection.
Root A, B and C identify custodians in examples. They have equal authority.
Use `targets` in all commands. Do not assign privileges through file names.

- Store one public TUF key object in each `keys/<role>/<keyid>.pub` file.
- Include `keytype`, `scheme` and `keyval.public` in the object. Use lowercase hexadecimal for the Ed25519 public bytes.
- Compute the ID with the existing securesystemslib key function. It hashes the canonical public key object with SHA-256.
- Verify the full 64-digit ID against the file name and each root reference.
- Accept an unambiguous hexadecimal prefix of at least eight digits for interactive lookup. Reject ambiguous input.
- Retain old public keys and all numbered roots. Never overwrite an approved root.
- Keep all private keys outside Git. Reject paths into the checkout after path resolution.
- Store root keys as encrypted PKCS#8 PEM. Prompt twice without echo on creation. Reject empty or unequal passphrases.
- Preserve the online secret format for unattended publication. Base64 encodes 32 raw private bytes and gives no encryption.
- Never print private bytes or passphrases. Do not accept them as command arguments or include them in logs.

## Command contract

Replace ROLE with `root`, `targets`, `snapshot` or `timestamp`. Brackets indicate optional arguments.
A directory output must exist. A file output must have an existing parent.
A directory receives `<keyid>.key` or `<keyid>.pub`. Refuse to overwrite an existing key.
Validate both destinations before writing. Report any partial result and preserve the private key for public export.

~~~text
aoa tuf ROLE generate --out PATH
aoa tuf ROLE public PRIVATE_KEY [--out PATH]
aoa tuf ROLE list
aoa tuf ROLE info KEYID
aoa tuf check PRIVATE_KEY
aoa tuf ROLE passwd PRIVATE_KEY
aoa tuf ROLE rotate KEYID --out PATH
~~~

| Action | Required behavior |
| --- | --- |
| `generate` | Create one pair. Write the private key and the tracked public key. Report both paths, role and full ID. |
| `public` | Derive the same public key without changing the private key. Default to the tracked path. Accept an identical existing export. |
| `list` | Show ID, role and state. Use Pending for candidates, Active for approved keys and Retired for removed keys. |
| `info` | Resolve the tracked path from role and ID. Show public data and root history only. |
| `check` | Derive the ID, sign temporary data and verify the signature. Report the matching role and state or Unknown. Write nothing. |
| `passwd` | Re-encrypt a protected key. Reopen the temporary result and check its ID before atomic replacement. Preserve the original on failure. |
| `rotate` | Check the active ID and role. Generate a fresh pair and prepare the next unsigned root in one operation. |

Derive active membership from the latest fully verified root. An unsigned proposal cannot activate a key.
A password change leaves the key ID unchanged. Update recovery copies separately.
Reject `passwd` for raw online credentials. Rotate a disclosed key even if its password changed.
Do not require the old private key for rotation. Reject a second pending root or a reused key.

~~~text
aoa tuf root init
aoa tuf targets init --serial N
aoa tuf snapshot init
aoa tuf timestamp init
aoa tuf ROLE sign DOCUMENT --key PRIVATE_KEY
aoa tuf ROLE sign DOCUMENT --key-env VARIABLE
aoa tuf ROLE verify DOCUMENT
aoa tuf ROLE diff [OLD NEW]
aoa tuf root renew [--expires 365d]
~~~

- Root initialization requires exactly three root keys and one key for each online role.
- Reject duplicate key material, wrong roles, invalid IDs or existing root history.
- Write unsigned `roots/1.root.json` with an empty signatures array.
- Targets initialization reads the prepared index and referenced resources from `dist/`. Require a matching positive index serial.
- Snapshot initialization requires verified, signed targets. Timestamp initialization requires a verified, signed snapshot.
- Use the same serial for the three online documents. Record the exact length and SHA-256 of each referenced file.
- Require exactly one signer source. Permit `--key-env` only for online roles.
- Show the exact document, version, signer, thresholds, expiration and changes before signing a root.
- Sign the canonical bytes of `signed`. Append one `{keyid, sig}` record to `signatures` in the same JSON file.
- Reject a duplicate or unauthorized signer. Preserve earlier valid signatures. Abort if the content changes during approval.
- Report pending signatures separately from verification success. Never release a pending document.
- Compare role membership, versions, thresholds, expiration and referenced files with `diff`. With no paths, use the latest two available versions.
- Fail clearly if either comparison input is missing. Do not fetch history automatically.
- Renewal creates version N+1 with the same keys and a new expiration. Require fresh signatures.

### Verification

Follow the [TUF root update rules](https://theupdateframework.github.io/specification/latest/).
For `verify roots/N.root.json`, discover versions 1 through N in the same directory.
Stop at the requested version. Reject missing versions, invalid signatures, duplicate IDs and file name mismatches.
Check version 1 against its own root policy. Check every successor against both the previous and proposed root policies.
Count each distinct valid signature once per policy. Unchanged keys can satisfy both policies.
Allow expired intermediate roots for history traversal. Reject an expired final root for current use.
Verify online metadata against the accepted root. Check referenced versions, lengths, digests and expiration.

Report the version, role, valid signer IDs, counts and failing checks.
Show the scope as `Repository history only. Initial root identity not verified.`
Do not claim that a consistent checkout proves freshness or ownership.
The administrative interface has no `trust`, `--bootstrap`, `--pin` or `--previous`.
Keep `ROOT_PIN` and `CURRENT_ROOT_PIN` in the protected publication environment.
They identify the complete signed first and current root files. They differ from the digest of the signed content.

### Diagnostics

~~~text
aoa tuf list
aoa tuf status [--remote]
aoa tuf audit [--remote]
~~~

Local status reads tracked keys, root history and available release files. Report missing components and the next action.
Do not scan devices for private keys. Remote status reads one published release and identifies its source.
Audit verifies the complete history and release. Check tracked files for private key material without printing matches.
An incomplete release must fail a release audit. Root verification remains available before the first release.

Support `--help`, `--version`, `--json`, `--no-color` and `--dry-run` for applicable operations.
A dry run must not generate secrets or modify files. Use stdout for results and stderr for errors.
Proposed exit codes are 0 for success, 1 for failed checks, 2 for invalid usage and 3 for unavailable inputs or services.

## Three device acceptance scenario

Use one branch named `security/root-v1`. Install the same reviewed CLI revision on each device.
Exchange only public data through the branch. Keep a separate trusted copy of the signing tools.
The examples assume existing encrypted storage and a clean checkout.

1. On Mac A, run `aoa tuf root generate --out /Volumes/A/root-a.key`.
2. Commit its public key and push the branch.
3. On Mac B, fetch the branch and run `aoa tuf root generate --out /Volumes/B/root-b.key`.
4. Commit its public key and push the branch.
5. On Windows, update the branch and run these commands.

~~~powershell
aoa tuf root generate --out E:\AOA\root-c.key
aoa tuf targets generate --out H:\AOA\targets.key
aoa tuf snapshot generate --out H:\AOA\snapshot.key
aoa tuf timestamp generate --out H:\AOA\timestamp.key
aoa tuf list
aoa tuf root init
~~~

6. Compare all six IDs with the independent generation records.
7. Commit only the new public keys and `roots/1.root.json`. Push the branch.
8. On Mac A, fetch the approved proposal. Check its contents before signing.
9. Run `aoa tuf root sign roots/1.root.json --key /Volumes/A/root-a.key`.
10. Commit the signed document and push it. Expect one signature.
11. On Mac B, fetch the copy with A's signature. Check the same signed content digest.
12. Run `aoa tuf root sign roots/1.root.json --key /Volumes/B/root-b.key`.
13. Commit the updated document and push it. Expect two signatures.
14. On Windows, fetch the final copy and run `aoa tuf root verify roots/1.root.json`.
15. Compare the complete signed file fingerprint independently before approval.
16. Configure the [publication environment](keys.md#configure-publication). Merge the reviewed branch and check the [release](catalog.md).

## Release gates

- Test both entry points on Windows and macOS with temporary keys and paths that contain spaces.
- Verify that a new checkout can check signatures offline without a private key or a local profile.
- Confirm that a second signature keeps the first signature valid. Reject a second signature from the same key.
- Reject a modified payload, a missing predecessor, an expired final root and a transition with only one valid threshold.
- Rotate A after loss of its private key. Confirm that B and C can approve the change.
- Replace all root keys. Require two old and two new signatures.
- Test a wrong password, interrupted replacement, duplicate output and recovery from an encrypted copy.
- Reject a release if the publication fingerprints differ, even when the substituted chain is internally consistent.
- Test a complete issue, review, merge, release and package verification with a fictitious addon.
- Follow the [incident procedure](../SECURITY.md) if credentials leak. Stop automatic recovery after loss of the root threshold.
