# Registry signing keys

## Generate three offline root pairs

Follow the [three-computer procedure](cli.md#start-on-three-computers).
Each `generate` command creates one Ed25519 pair.
Use a new file path or an existing directory outside Git.
For a directory, the private file name is `<keyid>.key`.
The public file goes to `keys/<role>/<keyid>.pub`.
The ID is the SHA-256 of the canonical public key object.

Keep each encrypted PKCS#8 root key and its recovery copy secure.
Test a copy with `aoa tuf check FILE`. The command signs temporary data and checks the signature.
Use `aoa tuf root passwd FILE` to change the passphrase.
The ID stays the same. Update recovery copies separately.
The CLI rejects unencrypted root key files. Do not use an online key as a root key.

## Recover a public key

~~~sh
aoa tuf root public /Volumes/A/root-a.key
aoa tuf root list
aoa tuf root info KEYID
~~~

Replace KEYID with the full ID or a unique prefix of at least eight hexadecimal digits.
For a separate export, add `--out PATH` to `public`.
An identical export is safe to repeat. A different existing file stops the operation.
A public key cannot restore a private key.

## Configure publication

1. Create the GitHub environment `publication`.
2. Permit only the protected branch `main`.
3. Set the environment variable `ROOT_PIN` to the approved fingerprint of version 1.
4. Set `CURRENT_ROOT_PIN` to the approved fingerprint of the newest signed root.
5. Set the environment secrets `TARGETS_KEY`, `SNAPSHOT_KEY` and `TIMESTAMP_KEY` to the respective private key file contents.
6. Limit changes to the environment and workflow files to trusted reviewers.
7. Verify the [published catalog](catalog.md) on a separate computer.

Both fingerprints are equal at startup. Use lowercase hexadecimal digits without a prefix.
Never put a root private key in GitHub.
The publisher rejects a different initial root, a different current root or an incorrect online key.

## Rotate keys

Pause publication. Verify the current root and compare its file digest with the approved record.
Use a new path on a clean device. Choose one operation.

~~~sh
# Replace Root A after loss of its device
aoa tuf root rotate KEYID --out /Volumes/NewA/root-a.key

# Replace the targets key
aoa tuf targets rotate KEYID --out /Volumes/Online/targets-v2.key

# Extend the validity period with the same keys
aoa tuf root renew --expires 365d
~~~

Use the same rotation procedure for snapshot and timestamp.
Rotation generates a pair and prepares the next unsigned root.
The old private key is unnecessary. The new key stays pending until approval.
Complete one proposal before the next rotation.
Start renewal at least 60 days before expiration. An expired final root fails verification.
For an expired root, check the approved file digest and the history independently before renewal.

## Approve and activate the new root

For version 2, use these commands in sequence.
Pass the public files between the two custodians after the first signature.

~~~sh
aoa tuf root diff
aoa tuf root sign roots/2.root.json --key /Volumes/B/root-b.key
aoa tuf root sign roots/2.root.json --key /Volumes/C/root-c.key
aoa tuf root verify roots/2.root.json
~~~

Review each change before confirmation. Check both signature counts.
Two unchanged keys can satisfy both thresholds.
A complete replacement requires two old and two new signatures.
Keep every numbered root and every public key. Do not edit approved files.
Compare the new file SHA-256 independently.

1. Merge the reviewed public root through a protected pull request.
2. Set each changed online secret to the new private key file contents. Set `CURRENT_ROOT_PIN` to the approved file SHA-256.
3. Keep `ROOT_PIN` unchanged.
4. Enable publication and start a new run.
5. Check the new release from the old trusted root and a client with previous metadata.
6. Check that the new root excludes the retired public keys.
7. Retire obsolete private keys after verification. Keep every public root file.

Do not reuse a signed version. Do not remove intermediate roots.
Daily publication renews online metadata. It cannot renew an offline root.
Investigate a missed publication within 24 hours.

## Recover from a disclosure

1. Follow the [incident procedure](../SECURITY.md#respond-to-a-key-disclosure).
2. Establish a clean publication environment.
3. Replace all online keys if the publication environment was compromised.
4. Use two unaffected root keys to remove one compromised root key.
5. Revoke suspect package digests and review the latest trusted catalog.
6. Complete the rotation procedure and check recovery on an independent client.

If two root keys are compromised, stop automatic recovery.
If fewer than two trusted root keys remain available, stop automatic recovery.
Use a new trust anchor and an independently authenticated Manager distribution.
Do not use the compromised channel to establish new trust.
Previously issued metadata can remain valid until expiration. Offline clients cannot receive immediate revocations.
