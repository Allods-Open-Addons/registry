# Signing keys and recovery

Use [TUF metadata](https://theupdateframework.github.io/specification/latest/) with Ed25519 keys.
No certificate subscription, paid signing service or hosted key vault is necessary for this procedure.
The procedure protects registry downloads after installation of a trusted client.
It cannot establish the authenticity of the first Manager download.

| Role | Private keys | Required signatures | Maximum validity |
| --- | --- | --- | --- |
| Root | Three independent offline keys | Two | 365 days |
| Targets | One online key | One | 30 days |
| Snapshot | One online key | One | 14 days |
| Timestamp | One online key | One | 7 days |

All online metadata expires at or before the root expiration.
A publication job has access to all online keys. They share one security boundary.
Use separate credentials for Manager updates. Never use registry keys to sign Manager executables.

## Create the initial root

Use a reviewed checkout and the [local tools](developer.md#check-the-files).
Use an isolated computer for offline operations. Install the dependencies before disconnection.
Keep each root private key under separate control.
Use encrypted storage with access limited to its custodian.
The key file contains unencrypted Base64 data. Base64 gives no protection.

1. Run the next command separately for each key with a different private file path.
2. Keep an encrypted recovery copy of each key in a separate secure location.
3. Give only the public output to the coordinator.

~~~powershell
$py = '.\.venv\Scripts\python.exe'
& $py keygen.py $privateFile
~~~

The command refuses an existing file or a path in the checkout.
Use the three public root values for `$r1`, `$r2` and `$r3`.
Use the public targets, snapshot and timestamp values for `$t`, `$s` and `$ts`, in that order.

1. Create the initial document on the coordinator computer.
2. Check the version, expiration, thresholds and six key values against the independent records.
3. Send the public document to the first custodian.

~~~powershell
New-Item -ItemType Directory -Path roots
& $py trust.py create 1 roots/1.root.json $r1 $r2 $r3 $t $s $ts
~~~

Each custodian must compare the public document with the approved values before signing.
Pass the document from one custodian to the next. Keep all previous signatures.
Run the next command once on each of two separate offline computers.
Use the local path of the public document and the local private key path.

~~~powershell
& $py trust.py sign roots/1.root.json $privateFile
~~~

1. Calculate the SHA-256 fingerprint of the final signed bytes.
2. Compare the fingerprint through an independent channel with the custodians.
3. Verify the root policy and signatures.
4. Commit only the complete signed public document.
5. Supply the approved initial root to the Manager developer through a trusted channel.

~~~powershell
$pin = (Get-FileHash roots/1.root.json -Algorithm SHA256).Hash.ToLowerInvariant()
& $py trust.py check roots $pin
~~~

Do not change whitespace or append a newline. Keep each root version permanently.

## Configure publication

1. Create the GitHub environment `publication`.
2. Permit only the protected branch `main`.
3. Set the environment variable `ROOT_PIN` to the approved fingerprint of version 1.
4. Set `CURRENT_ROOT_PIN` to the approved fingerprint of the newest signed root.
5. Set the environment secrets `TARGETS_KEY`, `SNAPSHOT_KEY` and `TIMESTAMP_KEY` to the respective private file contents.
6. Limit changes to the environment and workflow files to trusted reviewers.
7. Verify the [published catalog](catalog.md) on a separate computer.

Both fingerprints are equal at startup. Use lowercase hexadecimal digits without a prefix.
Never put a root private key in GitHub.
The publisher rejects a different initial root, a different current root or an incorrect online key.

## Rotate keys

Check root expiration each month. Start renewal at least 60 days before expiration.
Use this procedure for expiration renewal and for each online or offline key change.

1. Pause the publication workflow.
2. Check the complete existing chain with the original trusted fingerprint.
3. Create fresh keys for the roles that must change.
4. Increase the root version by exactly one.
5. Create the new document with all six approved public values.
6. Compare the proposed fields and key values with the approved change.
7. Collect signatures from at least two current root keys and two proposed root keys.
8. Keep one signature for each distinct key. An unchanged key can count for both groups.
9. Check the complete chain with the original fingerprint.

~~~powershell
& $py trust.py create 2 roots/2.root.json $r1 $r2 $r3 $t $s $ts
# Each required custodian runs the next command on a separate offline computer.
& $py trust.py sign roots/2.root.json $privateFile
& $py trust.py check roots $pin
$current = (Get-FileHash roots/2.root.json -Algorithm SHA256).Hash.ToLowerInvariant()
~~~

1. Merge the reviewed public root through a protected pull request.
2. Replace the affected online credentials and update `CURRENT_ROOT_PIN`.
3. Keep `ROOT_PIN` unchanged.
4. Enable publication and start a new run.
5. Check the new release from the old trusted root and a client with previous metadata.
6. Confirm that the replaced key cannot sign new metadata for the new root.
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
