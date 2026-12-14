# Signing keys and recovery

Use the [registry CLI](cli.md) for the file-based procedure on Windows and macOS.
This reference also describes the lower-level commands. Use one procedure for each ceremony.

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

## Signature algorithm

Ed25519 authenticates public metadata. It does not encrypt files.
Ed25519 does not provide post-quantum protection.
Two signatures from three Ed25519 keys do not change this property.
The current registry policy accepts only Ed25519.

[NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) specifies ML-DSA for post-quantum signatures.
A future migration requires compatible signers, client verifiers and a reviewed trust transition.
Deploy support to clients before a change of algorithm. Test clients with older trusted roots.
Do not use the key rotation command to change the algorithm.

## Generate three offline root pairs

Use a reviewed checkout and the [local tools](developer.md#check-the-files).
Use an isolated computer for offline operations. Install the dependencies before disconnection.
Keep each root private key under separate control.
Use encrypted storage with access limited to its custodian.
The key file contains unencrypted Base64 data. Base64 gives no protection.

The examples use PowerShell from the registry checkout.
Replace the example paths with existing private directories on encrypted storage.
Set the interpreter path in each session.

~~~powershell
$py = '.\.venv\Scripts\python.exe'
~~~

Each command below creates one private key file and prints the matching public key.
Run each command separately on the corresponding custodian's offline computer.
Do not mount all three devices on one computer.

~~~powershell
# Custodian A
& $py -m aoa keygen 'E:\AOA\root-a.key'

# Custodian B
& $py -m aoa keygen 'F:\AOA\root-b.key'

# Custodian C
& $py -m aoa keygen 'G:\AOA\root-c.key'
~~~

1. Stop if a command fails. The tool refuses an existing file or a path in this checkout.
2. Keep an encrypted recovery copy of each private key in a separate secure location.
3. Record the role, generation date and public value.
4. Give only the public output to the coordinator through an authenticated channel.
5. Test the recovery copy on an isolated computer.

### Recover a public key

The public key is a function of the private key. Do not create a second pair to recover it.
Use the same command for any of the six private key files.

~~~powershell
& $py -m aoa keygen --public-only 'E:\AOA\root-a.key'
~~~

Compare the output with the recorded public value. This command leaves the file unchanged.
The tool prints the 32 public bytes in Base64. TUF stores the same bytes as hexadecimal text.
Private keys also use Base64 encoding. Never use a private key file value as a public argument.
Never paste a private value into a terminal command, issue, commit, log or chat.

## Generate the three online pairs

Use a separate trusted administration computer. Keep root private key files offline.
Use a different private key file for each online role.

~~~powershell
$t = & $py -m aoa keygen 'H:\AOA\targets.key'
$s = & $py -m aoa keygen 'H:\AOA\snapshot.key'
$ts = & $py -m aoa keygen 'H:\AOA\timestamp.key'
~~~

The three variables contain public values. Transfer these values to the coordinator.
Only the online private key file contents go to the publication environment secrets.

## Create the initial root

On the coordinator computer, collect the six authenticated public outputs.
Use the public values in the exact order below. The command arguments are public.

~~~powershell
$r1 = Read-Host 'Public root A'
$r2 = Read-Host 'Public root B'
$r3 = Read-Host 'Public root C'
$t = Read-Host 'Public targets'
$s = Read-Host 'Public snapshot'
$ts = Read-Host 'Public timestamp'
~~~

1. Create the initial document on the coordinator computer.
2. Check the version, expiration, thresholds and six key values against the independent records.
3. Send the public document to the first custodian.

~~~powershell
New-Item -ItemType Directory -Path roots
& $py -m aoa trust create 1 roots/1.root.json $r1 $r2 $r3 $t $s $ts
& $py -m aoa trust show roots/1.root.json
~~~

The `show` command displays public keys and the SHA-256 digest of the signed content.
It does not verify signatures. This digest stays constant as custodians add signatures.
The fingerprint of the complete file changes after each signature.

Each custodian must compare the public document with the approved values before signing.
Pass the document from one custodian to the next. Keep all previous signatures.
Run the next command once on each of two separate offline computers.
Use the local path of the public document and the local private key path.

~~~powershell
# Example for custodian A. Custodian B uses the signed file and the B key.
& $py -m aoa trust show roots/1.root.json
& $py -m aoa trust sign roots/1.root.json 'E:\AOA\root-a.key'
~~~

1. Calculate the SHA-256 fingerprint of the final signed bytes.
2. Compare the fingerprint through an independent channel with the custodians.
3. Verify the root policy and signatures.
4. Commit only the complete signed public document.
5. Supply the approved initial root to the Manager developer through a trusted channel.

~~~powershell
$pin = (Get-FileHash roots/1.root.json -Algorithm SHA256).Hash.ToLowerInvariant()
& $py -m aoa trust check roots $pin
~~~

Do not change whitespace or append a newline. Keep each root version permanently.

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

A private key and its public key form a pair. Rotate both together.
A new private key file alone cannot authorize a signer.
The next signed root authorizes the new public key and removes the previous authorization.
Changing a storage password or restoring a copy of the same private key does not rotate the pair.

Check root expiration each month. Start renewal at least 60 days before expiration.
Pause publication before a change. Work on a reviewed copy of the public root history.
Load the original fingerprint from the independent trusted record.

~~~powershell
$pin = Read-Host 'Trusted ROOT_PIN'
& $py -m aoa trust check roots $pin
~~~

Stop if verification fails. The commands below require a valid current root.
The examples start from version 1. Select one procedure for each change.
The tool creates the next numbered file and keeps the previous files unchanged.
The folder must contain only approved root versions before you start.

### Replace an online pair

1. Generate the new private key file on the administration computer.
2. Send only the public output to the coordinator.

~~~powershell
& $py -m aoa keygen 'H:\AOA\targets-v2.key'
~~~

On the coordinator computer, replace the public key for the selected role.

~~~powershell
$newTargets = Read-Host 'New public targets key'
& $py -m aoa trust rotate roots $pin --replace targets $newTargets
~~~

Use `snapshot` or `timestamp` for the other roles.
Repeat `--replace ROLE PUBLIC` in one command to replace multiple keys.
The command rejects previously used public keys and duplicate roles.
Complete the [approval procedure](#approve-and-activate-the-new-root) before you use the new private key file.

### Replace a root pair

For example, retire A and keep B and C.

1. Generate a fresh private key file on the new custodian's offline computer.
2. Transfer only the new public output to the coordinator.

~~~powershell
& $py -m aoa keygen 'E:\AOA\root-a-v2.key'
~~~

On the coordinator computer, replace the public value in slot A.

~~~powershell
$newA = Read-Host 'New public root A'
& $py -m aoa trust rotate roots $pin --replace root-a $newA
~~~

The root slot names are `root-a`, `root-b` and `root-c`.
B and C can approve this transition. Both belong to both sets of keys.
For replacement of all three keys, get two old signatures and two new signatures.
Do not sign with a key that you suspect is compromised.
Keep root private keys out of GitHub, including the new key.

### Renew expiration without a key change

~~~powershell
& $py -m aoa trust rotate roots $pin --renew
~~~

This command keeps all six keys. Follow the same approval procedure.

### Approve and activate the new root

1. Check the next version, expiration, policy and all six public values.
2. Compare the signed content digest through a separate authenticated channel.
3. Give the document to the first authorized custodian.
4. Pass each signed copy to the next custodian. Do not sign separate copies.
5. Collect at least two signatures from each root set. Count an unchanged signer in both sets.
6. Verify the complete chain with the original fingerprint.

~~~powershell
# Each custodian checks the content before signing. Example for B.
& $py -m aoa trust show roots/2.root.json
& $py -m aoa trust sign roots/2.root.json 'F:\AOA\root-b.key'
# C checks the copy from B and signs it on a separate computer.
& $py -m aoa trust show roots/2.root.json
& $py -m aoa trust sign roots/2.root.json 'G:\AOA\root-c.key'
# The coordinator checks the final file.
& $py -m aoa trust check roots $pin
if ($LASTEXITCODE -ne 0) { throw 'Root verification failed' }
$current = (Get-FileHash roots/2.root.json -Algorithm SHA256).Hash.ToLowerInvariant()
~~~

1. Merge the reviewed public root through a protected pull request.
2. Set each changed online secret to the new private key file contents. Set `CURRENT_ROOT_PIN` to `$current`.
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
