# Registry CLI for Windows and macOS

## What is 1.root.json?

The file `roots/1.root.json` is the first public list of trusted registry keys and signing rules.
The number 1 is the version of this list. The file contains all six public keys.
It identifies the role of each key and the number of signatures each role needs.
It includes an expiration date. The custodians add their signatures to this same file.
The file contains no private keys, packages or addon entries.

The Manager needs an independently verified copy of the first signed file.
An attacker could supply a different first file with valid signatures from the attacker's own keys.
Never establish initial trust from an unverified download.

## Install once

Use Python 3.14. Open the registry checkout in a terminal.
Install dependencies on each trusted computer before you disconnect it.
Use the same reviewed revision on all computers.

### Windows PowerShell

~~~powershell
Set-Location 'C:\Development\Allods\registry'
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt .
.\.venv\Scripts\aoa.exe tuf status
~~~

Activate the virtual environment or use the full executable path for each command.

### macOS Terminal

~~~sh
cd /path/to/registry
python3.14 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: -r requirements.txt .
.venv/bin/aoa tuf status
~~~

Replace the example checkout path. Activate the environment or use the full executable path.
The remaining commands are the same on both systems. Adjust storage paths for each computer.

## Start on three computers

Use a reviewed copy of the CLI on each computer.
Keep the private keys on separate encrypted devices.
Use one branch for public files. Get the latest revision before each change.
Do not execute code from the exchange branch on a signing device.

### Mac A

1. Connect the first device.
2. Run the command below.
3. Enter the new passphrase twice. Keep it separate from the device.
4. Record the full key ID independently.
5. Commit only the new file in `keys/root/`. Share the branch.

~~~sh
aoa tuf root generate --out /Volumes/A/root-a.key
~~~

### Mac B

Get the branch. Repeat the procedure with a different device and passphrase.

~~~sh
aoa tuf root generate --out /Volumes/B/root-b.key
~~~

### Windows

Get both public keys. Use a separate device for Root C.
Use protected temporary storage for the three online keys.
The online files contain unencrypted Base64 credentials. Do not display their contents.

~~~powershell
aoa tuf root generate --out E:\AOA\root-c.key
aoa tuf targets generate --out H:\AOA\targets.key
aoa tuf snapshot generate --out H:\AOA\snapshot.key
aoa tuf timestamp generate --out H:\AOA\timestamp.key
aoa tuf list
aoa tuf root init
aoa tuf status
~~~

Check all six IDs against the independent records.
Share only the new public files under `keys/` and `roots/1.root.json`.
The initial document has an empty `signatures` array.

### Sign in sequence

1. On Mac A, get the proposal.
2. Run the first command below. Check the six IDs, thresholds and expiration.
3. Record the content SHA-256. Type `yes` only if all checks pass.
4. Share the updated root file. Expect one signature and pending approval.
5. On Mac B, get the file with the first signature.
6. Run the second command. Compare the content SHA-256 with the value from A.
7. Check the signer and all role assignments. Confirm the operation.
8. Share the same file again. Expect two signatures.

~~~sh
# Mac A
aoa tuf root sign roots/1.root.json --key /Volumes/A/root-a.key
# Mac B
aoa tuf root sign roots/1.root.json --key /Volumes/B/root-b.key
~~~

Each signature covers the canonical bytes of the `signed` object.
The CLI adds `{"keyid":"…","sig":"…"}` to `signatures` in the same file.
The content digest stays the same. The complete file digest changes after each signature.

### Verify on Windows

Get the file with both signatures. Run the command below.

~~~powershell
aoa tuf root verify roots/1.root.json
~~~

No private key is necessary. Check the complete file SHA-256 on a second trusted computer.
Use the approved file digest to [configure publication](keys.md#configure-publication).
Verification checks the supplied history. It cannot identify a complete replacement of that history.

## Check the registry

| Command | Result |
| --- | --- |
| `aoa tuf status` | Local files, key counts and next action |
| `aoa tuf list` | Public IDs, roles and states |
| `aoa tuf root info ID` | Public key data and root versions |
| `aoa tuf audit` | Git credential scan, root history and complete local release |
| `aoa tuf audit --remote` | Same checks with the latest GitHub release in temporary storage |

Use `status --remote` to see the remote source and missing files.
Before the first release, use `root verify`. A release audit fails if a required file is absent.
The Git scan checks tracked files and the index for common credential patterns.
It cannot detect every password or inspect previous commits.

Use `--json` for structured results. Prompts and errors go to stderr.
Use `--dry-run` to display the selected operation without executing it.
Use `--no-color` for plain text. All output is plain by default.
Exit codes are 0 for success, 1 for failed checks, 2 for usage errors and 3 for unavailable inputs or services.
A successful signing operation can leave a document pending. Check `approved` before use.

See the [command specification](tuf-cli-spec.md) and [key procedures](keys.md).
