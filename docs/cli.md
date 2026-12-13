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

~~~text
Private storage              Public exchange              Git and Manager
root-a.key      ----->       root-a.pub        --+
root-b.key      ----->       root-b.pub          |
root-c.key      ----->       root-c.pub          +--> roots/1.root.json
targets.key     ----->       targets.pub         |    + signatures from two root keys
snapshot.key    ----->       snapshot.pub        |
timestamp.key   ----->       timestamp.pub     --+
~~~

Each arrow indicates the creation of public data. Keep all private key files outside Git.
The CLI does not upload files, change GitHub settings or publish a release.

## Install once

Use Python 3.14. Open the registry checkout in a terminal.
Install dependencies on each trusted computer before you disconnect it.
Use the same reviewed revision on all computers.

### Windows PowerShell

~~~powershell
Set-Location 'C:\Development\Allods\registry'
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt
python aoa.py status
~~~

The CLI automatically uses the interpreter in `.venv`. You do not need to activate it.

### macOS Terminal

~~~sh
cd /path/to/registry
python3.14 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: -r requirements.txt
python3.14 aoa.py status
~~~

Replace the example checkout path. Use `python3.14` for `python` if your shell requires it.
The remaining commands are the same on both systems. Adjust storage paths for each computer.

## Generate signing key pairs

The .key file contains the private key that creates signatures. Keep this key secret.
The .pub file contains the public verification key, its role and its ID. You can share it.

Use separate encrypted devices for A, B and C. Keep their private directories under independent control.
The CLI does not encrypt the private key files. Base64 is an encoding.
Use an existing directory outside the checkout for each private location.

Run one command per offline custodian. Replace the example path with the actual mounted directory.
For example, use `"E:\AOA"` on Windows or `"/Volumes/AOA-A/Keys"` on macOS.

~~~text
python aoa.py generate root-a --private-dir "<device A>"
python aoa.py generate root-b --private-dir "<device B>"
python aoa.py generate root-c --private-dir "<device C>"
~~~

On a separate administration computer, create the three publication pairs.

~~~text
python aoa.py generate online --private-dir "<online key directory>"
~~~

Each command writes private key files in the selected directory.
It writes the matching public key files in `work/public/` in that checkout.
Keep encrypted recovery copies. Send only the .pub files to the coordinator.
Compare the displayed key IDs through an independent authenticated channel.
Use `--public-dir` to select a separate exchange directory.

To recover a missing public key file from an existing private key file, use the following command.

~~~text
python aoa.py public root-a --private-dir "<device A>"
~~~

The commands refuse to overwrite files. If generation stops, check both directories before you retry.
Use individual roles for missing online pairs. The names are `targets`, `snapshot` and `timestamp`.

## Assemble and sign the first document

1. Collect all six .pub files in the coordinator's `work/public/` directory.
2. Check the six role names and key IDs against the independent records.
3. Create the unsigned public document.

~~~text
python aoa.py status
python aoa.py init
python aoa.py status
~~~

The coordinator now has `roots/1.root.json`. It has zero signatures.
The content digest identifies the exact signing proposal. Approve it through an independent channel.
The digest stays the same when a custodian adds a signature.

1. Send the public document to A. Put it in the offline checkout under `roots/`.
2. Check the public key IDs, expiration and proposed version.
3. Run the first command below on A's computer.
4. Enter the independently approved content digest at the prompt.
5. Transfer the updated document to B. Keep A's signature.
6. Repeat the checks on B's computer.
7. Run the second command and enter the same approved digest.
8. Return the signed document to the coordinator.

~~~text
python aoa.py sign "<device A>/root-a.key"
python aoa.py sign "<device B>/root-b.key"
~~~

Each command updates the same document. Do not sign independent copies.
Use `--roots` to select a different directory for the complete public history.

## Establish trust

Run this command on the coordinator computer and on independent trusted computers during the first ceremony.

~~~text
python aoa.py verify --bootstrap
~~~

This command checks the policy and signatures. It cannot prove the identity of the first signers.
Compare the final fingerprints independently. Stop if any fingerprint differs.
The final file fingerprint includes the signatures. It differs from the content digest used for signing.

| Output | Destination |
| --- | --- |
| Signed `roots/1.root.json` | Commit to registry Git. Give the verified copy to the Manager developer for embedding. |
| `ROOT_PIN` | Permanent independent record and GitHub environment variable |
| `CURRENT_ROOT_PIN` | GitHub environment variable for the latest signed root |
| `targets.key` contents | Environment secret `TARGETS_KEY` |
| `snapshot.key` contents | Environment secret `SNAPSHOT_KEY` |
| `timestamp.key` contents | Environment secret `TIMESTAMP_KEY` |
| Three root private key files | Separate offline custody only |
| Six .pub files | Local public exchange. Git ignores the default exchange directory. |

Use the [publication environment](keys.md#configure-publication).
Never put private values in options, chat, Git or workflow logs.
For all later checks, use the original trusted fingerprint.

~~~text
python aoa.py verify --pin "<ROOT_PIN>"
~~~

## Rotate or renew

Pause publication. Check the current history with the original fingerprint.
Generate the replacement pair with a new private directory and a separate public exchange directory.
For example, replace root A on its offline device.

~~~text
python aoa.py generate root-a --private-dir "<new device>" --public-dir work/next
~~~

Give only the new `root-a.pub` to the coordinator. Put it in the coordinator's `work/next/` directory.

~~~text
python aoa.py rotate --pin "<ROOT_PIN>" --replace root-a --public-dir work/next
~~~

For a working key change, use the corresponding online role on the administration computer.
For a renewal without any key changes, use this command instead of a replacement.

~~~text
python aoa.py rotate --pin "<ROOT_PIN>" --renew
~~~

The tool creates the next numbered document. Keep the complete history on each signing computer.
Check the changes and sign the latest document with the same `sign` procedure.
For replacement of A, B and C can sign for both groups.
For a full change, obtain two old and two new signatures.
Verify the chain with `verify --pin`. Keep the original `ROOT_PIN`.
Update `CURRENT_ROOT_PIN` and the affected online secrets.
Complete the [activation checks](keys.md#approve-and-activate-the-new-root).
