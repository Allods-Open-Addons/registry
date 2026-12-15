# Test signing on Windows and macOS

Use this procedure only on `test/tuf-ceremony`. Never merge this branch into a release branch.
Use temporary keys. Keep all private files outside Git. Do not change GitHub secrets or publication variables.
Windows holds Root A and the three online keys. The Mac holds Root B and Root C.
This arrangement tests the procedure. The Mac alone can approve a root. Use separate devices for production.

## Prepare both computers

Use Git with SHA-256 repository support, Python 3.14 and SSH access to the repository.
Use the same reviewed CLI revision on both computers. Check for a clean working tree before each pull.
Stop if a command fails. If a push fails, inspect the remote changes. Never force a push.
Use a new private directory on each computer. Keep it outside cloud storage.
Keep each terminal open to retain the paths below.

### Windows

Use the existing checkout and its virtual environment.

~~~powershell
Set-Location 'C:\Development\Allods\registry'
git switch test/tuf-ceremony
git pull --ff-only
$env:Path = "$PWD\.venv\Scripts;$env:Path"
$keys = Join-Path $env:LOCALAPPDATA 'AOA-test-keys'
New-Item -ItemType Directory -Path $keys -ErrorAction Stop
git rev-parse --show-object-format
python -m unittest
aoa tuf status
~~~

### Mac

Run these commands from a directory that has no registry checkout.

~~~sh
git clone --branch test/tuf-ceremony git@github.com:Allods-Open-Addons/registry.git
cd registry
git rev-parse --show-object-format
python3.14 -m venv .venv
source .venv/bin/activate
python -m pip install --only-binary=:all: -r requirements.txt .
keys="$HOME/.aoa-test-keys"
mkdir -m 700 "$keys"
python -m unittest
aoa tuf status
~~~

Expect `sha256` on each computer. Before each commit, inspect the staged file names.
Only public keys and numbered root documents can go to the test branch.

## 1. Windows creates four pairs

Use a separate passphrase for each root. Keep an independent record of each full key ID.
The three online files contain unencrypted credentials.

~~~powershell
aoa tuf root generate --out "$keys\root-a.key"
aoa tuf targets generate --out "$keys\targets.key"
aoa tuf snapshot generate --out "$keys\snapshot.key"
aoa tuf timestamp generate --out "$keys\timestamp.key"
Copy-Item "$keys\root-a.key" "$keys\recovery-a.key"
aoa tuf check "$keys\recovery-a.key"
git add -- keys/root keys/targets keys/snapshot keys/timestamp
git diff --cached --name-only
git commit -m "Add four test public keys from Windows"
git push
~~~

Expect the same ID for A and its recovery copy. Keep both private files on Windows.

## 2. The Mac adds B and C

~~~sh
git pull --ff-only
aoa tuf root generate --out "$keys/root-b.key"
aoa tuf root generate --out "$keys/root-c.key"
aoa tuf list
git add -- keys/root
git diff --cached --name-only
git commit -m "Add test public keys B and C"
git push
~~~

Compare the six IDs with the records from both computers.

## 3. Windows creates version 1 and signs with A

~~~powershell
git pull --ff-only
aoa tuf list
aoa tuf root init
aoa tuf root sign roots/1.root.json --key "$keys\root-a.key"
aoa tuf status
git add -- roots/1.root.json
git diff --cached --name-only
git commit -m "Propose test root 1 with signature A"
git push
~~~

When the signing prompt appears, check the IDs, roles, expiration and threshold. Record the content SHA-256.
Type `yes` only after these checks. Expect one signature and pending approval.
Send the content digest to the other operator independently of Git.

## 4. The Mac signs with B

~~~sh
git pull --ff-only
aoa tuf status
aoa tuf root sign roots/1.root.json --key "$keys/root-b.key"
aoa tuf root verify roots/1.root.json
git add -- roots/1.root.json
git diff --cached --name-only
git commit -m "Approve test root 1 with signature B"
git push
~~~

Before confirmation, compare the content digest with the Windows record. Check the signature from A.
After verification, record the complete file SHA-256. Expect two signatures.

## 5. Windows verifies version 1 and replaces A

Compare the file SHA-256 with the Mac result before rotation.
Simulate loss of A. Leave the original and the recovery copy untouched.
Replace `OLD_ID` with the full ID of A from step 1.

~~~powershell
git pull --ff-only
aoa tuf root verify roots/1.root.json
aoa tuf root rotate OLD_ID --out "$keys\root-a2.key"
aoa tuf root diff
aoa tuf status
git add -- keys/root roots/2.root.json
git diff --cached --name-only
git commit -m "Propose replacement of test root key A"
git push
~~~

Expect a new public key and an unsigned version 2. Record the new ID and the content digest from `aoa tuf status`.

## 6. The Mac approves the replacement

Check the new ID and content digest against the Windows records. Check that B and C stay in the root role.

~~~sh
git pull --ff-only
aoa tuf root diff
aoa tuf root sign roots/2.root.json --key "$keys/root-b.key"
aoa tuf root sign roots/2.root.json --key "$keys/root-c.key"
aoa tuf root verify roots/2.root.json
git add -- roots/2.root.json
git diff --cached --name-only
git commit -m "Approve test root 2 with signatures B and C"
git push
~~~

Expect two valid signatures for each policy. Compare the complete file digest on both computers.

## 7. Windows checks the result

~~~powershell
git pull --ff-only
aoa tuf root verify roots/2.root.json
aoa tuf root list
aoa tuf check "$keys\root-a2.key"
git status --short
~~~

Expect A to be retired. Expect A2, B and C to be active. Expect a clean working tree.
Keep the results for review. No publication is necessary.
A full release audit requires a signed catalog. This procedure checks root history only.
