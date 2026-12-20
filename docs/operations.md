# Operator instructions

Use the [signing CLI](cli.md) on Windows or macOS.
See the [command specification](tuf-cli-spec.md) and the [catalog format](catalog.md).
Follow the [security policy](../SECURITY.md) to report a security problem.

## Prepare the repository

1. Check the accounts in [CODEOWNERS](../.github/CODEOWNERS).
2. Give each code owner write access.
3. Select a second reviewer for changes from the first reviewer.
4. Enable Issues and GitHub Actions.
5. Enable private vulnerability reports.
6. Create a GitHub App for the registry.
7. Give the app read and write access to Contents and Pull requests.
8. Install the app only on the registry repository.
9. Set the repository variable `REGISTRY_APP_ID` to the numeric app ID.
10. Put the complete PEM private key in the repository secret `REGISTRY_APP_KEY`.

The app creates branches and pull requests. Do not give it approval rights in branch rules.
Keep the default workflow token permissions at read access.

## Prepare the signing keys

Follow the [offline root procedure](keys.md).
Use a public repository and standard Ubuntu runners only.
The workflows skip private repositories. Do not enable paid runners or paid storage.

## Start the registry

1. Check that the GitHub App has access only to this repository.
2. Check the environment restrictions and key fingerprints.
3. Run the local checks below.
4. Get an independent review of the first revision.
5. Make the approved revision the default branch `main` when you have permission to publish.
6. Run **Registry checks** from the Actions page.
7. Require pull requests and code owner approval for `main`.
8. Require the `validate` check and an up-to-date branch.
9. Cancel previous approvals when a pull request changes.
10. Block force pushes, branch deletion and bypasses.
11. Keep the repository variable `CATALOG_PUBLISH_ENABLED` unset during setup.
12. Verify the approved root, both fingerprints and the publication environment.
13. Set the repository variable `CATALOG_PUBLISH_ENABLED` to `true` only when ready to publish.
14. Run **Publish catalog** on main. Check the first [signed catalog](catalog.md).
15. Test the issue procedure with a test release before you accept production requests.

Use the [developer instructions](developer.md#check-the-files) to install the tools.

~~~powershell
.\.venv\Scripts\python.exe -m unittest -v
.\.venv\Scripts\python.exe -m aoa registry audit
~~~

## Review a request

1. Check the original issue event and the identity of the requester.
2. For removal, confirm the request with the repository owner or document the moderation decision.
3. Check the bot identity and the changed paths in the pull request.
4. Compare `entry.json` with the manifest at `manifestCommit`.
5. Compare the release tag, commit, asset ID and digest with the GitHub release.
6. Compare the package contents with the source files at the release commit.
7. Examine all new and changed scripts and binary resources.
8. Check the license text and the licenses of all included components.
9. Check the configuration directories, conflicts, external links and rendered documents.
10. Check the results of the `validate` job.
11. Approve the request only if all checks are satisfactory.
12. Check the catalog after the merge.

The bot writes files only in `addons/<id>/`.
The file `files.json` gives the digest for each package file.
The manifest reference in `entry.json` contains the path and SHA-256 of the source file.
Resolve all source paths relative to `repository` at `manifestCommit`, including for metadata updates.
`packageFields` hashes the package settings used to check metadata requests.
`resources.json` maps document and image paths to source SHA-256 digests and the license path to the UTF-8 text digest without a BOM.
It also records prior package versions and their file hashes. The current file inventory appears only in `files.json`.
The release ID identifies the notes. `notesDigest` covers the sanitized HTML.
`aoa registry audit` checks the local records. The pull request check fetches changed entries and verifies their sources and release assets.
A metadata request keeps the previous release commit.
A removal request sets `enabled` to false and keeps the ID.

Do not approve a package if you cannot verify its contents.
Close an obsolete pull request before you process a replacement request.
Follow the [security procedure](../SECURITY.md) for a suspect release.

## Monitor publication

The workflow runs after a push to `main` and each day at 04:17 UTC.
The scheduled run renews the catalog. It does not search for addon updates.
The publisher fetches active sources at their reviewed commits and checks all digests before signing.
If a source is missing or release notes have changed, restore the reviewed content or review an update before retrying.
Only the published catalog contains full manifests and rendered resources.
Check the expiry date after each publication.
If publication fails, correct the cause and start a new **Publish catalog** run on `main`.
Do not reuse a serial number. Do not publish an incomplete draft.
Keep the workflow run number above the last published serial when you replace the workflow.

## Repository layout

| Path | Purpose |
| --- | --- |
| `src/aoa/cli/` | Parse commands and display results. |
| `src/aoa/tuf/` | Manage keys, root metadata, signatures, rotation and verification. |
| `src/aoa/registry/` | Process issues, check installation conflicts, assemble the catalog and verify releases. |
| `src/aoa/github.py` | Read GitHub responses and release assets. |
| `src/aoa/manifest.py`, `packages.py`, `resources.py` | Validate manifests and packages. Clean documents and images. |
| `tests/fixtures/` | Generate test packages and mock GitHub responses. |
| `schemas/`, `policies/`, `examples/` | Store the registry contracts, policies and examples. |

Run `aoa --help` or `python -m aoa --help` after installation.
Use `aoa tuf status` for signing and `aoa registry audit` for catalog checks.
The source launcher still accepts `python aoa.py status` with the local virtual environment.
Run registry operations from the checkout or a subdirectory.
The installed wheel includes the schema for standalone manifest checks.
Build the wheel under `work/` to keep `dist/` available for catalog publication.

~~~sh
python -m pip wheel --no-deps --wheel-dir work/wheels .
~~~

## Check a registry change

Use Python 3.14 in a virtual environment. Run the commands from the repository root.
Install Go for the workflow check. The first run downloads actionlint.

~~~sh
python -m pip install --only-binary=:all: -r requirements-dev.txt -e .
python -m pip check
python -m ruff check .
python -m ruff format --check .
python -m mypy
go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.9 -shellcheck="" -pyflakes=""
python -m unittest
aoa registry audit
~~~

The pull request job runs these checks on Ubuntu.
Use the runtime requirements for publication and offline signing.

## Update download counts

The Download statistics workflow runs each day at 02:22 UTC.
When an entry changes on main, the workflow checks new and updated addons.
The workflow also checks addons that have no count from a successful run.
To check all addons now, select **Actions**, **Download statistics**, and
**Run workflow**. Select the main branch.

The first run creates the statistics branch. Permit the workflow to write
to this branch. It uses the GitHub token for the job. It does not use the
publication environment or a signing key.

The branch contains only `downloads.json`. The `addons` object maps each
addon UUID to its download count. The `versions` object gives the last
version that the workflow checked successfully in this run or kept from
an earlier run. The `updatedAt` field gives the time of the run in UTC.

The workflow adds the counts for the package files in all public releases,
including prereleases. It uses the file name from the version history if
available. Otherwise, it uses the current package name. It skips drafts,
other files, and duplicate asset IDs.

If a request fails, the workflow keeps the previous count for that addon.
If there is no previous count, the workflow omits the addon. Check the
warnings in the workflow log. If GitHub limits requests, wait for the
limit to reset. Then run the workflow again.

The catalog does not contain these counts. Use the unsigned file only
to show download counts and to sort addons.
