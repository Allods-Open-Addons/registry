# Operator instructions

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
11. Check the first [signed catalog](catalog.md).
12. Test the issue procedure with a test release before you accept production requests.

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
The file `resources.json` contains the license data, documents and images.
A metadata request keeps the previous release commit.
A removal request sets `enabled` to false and keeps the ID.

Do not approve a package if you cannot verify its contents.
Close an obsolete pull request before you process a replacement request.
Follow the [security procedure](../SECURITY.md) for a suspect release.

## Monitor publication

The workflow runs after a push to `main` and each day at 04:17 UTC.
The scheduled run renews the catalog. It does not search for addon updates.
Check the expiry date after each publication.
If publication fails, correct the cause and start a new **Publish catalog** run on `main`.
Do not reuse a serial number. Do not publish an incomplete draft.
Keep the workflow run number above the last published serial when you replace the workflow.
