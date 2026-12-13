# Security policy

## Report a problem

Use **Security** → **Report a vulnerability** in the registry repository.
If the option is unavailable, contact a code owner privately.
Do not put confidential data in a public issue.

Include the addon ID, release tag, asset ID, package digest and catalog serial if available.
Describe the problem and the affected files.
Do not send credentials or private keys.

## Block a package

A digest identifies the reviewed bytes. It cannot establish that a script is safe.
Removal from the catalog does not block other copies of the package.

1. Stop approval of related requests.
2. Verify the affected digest against the signed index.
3. Add an object to [revoked.json](policies/revoked.json).
4. Set `id` to the addon ID.
5. Set `digest` to the complete value of `release.digest`.
6. Give a short public explanation in `reason`.
7. Get an independent review and merge the correction.
8. Verify the [new catalog](docs/catalog.md).
9. Check that the digest is in `revoked` and absent from all active entries.
10. Inform affected users.

Clients need the new catalog to receive the block.
The registry cannot remove installed files.

## Respond to a key disclosure

1. Stop publication and preserve the logs.
2. Disable the affected credentials.
3. Review changes to workflows, dependencies, tags, releases and environment permissions.
4. Follow the [recovery procedure](docs/keys.md#recover-from-a-disclosure).
5. Review the last trusted revision and serial before you restart publication.

A malicious approved package can have a valid signature. Review the source and the actual release files.
A compromised signing runner can use all three online credentials. Keep all root keys offline.
