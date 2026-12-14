# Allods Open Addons Registry

**Test branch.** Start with [Test signing on Windows and macOS](docs/test-signing.md). Use temporary keys only. Never merge this branch.

The registry supplies a signed catalog to Allods Open Addons Manager.
Each entry identifies one package from a public GitHub release.
The registry does not install addons or run their scripts.

For registry signing, start with the [Windows and macOS CLI](docs/cli.md).
See the [signing CLI specification](docs/tuf-cli-spec.md) for commands and acceptance tests.

## Add your first addon

1. Read the [developer instructions](docs/developer.md).
2. Copy the [minimal JSON example](examples/minimal/addon-manifest.json) or the [YAML example](examples/complete/addon-manifest.yml).
3. Change the example data.
4. Check the manifest and the package.
5. Publish the release in your repository.
6. Open the [integration form](https://github.com/Allods-Open-Addons/registry/issues/new?template=integration.yml).

Do not open a pull request for an addon.
The registry bot prepares the pull request.
A reviewer must approve each change.

## Select a procedure

| Task | Reference |
| --- | --- |
| Change the package | [Update an addon](docs/developer.md#update-an-addon) |
| Change the text or images | [Change the catalog data](docs/developer.md#change-the-catalog-data) |
| Remove an entry | [Remove an addon](docs/developer.md#remove-an-addon) |
| Check a field | [Manifest fields](docs/manifest.md) |
| Configure GitHub | [Operator instructions](docs/operations.md) |
| Generate offline keys | [Three root pairs](docs/keys.md#generate-three-offline-root-pairs) |
| Get a public key again | [Public key recovery](docs/keys.md#recover-a-public-key) |
| Rotate private and public keys | [Key rotation](docs/keys.md#rotate-keys) |
| Check a catalog | [Catalog format](docs/catalog.md) |
| Report a security problem | [Security policy](SECURITY.md) |

The examples use fictitious addons. The examples do not add entries to the catalog.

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

## License

The [MIT License](LICENSE) applies to the registry software and documentation.
Each addon and its resources retain their own licenses.
