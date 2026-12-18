# Allods Open Addons Registry

This catalog helps players find and install addons with Allods Open Addons Manager.
Anyone with a GitHub account can [submit an addon](https://github.com/Allods-Open-Addons/registry/issues/new?template=integration.yml).
Use a GitHub issue for each request. You do not need to open a pull request.

## Add your first addon

### 1. Prepare your repository

Use one public GitHub repository per addon.
Include the source code and an [accepted open source license](docs/manifest.md#license).

### 2. Add a manifest

Copy the [minimal JSON example](examples/minimal/addon-manifest.json) or the [annotated YAML example](examples/complete/addon-manifest.yml) to the root of your repository.
Copy this file into the release package next to `AddonDesc.(UIAddon).xdb`. Keep its name and contents unchanged.
Use only one file. Name it `addon-manifest.json`, `addon-manifest.yml` or `addon-manifest.yaml`.

Replace the example data with your [addon information](docs/manifest.md).
Set `release.asset` to the exact name of the package you will upload.
Commit the manifest with the source code, images and documents.

### 3. Publish a GitHub release

1. [Prepare a ZIP or PAK package](docs/developer.md#prepare-the-package).
2. [Check the manifest and package](docs/developer.md#check-the-files).
3. Create a release for the commit that contains the manifest. Use a tag such as `v1.0.0` for addon version `1.0.0`.
4. Attach the package and publish the release. The automatic GitHub source archives cannot replace the package.

### 4. Submit the release URL

Open the [integration form](https://github.com/Allods-Open-Addons/registry/issues/new?template=integration.yml).
Keep the title prefix. Paste the full release URL into **Release URL** and submit the issue.

Example release URL for a fictitious addon

```text
https://github.com/example/ExampleAddon/releases/tag/v1.0.0
```

Follow the issue for review comments. If a check fails, [correct the request](docs/developer.md#correct-a-rejected-request).
After approval and merge, the addon appears in the next published catalog.

## Change an existing addon

| Task | Form | What to submit |
| --- | --- | --- |
| [Publish a new version](docs/developer.md#update-an-addon) | [Update](https://github.com/Allods-Open-Addons/registry/issues/new?template=update.yml) | The new release URL |
| [Change text, images or links](docs/developer.md#change-the-catalog-data) | [Metadata](https://github.com/Allods-Open-Addons/registry/issues/new?template=metadata.yml) | The full commit URL |
| [Remove an addon from the catalog](docs/developer.md#remove-an-addon) | [Unpublish](https://github.com/Allods-Open-Addons/registry/issues/new?template=unpublish.yml) | The repository URL and a reason |

Use **Update** for changes to the package, license or configuration directories.
Keep the installation name unchanged.

## License

The [MIT License](LICENSE) applies to the registry software and documentation.
Each addon and its resources retain their own licenses.
