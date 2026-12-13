# Developer instructions

## Before you start

Use a public GitHub repository for one addon.
Supply the source code for each release.
Use an [accepted open source license](manifest.md#license).
Include source files and license notices for the components that you supply.

For a personal repository, the owner must open the first issue.
For an organization repository, ask a registry operator to submit the request.
The registry checks the numeric GitHub account ID.
An author name in the manifest does not give access.

## Prepare the manifest

1. Select one file name from this list.

   - `addon-manifest.yml`
   - `addon-manifest.yaml`
   - `addon-manifest.json`

2. Put the file in the root directory of your repository.
3. Save the file in UTF-8.
4. Enter the [manifest data](manifest.md).
5. Add all documents and images to the same commit.
6. Check the paths and the case of each character.

Do not use duplicate keys, YAML aliases, anchors or type tags.
The maximum manifest size is 64 KiB.

## Prepare the package

Use one of these layouts.
Replace `ExampleAddon` with the exact value of `name`.

~~~text
ExampleAddon.pak
  Mods/
    Addons/
      ExampleAddon/
        AddonDesc.(UIAddon).xdb
        Scripts/
          Main.lua

ExampleAddon.zip
  ExampleAddon/
    AddonDesc.(UIAddon).xdb
    Scripts/
      Main.lua
~~~

The package must use the ZIP format.
The root element of the descriptor must be `UIAddon`.
The value of `Name` must agree with the manifest.
The value of `userAddonInfo/version` must agree with the tag without the initial `v`.
For example, use `1.0.0` for tag `v1.0.0`.

Include at least one Lua source file.
Use only Lua source files, XDB files, TXT files and BIN resources.
Do not include executable files, symbolic links, encrypted files or other archives.
Do not hide the function of a script.

| Limit | Maximum |
| --- | ---: |
| Package size | 50 MiB |
| Number of entries | 10000 |
| Size of one file after decompression | 16 MiB |
| Total size after decompression | 150 MiB |

## Check the files

Use Python 3.14 and Git 2.41 or later.
The commands below use PowerShell.
Run the commands in the registry directory after the clone operation.

~~~powershell
git clone https://github.com/Allods-Open-Addons/registry.git
Set-Location registry
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt
.\.venv\Scripts\python.exe registry.py check examples/minimal/addon-manifest.json
~~~

1. Replace the example paths in the next command.
2. Replace the example tag.
3. Run the command.

~~~powershell
.\.venv\Scripts\python.exe registry.py check ../ExampleAddon/addon-manifest.json --tag v1.0.0 --package ../ExampleAddon/out/ExampleAddon.zip
~~~

The command checks the manifest and the package structure.
It gives the file count and the SHA-256 digest.
The issue workflow also checks the repository, license, documents and release asset.

## Add an addon

1. Commit the manifest and its resources.
2. Create a tag for that commit.
3. Create a GitHub release for the tag.
4. Attach the file specified in `release.asset`.
5. Publish the release.
6. Open the [integration form](https://github.com/Allods-Open-Addons/registry/issues/new?template=integration.yml).
7. Keep the title prefix.
8. Enter the repository name, for example `example/ExampleAddon`.
9. Enter the exact release tag, for example `v1.0.0`.
10. Submit the issue.

The registry accepts published prereleases.
It does not accept drafts or automatic source archives.
Use an immutable release if possible.
Do not replace the asset after you submit the issue.

The bot checks the files and opens a pull request.
The reviewer can ask for corrections.
The merge closes the issue. The next successful catalog release makes the addon available.
The addon ID is the lowercase name, for example `exampleaddon`.

## Update an addon

1. Prepare a new commit with the manifest and source files.
2. Increase the version in the descriptor.
3. Publish a new release with the new package.
4. Open the [update form](https://github.com/Allods-Open-Addons/registry/issues/new?template=update.yml).
5. Enter the addon ID and the new release tag.
6. Submit the issue.

Keep the name unchanged. Use a higher semantic version.
Use three numbers and an optional prerelease suffix, for example `v1.1.0-beta.2`.
Do not add build metadata.

## Change the catalog data

1. Commit the new text, images or links.
2. Copy the full commit ID.
3. Open the [metadata form](https://github.com/Allods-Open-Addons/registry/issues/new?template=metadata.yml).
4. Enter the addon ID and the commit ID.
5. Submit the issue.

The registry keeps the previous package.
Use the update form for changes to the package, license, configuration directories or conflicts.

## Remove an addon

1. Open the [removal form](https://github.com/Allods-Open-Addons/registry/issues/new?template=unpublish.yml).
2. Enter the addon ID.
3. Give the reason in one line.
4. Submit the issue.

The registry keeps the entry for the audit history.
Removal does not delete files from a player's computer.

## Correct a rejected request

| Message | Action |
| --- | --- |
| Invalid issue form | Use the original field names and title prefix. |
| Invalid field | Check the field path in the error message. |
| Missing digest or invalid size | Check the uploaded asset and its SHA-256 digest. |
| GitHub license mismatch | Check the license file and the SPDX identifier at the specified commit. |
| Name or version mismatch | Compare the descriptor with the manifest and the tag. |
| Not a maintainer | Ask the registered maintainer to submit the issue. |

The workflow starts only when you open an issue.
Close the incorrect issue. Submit a new issue after you correct the problem.
If the published package must change, use a new tag.
