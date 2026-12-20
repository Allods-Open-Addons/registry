# Developer instructions

## Before you start

Use a public GitHub repository for one addon.
Supply the source code for each release.
Use an [accepted open source license](manifest.md#license).
Include source files and license notices for the components that you supply.

Anyone with a GitHub account can submit a request.
Only a registry reviewer can approve a change.
Each repository supplies one addon. The registry assigns its ID automatically.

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
Replace `ExampleAddon` with the value of `installName` or its default, `name`.

~~~text
ExampleAddon.pak
  Mods/
    Addons/
      ExampleAddon/
        addon-manifest.json
        AddonDesc.(UIAddon).xdb
        Scripts/
          Main.lua

ExampleAddon.zip
  ExampleAddon/
    addon-manifest.json
    AddonDesc.(UIAddon).xdb
    Scripts/
      Main.lua
~~~

The package must use the ZIP format.
The root element of the descriptor must be `UIAddon`.
The value of `Name` must agree with the installation name.
The value of `userAddonInfo/version` must agree with the tag without the initial `v`.
For example, use `1.0.0` for tag `v1.0.0`.

Include at least one Lua source file.
Copy the manifest from the root of the tagged repository to the directory that contains the descriptor.
Keep the same file name and the same bytes. Do not change the line endings.
Include only one manifest. You can use JSON, YML or YAML.
Apart from the manifest, the package may contain only Lua source files (`.lua`),
XDB files (`.xdb`), text files (`.txt`) and binary resources (`.bin`, `.bev`, `.bsb`).

For custom sounds, include the converted FMOD event project (`.bev`) and its sound banks (`.bsb`).
In `FMODProject` XDB, reference the `.bev` file in `fmodProject` and each `.bsb` file in `fmodBanks/Item`.
Leave source audio and intermediate FMOD exports (`.fev`, `.fsb`) out of the package.

Use custom sounds sparingly. Each separate `FMODProject` can load its own copy of the same sound data into memory.
Give your project a globally unique name and keep each bank within the 4 MiB limit described in the
[Allods sound guide (Russian)](https://alloder.pro/forums/topic/6871-dobavlenie-svoih-zvukov-v-addony/).
The registry applies the same checks to `.bev` and `.bsb` files as to `.bin` files.
It does not parse FMOD data or enforce the game's bank size limit.

Before installation, the client must check the SHA-256 digest of the downloaded package.
For an installed PAK file or directory, Manager checks the file list and the SHA-256 digest of each file.
Manager reads the files in the PAK archive without writing them to disk.
The registry keeps the file digests of previous approved releases.
Manager uses these digests to identify older versions. It ignores revoked releases.
Manager does not show a modified installation. Keep configuration files outside the addon directory.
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
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt .
.\.venv\Scripts\python.exe -m aoa registry check examples/minimal/addon-manifest.json
~~~

1. Replace the example paths in the next command.
2. Replace the example tag.
3. Run the command.

~~~powershell
.\.venv\Scripts\python.exe -m aoa registry check ../ExampleAddon/addon-manifest.json --tag v1.0.0 --package ../ExampleAddon/out/ExampleAddon.zip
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
8. Paste the release URL, for example `https://github.com/example/ExampleAddon/releases/tag/v1.0.0`.
9. Submit the issue.

The registry accepts published prereleases.
It does not accept drafts or automatic source archives.
Use an immutable release if possible.
Do not replace the asset after you submit the issue.

The bot checks the files and opens a pull request.
The reviewer can ask for corrections.
The merge closes the issue. The next successful catalog release makes the addon available.
Use the update form for a registered repository. A new integration request cannot update an entry.

## Update an addon

1. Prepare a new commit with the manifest and source files.
2. Increase the version in the descriptor.
3. Publish a new release with the new package.
4. Open the [update form](https://github.com/Allods-Open-Addons/registry/issues/new?template=update.yml).
5. Enter the complete URL of the new release.
6. Submit the issue.

Keep the installation name unchanged. Use a higher semantic version.
Use three numbers and an optional prerelease suffix, for example `v1.1.0-beta.2`.
Do not add build metadata.

## Change the catalog data

1. Commit the new text, images or links.
2. Copy the full GitHub commit URL.
3. Open the [metadata form](https://github.com/Allods-Open-Addons/registry/issues/new?template=metadata.yml).
4. Enter the commit URL.
5. Submit the issue.

The registry keeps the previous package.
Use the update form for changes to the package, license or configuration directories.

## Remove an addon

1. Open the [removal form](https://github.com/Allods-Open-Addons/registry/issues/new?template=unpublish.yml).
2. Enter the repository URL.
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
| Inactive addon | Contact a reviewer before you submit a new release. |

The workflow starts only when you open an issue.
Close the incorrect issue. Submit a new issue after you correct the problem.
If the published package must change, use a new tag.
