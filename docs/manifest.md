# Manifest fields

Use [schema 1.0.0](../schemas/1.0.0/addon-manifest.schema.json).
The [YAML example](../examples/complete/addon-manifest.yml) includes editor instructions and comments.
The [JSON example](../examples/minimal/addon-manifest.json) contains the minimum data and an optional editor reference.
The registry selects its local schema from `schema.version`.
It does not download a schema from the manifest.

## Required fields

| Field | Instruction |
| --- | --- |
| `schema.version` | Enter the string `1.0.0`. |
| `name` | Start with a letter or a digit. Use 2 to 64 ASCII letters, digits, underscores or hyphens. |
| `status` | Select one development status from the table below. |
| `authors` | Supply 1 to 12 objects. Give each author a name. The GitHub login is optional. |
| `license` | Supply the SPDX identifier and the license file path. |
| `description.short` | Use plain text. Use a maximum of 120 characters for each language. |
| `tags` | Supply 1 to 15 different tags. Use lowercase letters without a number sign. |
| `release.asset` | Enter the exact file name. Use a .pak or .zip extension. |
| `configs` | List up to 10 directory names below data/Mods/Configs. Use [] if there are no directories. |

Use `ru` for Russian text or paths. Add `eng` for English.
Each localized object must contain `ru`.
This rule also applies to each tag, conflict reason and link title.

## Development status

| Value | Meaning |
| --- | --- |
| `experimental` | The author tests a new concept. |
| `alpha` | Some functions are not available. |
| `beta` | The author tests the main functions. |
| `stable` | The author recommends this version for normal use. |
| `maintenance` | The author corrects defects. |
| `deprecated` | The author recommends a different addon. |
| `archived` | Development has stopped. |

Use `replacement` only with `deprecated` or `archived`.
Enter the full GitHub repository URL of the replacement addon.
The status does not indicate approval by the registry.

## License

Use one SPDX identifier from this list.

- `MIT`
- `Apache-2.0`
- `BSD-2-Clause`
- `BSD-3-Clause`
- `MPL-2.0`
- `GPL-2.0-only`
- `GPL-3.0-only`

The GitHub license API must identify the same file and license.
The reviewer checks the license terms and the notices for other components.
The registry does not accept proprietary addons.

## Optional resources

Use paths from the repository root. Use forward slashes.
Do not use absolute paths, parent directories or network URLs for files.
Use HTTPS URLs only for links to external pages.

| Field | Instruction |
| --- | --- |
| `description.full` | Give localized paths to .html or .md files. |
| `assets.docs.readme` | Specify a .md or .html file. The default is README.md if it exists. |
| `changelog` | Give localized paths to the change history. |
| `assets.images.icon` | Use a 256 by 256 pixel image. Maximum size is 512 KiB. |
| `assets.images.main` | Supply the cover image. Maximum size is 3 MiB. |
| `assets.images.carousel` | List up to 10 additional images in sequence. Maximum size is 5 MiB per image. |
| `assets.docs.links` | Supply a localized title and an HTTPS URL for each link. |
| `donation` | Give a service name and an HTTPS URL for each voluntary payment service. |
| `conflicts` | Give the GitHub repository URL of the other addon and the severity. You can add a localized reason. |

Use `warning` for a possible conflict. Use `incompatible` if the manager must prevent installation.
Do not add categories or dependencies.

Use UTF-8 for documents. The maximum size is 512 KiB per document.
The registry removes scripts, forms, embedded images and custom styles from descriptions.
Use the image fields for screenshots.
Use PNG, JPEG or WebP images without animation. Each image can have up to 12 million pixels.
The registry checks Git LFS objects and converts the images to PNG.
The total resource file must not exceed 45 MiB after conversion and encoding.
## Identity and conflicts

The registry assigns a UUID to each repository. Do not put a UUID in the manifest.
Use `name` for the catalog. Set `installName` if the directory name differs from the catalog name.
Two authors can use the same catalog name.

The registry compares installation names, PAK file names and configuration directories without case sensitivity.
The manager must block simultaneous installation if two entries use the same location.
You do not need to list these conflicts.

For a known problem with another addon, copy its GitHub repository URL from the registered entry.
Use the repository home page. Omit the final slash.
The referenced addon must be active when the registry checks your release.
The registry resolves the URL to the ID for that repository.
If the other addon has no entry, describe the problem in the README until registration.

~~~yaml
conflicts:
  - repository: https://github.com/example/ExampleBook
    severity: warning
    reason:
      ru: Оба аддона показывают одно и то же уведомление
~~~

Use `incompatible` if both addons cannot operate together.
The registry applies the installation block in both directions.
