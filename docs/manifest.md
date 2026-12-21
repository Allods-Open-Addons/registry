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
This rule also applies to each tag and link title.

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
- `GPL-2.0-or-later`
- `GPL-3.0-only`
- `GPL-3.0-or-later`

The GitHub license API must identify the same file and license.
For GPL 2.0 and 3.0, GitHub may report `-only` or a legacy identifier
(`GPL-2.0` or `GPL-3.0`) for the standard license text
even when the author grants permission to use later versions.
In that case, declare `-or-later` for the same version in the manifest and
include an explicit grant in the README or source headers. Reviewers must
verify that grant. The catalog keeps the declared SPDX identifier.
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

The registry compares installation names and PAK file names without case sensitivity.
The manager must block simultaneous installation if two addons use the same directory or PAK file.
Shared configuration directories do not block installation. Do not declare conflicts in the manifest.
