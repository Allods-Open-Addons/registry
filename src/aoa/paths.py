"""Locate the checkout independently of the Python installation."""

from pathlib import Path


def repository():
    current = Path.cwd().resolve()
    for folder in (current, *current.parents, Path(__file__).resolve().parents[2]):
        if (folder / "policies/revoked.json").is_file() and (
            folder / "schemas/1.0.0/addon-manifest.schema.json"
        ).is_file():
            return folder
    return current


ROOT = repository()
