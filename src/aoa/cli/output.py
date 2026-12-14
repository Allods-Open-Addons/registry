"""Separate confirmation prompts from the command result."""

import getpass
import sys
import warnings

from aoa.common import check


def password(label="Passphrase"):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(label + ": ").encode()


def new_password():
    first = password("New passphrase")
    check(
        first and first == password("Repeat passphrase"),
        "Empty or different passphrases",
    )
    return first


def render(data, indent=""):
    lines = []
    for field, value in data.items():
        label = field.replace("_", " ").capitalize()
        if isinstance(value, dict) and value:
            lines.extend([indent + label + ":", render(value, indent + "  ")])
        elif isinstance(value, list) and value and isinstance(value[0], dict):
            lines.append(indent + label + ":")
            for row in value:
                lines.append(f"  {row['role']:<10} {row['state']:<8} {row['keyid']}")
        else:
            if isinstance(value, list):
                value = ", ".join(map(str, value))
            if isinstance(value, bool):
                value = "yes" if value else "no"
            if value is None or value == "" or value == {}:
                value = "none"
            lines.append(f"{indent}{label}: {value}")
    return "\n".join(lines)


def confirm(data):
    print(render(data), file=sys.stderr)
    print(
        "Check all key IDs and the content digest independently. Sign this root? [yes/no] ",
        end="",
        file=sys.stderr,
        flush=True,
    )
    check(input().strip() == "yes", "Signing cancelled")
