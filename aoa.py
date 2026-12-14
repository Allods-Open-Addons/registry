"""Compatibility launcher for source checkouts. Installed builds use aoa.__main__."""

import os
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
ENV = BASE / ".venv"
PYTHON = ENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")

# Use the project's interpreter before importing any third-party modules.
# Compare prefixes: a POSIX venv executable can be a symlink to system Python.
if (
    __name__ == "__main__"
    and PYTHON.is_file()
    and (ENV / "pyvenv.cfg").is_file()
    and Path(sys.prefix).resolve() != ENV.resolve()
    and Path(sys.executable).absolute() != PYTHON.absolute()
):
    raise SystemExit(
        subprocess.call([str(PYTHON), str(BASE / "aoa.py"), *sys.argv[1:]])
    )


# The checkout launcher shares the package name. Resolve submodules in src.
__path__ = [str(BASE / "src" / "aoa")]
if __name__ == "__main__":
    sys.path.insert(0, str(BASE / "src"))
    try:
        from aoa.cli.main import main
    except ModuleNotFoundError as exc:
        create = (
            "python -m venv .venv" if os.name == "nt" else "python3.14 -m venv .venv"
        )
        exe = r".\.venv\Scripts\python.exe" if os.name == "nt" else ".venv/bin/python"
        steps = "" if PYTHON.is_file() else create + "\n"
        raise SystemExit(
            f"Missing Python module '{exc.name}'. Run these commands in {BASE}\n"
            f"{steps}{exe} -m pip install --only-binary=:all: -r requirements.txt"
        ) from None

    main()
