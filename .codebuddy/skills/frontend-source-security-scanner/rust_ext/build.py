"""Build and install the optional Rust/pyO3 extension for the scanner.

Usage (from the Skill root): ``python rust_ext/build.py [--offline]``.
Requires a Rust toolchain; PYO3_PYTHON is pinned to the running interpreter.
"""

from __future__ import annotations

import argparse
import importlib.machinery
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _cargo() -> str:
    found = shutil.which("cargo")
    if found:
        return found
    local = Path.home() / ".cargo" / "bin" / ("cargo.exe" if os.name == "nt" else "cargo")
    if local.exists():
        return str(local)
    raise SystemExit("cargo not found; install Rust from https://rustup.rs")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="pass --offline to cargo")
    args = parser.parse_args()

    command = [_cargo(), "build", "--release", "--manifest-path", str(HERE / "Cargo.toml")]
    if args.offline:
        command.append("--offline")
    env = os.environ.copy()
    env["PYO3_PYTHON"] = sys.executable
    subprocess.run(command, cwd=str(HERE), env=env, check=True)

    suffix = importlib.machinery.EXTENSION_SUFFIXES[-1]
    candidates = [
        HERE / "target" / "release" / f"scanner_rust_ext{suffix}",
        HERE / "target" / "release" / "scanner_rust_ext.dll",
        HERE / "target" / "release" / "libscanner_rust_ext.so",
        HERE / "target" / "release" / "libscanner_rust_ext.dylib",
    ]
    source = next((path for path in candidates if path.exists()), None)
    if source is None:
        raise SystemExit("cargo finished without a loadable extension artifact")

    destination = HERE / f"scanner_rust_ext{suffix}"
    shutil.copy2(source, destination)
    print(f"installed: {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
