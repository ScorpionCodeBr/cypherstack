#!/usr/bin/env python3
"""Build the CypherStack Windows installer — the one command.

Usage:
    python scripts/build_windows_installer.py [source] [out]
        [--web-dist DIR] [--no-frontend-build]

Produces, in ``out`` (default ``dist``):

    CypherStack-Setup-<version>.exe   Portuguese NSIS wizard
    CypherStack-Setup-<version>.exe.sha256
    cypherstack.pyz                   the same app, single file

Per-user install (no administrator), desktop and Start Menu
shortcuts with the CypherStack icon, own application window (no
terminal, no browser tab), uninstaller that preserves identity
and texts. The version is read from pyproject.toml, the reader
is frontend/dist (built with npm when absent, or --web-dist),
and every third-party byte (embeddable Python, PyNaCl/cffi/
pycparser wheels) is pinned by SHA-256 — see
cypherstack/winpackage.py. Requires NSIS (``makensis`` 3.x) on
the build machine. Unsigned, by maintainer decision: SmartScreen
may warn on first launch and the printed SHA-256 is the check
that matters (docs/RELEASE_WINDOWS.md).
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cypherstack.winpackage import (  # noqa: E402
    WindowsPackageError, package_files,
)


def build_installer(source: Path, out: Path, **kwargs) -> Path:
    makensis = shutil.which("makensis")
    if makensis is None:
        raise WindowsPackageError(
            "makensis (NSIS 3.x) not found on this machine; "
            "install NSIS to build the Windows installer "
            "(docs/RELEASE_WINDOWS.md records the requirement)")
    nsi = source / "packaging" / "windows" / "cypherstack.nsi"
    icon = source / "packaging" / "windows" / "cypherstack.ico"
    license_file = source / "LICENSE"
    for needed in (nsi, icon, license_file):
        if not needed.is_file():
            raise WindowsPackageError(f"missing {needed}")
    version, files = package_files(source, **kwargs)
    out.mkdir(parents=True, exist_ok=True)
    pyz = out / "cypherstack.pyz"
    pyz.write_bytes(files["cypherstack.pyz"])
    pyz.chmod(0o755)
    exe = out / f"CypherStack-Setup-{version}.exe"
    with tempfile.TemporaryDirectory(
            prefix="cypherstack-installer-") as tmp:
        payload = Path(tmp) / "payload"
        for name, raw in files.items():
            target = payload / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        proc = subprocess.run(
            [makensis, f"-DVERSION={version}",
             f"-DPAYLOAD={payload}", f"-DOUTFILE={exe.resolve()}",
             f"-DICON={icon.resolve()}",
             f"-DLICENSE={license_file.resolve()}",
             str(nsi.resolve())],
            capture_output=True, text=True)
        if proc.returncode != 0 or not exe.is_file():
            raise WindowsPackageError(
                "makensis failed:\n" + proc.stdout + proc.stderr)
    for artifact in (exe, pyz):
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        (out / (artifact.name + ".sha256")).write_text(
            f"{digest}  {artifact.name}\n", encoding="utf-8")
        print(f"built {artifact}")
        print(f"  version {version}, "
              f"{artifact.stat().st_size} bytes")
        print(f"  sha256 {digest}")
    print("  unsigned: SmartScreen may warn on first launch; "
          "publish the SHA-256 beside the download "
          "(docs/RELEASE_WINDOWS.md)")
    return exe


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", default=".")
    parser.add_argument("out", nargs="?", default="dist")
    parser.add_argument("--web-dist", default=None)
    parser.add_argument("--no-frontend-build", action="store_true")
    args = parser.parse_args(argv)
    try:
        build_installer(Path(args.source), Path(args.out),
                        web_dist=args.web_dist,
                        build_frontend=not args.no_frontend_build)
    except WindowsPackageError as exc:
        print(f"build refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
