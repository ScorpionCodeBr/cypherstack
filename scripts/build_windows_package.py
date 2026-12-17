#!/usr/bin/env python3
"""Build or verify the CypherStack Windows package (.zip).

Usage:
    python scripts/build_windows_package.py build [source] [out]
        [--web-dist DIR] [--no-frontend-build]
    python scripts/build_windows_package.py verify <package.zip>
        [package.zip.sha256]

The folder a person can also just extract: the .pyz, the reader
as real files, unpacked native vendor wheels (PyNaCl/cffi/
pycparser) and the embeddable Python, every third-party byte
pinned by SHA-256. Unsigned by maintainer decision; see
docs/RELEASE_WINDOWS.md. The installer is
scripts/build_windows_installer.py.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cypherstack.winpackage import (  # noqa: E402
    EMBED_PYTHON_VERSION, WindowsPackageError, build_windows_package,
    verify_windows_package,
)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in ("build", "verify"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    if argv[0] == "verify":
        if len(argv) < 2:
            print("verify needs a package path", file=sys.stderr)
            return 2
        report = verify_windows_package(
            argv[1], argv[2] if len(argv) > 2 else None)
        if report.ok:
            print(f"OK: CypherStack {report.version} Windows "
                  f"package, {report.files} entries")
            return 0
        print("verification FAILED:", file=sys.stderr)
        for problem in report.problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    parser = argparse.ArgumentParser()
    parser.add_argument("source", nargs="?", default=".")
    parser.add_argument("out", nargs="?", default="dist")
    parser.add_argument("--web-dist", default=None)
    parser.add_argument("--no-frontend-build", action="store_true")
    args = parser.parse_args(argv[1:])
    try:
        report = build_windows_package(
            args.source, args.out, web_dist=args.web_dist,
            build_frontend=not args.no_frontend_build)
    except WindowsPackageError as exc:
        print(f"build refused: {exc}", file=sys.stderr)
        return 1
    size = Path(report.package).stat().st_size
    print(f"built {report.package}")
    print(f"  version {report.version}, {report.files} files, "
          f"{size} bytes")
    print(f"  bundled Python {EMBED_PYTHON_VERSION} (amd64) + "
          "PyNaCl, no install needed on the target")
    print(f"  sha256 {report.package_sha256}")
    print(f"  app (.pyz) sha256 {report.pyz_sha256}")
    print("  unsigned: SmartScreen may warn; check the SHA-256 "
          "(docs/RELEASE_WINDOWS.md)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
