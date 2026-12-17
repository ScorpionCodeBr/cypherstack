#!/usr/bin/env python3
"""Build ``cypherstack.pyz``: CypherStack as one runnable file.

Usage:
    python scripts/build_zipapp.py [output] [--source DIR]
        [--web-dist DIR] [--no-frontend-build]

    python3 cypherstack.pyz --version
    python3 cypherstack.pyz --data ./dados --port 0 \
        --ready-file ./pronto.json

The built reader travels inside as ``cypherstack/web/`` and is
extracted to a real folder at run time. Unlike the sister apps,
this file is not dependency-free: Ed25519/SecretBox are native
(PyNaCl), and native code cannot be imported from a zip, so the
interpreter needs Python 3.10+ and ``pip install pynacl``
(--version works without it). The Windows installer
(scripts/build_windows_installer.py) is the no-prerequisites
path. Deterministic for the same tree and dist; see
cypherstack/winpackage.py and docs/RELEASE_WINDOWS.md.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cypherstack.winpackage import (  # noqa: E402
    WindowsPackageError, _tree_files, build_pyz_bytes, read_version,
    resolve_web_dist,
)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", nargs="?",
                        default="dist/cypherstack.pyz")
    parser.add_argument("--source",
                        default=str(Path(__file__).resolve().parent.parent))
    parser.add_argument("--web-dist", default=None,
                        help="ready frontend dist (default: "
                             "frontend/dist, built with npm if absent)")
    parser.add_argument("--no-frontend-build", action="store_true")
    args = parser.parse_args(argv)
    source = Path(args.source)
    try:
        version = read_version(source)
        dist = resolve_web_dist(source, args.web_dist,
                                not args.no_frontend_build)
        raw = build_pyz_bytes(source, _tree_files(dist, "built reader"),
                              version)
    except WindowsPackageError as exc:
        print(f"build refused: {exc}", file=sys.stderr)
        return 1
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(raw)
    output.chmod(0o755)
    print(f"built {output}")
    print(f"  version {version}, {len(raw)} bytes")
    print(f"  sha256 {hashlib.sha256(raw).hexdigest()}")
    print("  needs Python 3.10+ and PyNaCl; --version needs neither")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
