#!/usr/bin/env python3
"""Reader-side reliable-time check (docs/RELIABLE_TIME.md).

Proves the TypeScript reader first-seen record
(``frontend/src/lib/timekeeping.ts``)
behaves: effective-time ordering, first sightings never refreshed,
the entry cap, corrupt and malformed records, and
a storage that throws (quota) never breaking the caller.

It compiles the real module with the project's own ``tsc`` and runs
``scripts/timekeeping_harness.mjs`` against it in Node — the same pattern
as ``scripts/interop_check.py``.

Run:  python scripts/timekeeping_check.py
Needs: node, and frontend dependencies installed (``npm ci`` in
``frontend/``). Exits 0 on PASS, 1 on any failure.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "frontend"
HARNESS = ROOT / "scripts" / "timekeeping_harness.mjs"


def main() -> int:
    if shutil.which("node") is None:
        print("FAIL: node is not on PATH (needed for the TypeScript side)")
        return 1
    tsc = FRONTEND / "node_modules" / ".bin" / "tsc"
    if not tsc.exists():
        print("FAIL: frontend/node_modules/.bin/tsc not found — run `npm ci` in frontend/")
        return 1

    tmpdir = Path(tempfile.mkdtemp(prefix="cypherstack-timekeeping-", dir=FRONTEND))
    try:
        # Compile the real frontend timekeeping module (not a copy) to the
        # temp dir inside frontend/ so node resolves its imports.
        # bundler resolution, like the project's own tsconfig: the
        # module's only import is a type import, erased at compile.
        compile_result = subprocess.run(
            [
                str(tsc),
                "--ignoreConfig",
                "src/lib/timekeeping.ts",
                "--outDir", str(tmpdir),
                "--module", "esnext",
                "--target", "es2022",
                "--moduleResolution", "bundler",
                "--lib", "es2022,dom",
                "--skipLibCheck",
            ],
            cwd=FRONTEND,
            capture_output=True,
            text=True,
        )
        if compile_result.returncode != 0:
            print(compile_result.stdout)
            print(compile_result.stderr)
            print("FAIL: tsc could not compile frontend/src/lib/timekeeping.ts")
            return 1
        shutil.copy2(HARNESS, tmpdir / HARNESS.name)
        harness_result = subprocess.run(
            [shutil.which("node") or "node", str(tmpdir / HARNESS.name), str(tmpdir / "timekeeping.js")],
            capture_output=True,
            text=True,
        )
        print(harness_result.stdout, end="")
        if harness_result.returncode != 0:
            print(harness_result.stderr)
            print("FAIL: node harness failed")
            return 1
        summary = json.loads(harness_result.stdout.strip().splitlines()[-1])
        if summary.get("ok") is not True:
            print("FAIL: harness reported failure")
            return 1
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    print("PASS: reader reliable time verified (effective-time ordering, never refreshed, cap, corrupt and failing storage)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
