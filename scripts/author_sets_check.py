#!/usr/bin/env python3
"""Author-sets check (frontend followed/blocked persistence).

Proves the TypeScript author-sets module
(``frontend/src/lib/authorSets.ts``) behaves: follows and blocks
round-trip in the unchanged plain-array format, junk, duplicate,
non-array and corrupt entries are refused and healed instead of
being re-saved forever, the entry cap truncates a planted entry
on load and refuses an over-cap save without clobbering, and a
storage that throws (full quota) never breaks the toggle — the
block still applies in memory for the session.

It compiles the real module with the project's own ``tsc`` and
runs ``scripts/author_sets_harness.mjs`` against it in Node — the
same pattern as ``scripts/draft_check.py``.

Run:  python scripts/author_sets_check.py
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
HARNESS = ROOT / "scripts" / "author_sets_harness.mjs"


def main() -> int:
    if shutil.which("node") is None:
        print("FAIL: node is not on PATH (needed for the TypeScript side)")
        return 1
    tsc = FRONTEND / "node_modules" / ".bin" / "tsc"
    if not tsc.exists():
        print("FAIL: frontend/node_modules/.bin/tsc not found — run `npm ci` in frontend/")
        return 1

    tmpdir = Path(tempfile.mkdtemp(prefix="cypherstack-author-sets-",
                                    dir=FRONTEND))
    try:
        # Compile the real frontend module (not a copy) to the temp
        # dir inside frontend/ so node resolves its imports —
        # authorSets.ts imports only a type from offline.ts, erased
        # at compile time, so the harness loads it standalone.
        compile_result = subprocess.run(
            [
                str(tsc),
                "--ignoreConfig",
                "src/lib/authorSets.ts",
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
            print("FAIL: tsc could not compile frontend/src/lib/authorSets.ts")
            return 1
        shutil.copy2(HARNESS, tmpdir / HARNESS.name)
        harness_result = subprocess.run(
            [shutil.which("node") or "node", str(tmpdir / HARNESS.name),
             str(tmpdir / "authorSets.js")],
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

    print("PASS: author sets verified (round-trip in the plain-array "
          "format, junk/non-array refusal and healing, entry cap, "
          f"failing storage, {summary.get('assertions')} assertions)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
