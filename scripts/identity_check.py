#!/usr/bin/env python3
"""Identity check (frontend private-key backup and persistence).

Proves the TypeScript crypto module (``frontend/src/lib/crypto.ts``)
restores an identity from both backup spellings — the 64-hex seed
the Python library exports and the import box asks for, and the
legacy 128-hex tweetnacl secret key older readers stored and showed
— refuses a legacy key whose public half does not match its seed,
stores only the seed, heals a corrupt stored entry, and never
throws on a full or blocked storage (the caller keeps the identity
for the session and warns instead).

It compiles the real module with the project's own ``tsc`` and runs
``scripts/identity_harness.mjs`` against it in Node — the same
pattern as ``scripts/author_sets_check.py``.

Run:  python scripts/identity_check.py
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
HARNESS = ROOT / "scripts" / "identity_harness.mjs"


def main() -> int:
    if shutil.which("node") is None:
        print("FAIL: node is not on PATH (needed for the TypeScript side)")
        return 1
    tsc = FRONTEND / "node_modules" / ".bin" / "tsc"
    if not tsc.exists():
        print("FAIL: frontend/node_modules/.bin/tsc not found — run `npm ci` in frontend/")
        return 1

    tmpdir = Path(tempfile.mkdtemp(prefix="cypherstack-identity-",
                                    dir=FRONTEND))
    try:
        # Compile the real frontend module (not a copy) to the temp
        # dir inside frontend/ so node resolves its tweetnacl import.
        compile_result = subprocess.run(
            [
                str(tsc),
                "--ignoreConfig",
                "src/lib/crypto.ts",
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
            print("FAIL: tsc could not compile frontend/src/lib/crypto.ts")
            return 1
        shutil.copy2(HARNESS, tmpdir / HARNESS.name)
        harness_result = subprocess.run(
            [shutil.which("node") or "node", str(tmpdir / HARNESS.name),
             str(tmpdir / "crypto.js")],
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

    print("PASS: identity verified (64-hex seed and legacy 128-hex "
          "backups restore the same identity, mismatched legacy key "
          "refused, seed-only storage, corrupt-entry healing, "
          f"failing storage, {summary.get('assertions')} assertions)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
