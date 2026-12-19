#!/usr/bin/env python3
"""Node-address check (frontend chosen-node persistence).

Proves the TypeScript node-address module
(``frontend/src/lib/nodeUrl.ts``) behaves: a chosen
volunteer-node address round-trips normalized (trimmed, no
trailing slash), invalid or corrupt stored entries are refused
and deleted instead of redirecting the reader, credentials, a
query string or a fragment never persist, an invalid save never
clobbers the stored address, and a storage that throws (full
quota) never breaks the reader — the choice still applies for
the session.

It compiles the real module with the project's own ``tsc`` and
runs ``scripts/node_url_harness.mjs`` against it in Node — the
same pattern as ``scripts/author_sets_check.py``.

Run:  python scripts/node_url_check.py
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
HARNESS = ROOT / "scripts" / "node_url_harness.mjs"


def main() -> int:
    if shutil.which("node") is None:
        print("FAIL: node is not on PATH (needed for the TypeScript side)")
        return 1
    tsc = FRONTEND / "node_modules" / ".bin" / "tsc"
    if not tsc.exists():
        print("FAIL: frontend/node_modules/.bin/tsc not found — run `npm ci` in frontend/")
        return 1

    tmpdir = Path(tempfile.mkdtemp(prefix="cypherstack-node-url-",
                                    dir=FRONTEND))
    try:
        # Compile the real frontend module (not a copy) to the temp
        # dir inside frontend/ so node resolves its imports —
        # nodeUrl.ts imports only a type from offline.ts, erased
        # at compile time, so the harness loads it standalone.
        compile_result = subprocess.run(
            [
                str(tsc),
                "--ignoreConfig",
                "src/lib/nodeUrl.ts",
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
            print("FAIL: tsc could not compile frontend/src/lib/nodeUrl.ts")
            return 1
        shutil.copy2(HARNESS, tmpdir / HARNESS.name)
        harness_result = subprocess.run(
            [shutil.which("node") or "node", str(tmpdir / HARNESS.name),
             str(tmpdir / "nodeUrl.js")],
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

    print("PASS: node address verified (normalized round-trip, "
          "invalid/corrupt refusal and deletion, no credentials "
          "persisted, failing storage, "
          f"{summary.get('assertions')} assertions)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
