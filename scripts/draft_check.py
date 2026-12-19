#!/usr/bin/env python3
"""Writer-draft check (frontend draft autosave).

Proves the TypeScript draft module (``frontend/src/lib/draft.ts``)
behaves: the unpublished title/body/tags and the encrypt toggle
round-trip through localStorage, so a reload or a killed mobile
tab no longer erases a long draft — or silently resets a
locked-intended draft to publish in the clear. The draft is bound
to the author's public key: another identity restores nothing and
its empty fields clear nothing, a corrupt or extra-field entry is
refused, an empty draft clears the author's own stored one, the
byte cap refuses without clobbering, and a storage that throws
never breaks the writer.

It compiles the real module with the project's own ``tsc`` and
runs ``scripts/draft_harness.mjs`` against it in Node — the same
pattern as ``scripts/offline_check.py``.

Run:  python scripts/draft_check.py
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
HARNESS = ROOT / "scripts" / "draft_harness.mjs"


def main() -> int:
    if shutil.which("node") is None:
        print("FAIL: node is not on PATH (needed for the TypeScript side)")
        return 1
    tsc = FRONTEND / "node_modules" / ".bin" / "tsc"
    if not tsc.exists():
        print("FAIL: frontend/node_modules/.bin/tsc not found — run `npm ci` in frontend/")
        return 1

    tmpdir = Path(tempfile.mkdtemp(prefix="cypherstack-draft-",
                                    dir=FRONTEND))
    try:
        # Compile the real frontend draft module (not a copy) to the
        # temp dir inside frontend/ so node resolves its imports —
        # draft.ts imports only a type from offline.ts, erased at
        # compile time, so the harness loads it standalone.
        compile_result = subprocess.run(
            [
                str(tsc),
                "--ignoreConfig",
                "src/lib/draft.ts",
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
            print("FAIL: tsc could not compile frontend/src/lib/draft.ts")
            return 1
        shutil.copy2(HARNESS, tmpdir / HARNESS.name)
        harness_result = subprocess.run(
            [shutil.which("node") or "node", str(tmpdir / HARNESS.name),
             str(tmpdir / "draft.js")],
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

    print("PASS: writer draft verified (autosave round-trip, author "
          "binding, corrupt/extra-field refusal, byte cap, failing "
          f"storage, {summary.get('assertions')} assertions)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
