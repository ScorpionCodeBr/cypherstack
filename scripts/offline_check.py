#!/usr/bin/env python3
"""Offline-cache check (ROADMAP.md v0.3).

Proves the TypeScript offline cache (``frontend/src/lib/offline.ts``)
behaves: save/load round-trip, corrupt and stale entries rejected,
invalid posts filtered, merge rules, the 200-post / ~1 MiB caps, and
a storage that throws (quota) never breaking the caller — for plain
posts, for locked envelopes, which cache ciphertext only (an
envelope carrying a key or a plaintext body is refused on load and
dropped on save, so a secret is never written to disk), and for
retract tombstones, which cache exact six-field shape only
(signature verification lives in the reader, not this layer), and
key-revocation statements, which cache exact eight-field shape per
kind, deduplicated by author+kind at the highest seq (equal seq
keeps the first-seen statement; a lower-seq replay never
downgrades), so a verified revoked/rotated banner survives a
reload with no node reachable, and tip profiles, which cache
exact six-field shape, deduplicated by author at the newest
updated_at (equal timestamp keeps the first-seen profile; an
older replay never downgrades), so a verified tip panel — and a
verified empty retraction profile — survives a reload with no
node reachable and a stale node cannot resurrect retracted
addresses.

It compiles the real module with the project's own ``tsc`` and runs
``scripts/offline_harness.mjs`` against it in Node — the same pattern
as ``scripts/interop_check.py``.

Run:  python scripts/offline_check.py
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
HARNESS = ROOT / "scripts" / "offline_harness.mjs"


def main() -> int:
    if shutil.which("node") is None:
        print("FAIL: node is not on PATH (needed for the TypeScript side)")
        return 1
    tsc = FRONTEND / "node_modules" / ".bin" / "tsc"
    if not tsc.exists():
        print("FAIL: frontend/node_modules/.bin/tsc not found — run `npm ci` in frontend/")
        return 1

    tmpdir = Path(tempfile.mkdtemp(prefix="cypherstack-offline-", dir=FRONTEND))
    try:
        # Compile the real frontend offline module (not a copy) to the
        # temp dir inside frontend/ so node resolves its imports.
        # bundler resolution, like the project's own tsconfig: the
        # module's only import is a type import, erased at compile.
        compile_result = subprocess.run(
            [
                str(tsc),
                "--ignoreConfig",
                "src/lib/offline.ts",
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
            print("FAIL: tsc could not compile frontend/src/lib/offline.ts")
            return 1
        shutil.copy2(HARNESS, tmpdir / HARNESS.name)
        harness_result = subprocess.run(
            [shutil.which("node") or "node", str(tmpdir / HARNESS.name), str(tmpdir / "offline.js")],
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

    print("PASS: offline cache verified (posts, locked envelopes, retract tombstones, revocation statements and tip profiles: save/load, merge, caps, corrupt and failing storage, ciphertext only, exact-shape tombstones, revocations and tip profiles)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
