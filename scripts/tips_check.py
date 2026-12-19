#!/usr/bin/env python3
"""Tips check (ROADMAP.md v0.4).

Proves the TypeScript tips module (``frontend/src/lib/tips.ts``) agrees
with the Python reference library (``cypherstack/tips.py``): the same
content ID and signature for a fixed identity, the same validation
verdicts case by case, tampered profiles rejected on both sides.

It compiles the real module with the project's own ``tsc`` and runs
``scripts/tips_harness.mjs`` against it in Node — the same pattern as
``scripts/interop_check.py`` and ``scripts/offline_check.py``. The
expected content ID and signature are computed here, in Python, from
the same fixed seed, addresses, and timestamp as ``tests/test_tips.py``.

Run:  python scripts/tips_check.py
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
HARNESS = ROOT / "scripts" / "tips_harness.mjs"

sys.path.insert(0, str(ROOT))

from cypherstack.identity import Identity  # noqa: E402
from cypherstack.tips import TipProfile  # noqa: E402


def main() -> int:
    if shutil.which("node") is None:
        print("FAIL: node is not on PATH (needed for the TypeScript side)")
        return 1
    tsc = FRONTEND / "node_modules" / ".bin" / "tsc"
    if not tsc.exists():
        print("FAIL: frontend/node_modules/.bin/tsc not found — run `npm ci` in frontend/")
        return 1

    # The Python side of the fixture: fixed seed, addresses, timestamp.
    expected = TipProfile.create(
        Identity.from_seed(bytes.fromhex("11" * 32)),
        [
            {"network": "bitcoin",
             "address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
             "label": "tips"},
            {"network": "ethereum",
             "address": "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"},
        ],
        updated_at=1700000000,
    )
    expected_empty = TipProfile.create(
        Identity.from_seed(bytes.fromhex("11" * 32)),
        [],
        updated_at=1700000001,
    )

    tmpdir = Path(tempfile.mkdtemp(prefix="cypherstack-tips-", dir=FRONTEND))
    try:
        # Compile the real frontend tips module (not a copy) to the
        # temp dir inside frontend/ so node resolves its imports
        # (./crypto.js, tweetnacl) — tsc follows the import graph.
        compile_result = subprocess.run(
            [
                str(tsc),
                "--ignoreConfig",
                "src/lib/tips.ts",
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
            print("FAIL: tsc could not compile frontend/src/lib/tips.ts")
            return 1
        shutil.copy2(HARNESS, tmpdir / HARNESS.name)
        harness_result = subprocess.run(
            [shutil.which("node") or "node", str(tmpdir / HARNESS.name),
             str(tmpdir / "tips.js"), expected.tid, expected.signature,
             expected_empty.tid, expected_empty.signature],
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

    print("PASS: tips verified (content ID and signature match Python, "
          "tampering rejected, validation agrees)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
