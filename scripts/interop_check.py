#!/usr/bin/env python3
"""Cross-implementation interop check (ROADMAP.md v0.2).

Proves the Python and TypeScript implementations produce byte-identical
canonical forms, as SPEC.md section 2.1 requires:

1. Python creates a fixed post (fixed author seed, non-ASCII body, fixed
   ``created_at``) and writes ``tests/fixtures/interop-post.json``.
2. A Node harness loads that fixture and verifies it with the real
   TypeScript code (``frontend/src/lib/crypto.ts`` compiled with the
   project's own ``tsc``) — and rejects a tampered copy.
3. The harness creates a TypeScript post from the same fixed seed and
   writes ``tests/fixtures/interop-post-typescript.json``.
4. Python verifies the TypeScript post (``Post.verify()`` + CID match).

Both fixtures are committed, so the check is reproducible without
re-running either side; this script regenerates them byte-identically.

Run:  python scripts/interop_check.py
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
FIXTURE_DIR = ROOT / "tests" / "fixtures"
PYTHON_FIXTURE = FIXTURE_DIR / "interop-post.json"
TYPESCRIPT_FIXTURE = FIXTURE_DIR / "interop-post-typescript.json"
FRONTEND = ROOT / "frontend"
HARNESS = ROOT / "scripts" / "interop_harness.mjs"

# Fixed test data (public, not a real identity): seed bytes 0x00..0x1f,
# fixed timestamp so both fixtures are reproducible byte for byte.
SEED = bytes(range(32))
CREATED_AT = 1765171200


def _check(condition: bool, label: str) -> None:
    print(f"  [{'ok' if condition else 'FAIL'}] {label}")
    if not condition:
        raise SystemExit(1)


def main() -> int:
    sys.path.insert(0, str(ROOT))
    from cypherstack.identity import Identity
    from cypherstack.post import Post, compute_cid

    if shutil.which("node") is None:
        print("FAIL: node is not on PATH (needed for the TypeScript side)")
        return 1
    tsc = FRONTEND / "node_modules" / ".bin" / "tsc"
    if not tsc.exists():
        print("FAIL: frontend/node_modules/.bin/tsc not found — run `npm ci` in frontend/")
        return 1

    FIXTURE_DIR.mkdir(parents=True, exist_ok=True)

    # -- 1. Python creates the fixed post --------------------------------
    print("1. Python creates the fixed post")
    author = Identity.from_seed(SEED)
    post = Post.create(
        author,
        "Interop test post (Python)",
        "Café, naïve façade — an interop check with non-ASCII text: üñïçødé.",
        tags=["interop", "test"],
        created_at=CREATED_AT,
    )
    PYTHON_FIXTURE.write_text(
        json.dumps(post.to_dict(), sort_keys=True, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"  wrote {PYTHON_FIXTURE.relative_to(ROOT)} (cid {post.cid})")
    _check(post.verify(), "python verifies its own post")
    _check(compute_cid(post._unsigned_payload()) == post.cid, "python CID matches recomputed hash")

    # -- 2+3. TypeScript verifies the Python post and creates its own ----
    print("2. TypeScript verifies the Python post (and creates its own)")
    tmpdir = Path(tempfile.mkdtemp(prefix="cypherstack-interop-", dir=FRONTEND))
    try:
        # Compile the real frontend crypto module (not a copy) to the temp
        # dir inside frontend/ so node resolves 'tweetnacl' from
        # frontend/node_modules. The harness is copied next to it.
        compile_result = subprocess.run(
            [
                str(tsc),
                "--ignoreConfig",
                "src/lib/crypto.ts",
                "src/types/tweetnacl.d.ts",
                "--outDir", str(tmpdir),
                "--module", "nodenext",
                "--target", "es2022",
                "--moduleResolution", "nodenext",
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
            [
                shutil.which("node") or "node",
                str(tmpdir / HARNESS.name),
                str(tmpdir / "crypto.js"),
                str(PYTHON_FIXTURE),
                str(TYPESCRIPT_FIXTURE),
            ],
            capture_output=True,
            text=True,
        )
        if harness_result.returncode != 0:
            print(harness_result.stdout)
            print(harness_result.stderr)
            print("FAIL: node harness failed")
            return 1
        summary = json.loads(harness_result.stdout.strip().splitlines()[-1])
        _check(summary.get("pythonPostVerifiedInTypescript") is True,
               "typescript verifyPost(python post) is true")
        _check(summary.get("typescriptCidMatches") is True,
               "typescript computeCid matches the python CID")
        _check(summary.get("tamperedPostRejected") is True,
               "typescript rejects a tampered copy of the python post")
        print(f"  wrote {TYPESCRIPT_FIXTURE.relative_to(ROOT)} "
              f"(cid {summary.get('typescriptPostCid')})")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    # -- 4. Python verifies the TypeScript post ---------------------------
    print("3. Python verifies the TypeScript post")
    ts_post = Post.from_json(TYPESCRIPT_FIXTURE.read_text(encoding="utf-8"))
    _check(ts_post.verify(), "python verifies the typescript-created post")
    _check(compute_cid(ts_post._unsigned_payload()) == ts_post.cid,
           "python CID matches the typescript CID")
    _check(ts_post.author == author.public_key_hex,
           "both posts share the fixed-seed author (same key, both sides)")
    _check(ts_post.created_at == CREATED_AT,
           "typescript post uses the fixed created_at")

    print("PASS: python <-> typescript interop verified in both directions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
