#!/usr/bin/env python3
"""Encrypted-envelope search agreement check (docs/SEARCH.md).

Proves the TypeScript reader search over locked posts
(``searchEncryptedPosts`` in ``frontend/src/lib/search.ts``) agrees
with the Python library (``search_encrypted_posts_scored`` in
``cypherstack/search.py``): same ranked CIDs and scores for the same
envelopes and queries — accent-insensitive terms, quoted phrases,
prefix terms, AND combinations, and a body-only word that must match
nothing on either side (the ciphertext is never searched).

It compiles the real module with the project's own ``tsc`` and runs
``scripts/search_harness.mjs`` against it in Node — the same pattern
as ``scripts/timekeeping_check.py``.

Run:  python scripts/search_check.py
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
HARNESS = ROOT / "scripts" / "search_harness.mjs"
sys.path.insert(0, str(ROOT))

from cypherstack.encrypted import EncryptedPost  # noqa: E402
from cypherstack.identity import Identity  # noqa: E402
from cypherstack.search import search_encrypted_posts_scored  # noqa: E402

QUERIES = [
    "mesh",
    "CAFE",
    '"mesh network"',
    '"network mesh"',
    "mesh*",
    "cafe mesh",
    "zebra",  # only inside a locked body: must match nothing
    "",
]


def fixture_envelopes() -> list[EncryptedPost]:
    author = Identity.generate()
    specs = [
        ("Café mesh network", "zebra secrets", ["meshing"], 1000),
        ("Mesh diary", "notes", [], 2000),
        ("Field notes", "more notes", ["mesh", "cafe"], 3000),
        ("Cooking", "recipes", ["food"], 4000),
    ]
    return [
        EncryptedPost.create(author, title, body, tags=tags,
                             created_at=created_at)[0]
        for title, body, tags, created_at in specs
    ]


def main() -> int:
    if shutil.which("node") is None:
        print("FAIL: node is not on PATH (needed for the TypeScript side)")
        return 1
    tsc = FRONTEND / "node_modules" / ".bin" / "tsc"
    if not tsc.exists():
        print("FAIL: frontend/node_modules/.bin/tsc not found — run `npm ci` in frontend/")
        return 1

    envelopes = fixture_envelopes()
    expected = {
        query: [[r.post.cid, r.score]
                for r in search_encrypted_posts_scored(envelopes, query)]
        for query in QUERIES
    }
    fixture = {
        "envelopes": [env.to_dict() for env in envelopes],
        "queries": QUERIES,
    }

    tmpdir = Path(tempfile.mkdtemp(prefix="cypherstack-search-", dir=FRONTEND))
    try:
        compile_result = subprocess.run(
            [
                str(tsc),
                "--ignoreConfig",
                "src/lib/search.ts",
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
            print("FAIL: tsc could not compile frontend/src/lib/search.ts")
            return 1
        shutil.copy2(HARNESS, tmpdir / HARNESS.name)
        harness_result = subprocess.run(
            ["node", str(tmpdir / HARNESS.name), str(tmpdir / "search.js")],
            input=json.dumps(fixture),
            capture_output=True,
            text=True,
        )
        if harness_result.returncode != 0:
            print(harness_result.stdout)
            print(harness_result.stderr)
            print("FAIL: node harness failed")
            return 1
        summary = json.loads(harness_result.stdout.strip().splitlines()[-1])
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    if summary.get("ok") is not True or summary.get("results") != expected:
        print(f"FAIL: TypeScript results {summary.get('results')!r} "
              f"!= Python results {expected!r}")
        return 1
    print("PASS: encrypted-envelope search agrees Python/TypeScript "
          "(title/tags only, ciphertext never searched)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
