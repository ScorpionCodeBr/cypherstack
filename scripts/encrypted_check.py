#!/usr/bin/env python3
"""Encrypted-posts check (ROADMAP.md v0.4).

Proves the TypeScript encrypted-post module
(``frontend/src/lib/encrypted.ts``) agrees with the Python reference
library (``cypherstack/encrypted.py``): the same ciphertext, content
ID, and signature for a fixed identity, key, nonce, body, and
timestamp; a Python-encrypted body decrypts in TypeScript and vice
versa; tampered envelopes are rejected on both sides; a wrong key
fails decryption on both sides.

It compiles the real module with the project's own ``tsc`` and runs
``scripts/encrypted_harness.mjs`` against it in Node — the same
pattern as ``scripts/tips_check.py`` and ``scripts/interop_check.py``.
The expected values are computed here, in Python, from the same fixed
seed, key, nonce, body, and timestamp as ``tests/test_encrypted.py``.

Run:  python scripts/encrypted_check.py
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
HARNESS = ROOT / "scripts" / "encrypted_harness.mjs"

sys.path.insert(0, str(ROOT))

from cypherstack.encrypted import EncryptedPost  # noqa: E402
from cypherstack.identity import Identity  # noqa: E402


def main() -> int:
    if shutil.which("node") is None:
        print("FAIL: node is not on PATH (needed for the TypeScript side)")
        return 1
    tsc = FRONTEND / "node_modules" / ".bin" / "tsc"
    if not tsc.exists():
        print("FAIL: frontend/node_modules/.bin/tsc not found — run `npm ci` in frontend/")
        return 1

    # The Python side of the fixture: fixed seed, key, nonce, body,
    # and timestamp — the same values as tests/test_encrypted.py.
    expected, _key = EncryptedPost.create(
        Identity.from_seed(bytes.fromhex("22" * 32)),
        "The sealed chapter",
        "This body is for key-holders only.\n\nCafé, naïve façade — üñïçødé.",
        key=bytes.fromhex("33" * 32),
        tags=["sealed", "essay"],
        created_at=1700000000,
        nonce=bytes.fromhex("44" * 24),
    )

    tmpdir = Path(tempfile.mkdtemp(prefix="cypherstack-encrypted-", dir=FRONTEND))
    try:
        # Compile the real frontend encrypted module (not a copy) to
        # the temp dir inside frontend/ so node resolves its imports
        # (./crypto.js, tweetnacl) — tsc follows the import graph.
        compile_result = subprocess.run(
            [
                str(tsc),
                "--ignoreConfig",
                "src/lib/encrypted.ts",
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
            print("FAIL: tsc could not compile frontend/src/lib/encrypted.ts")
            return 1
        shutil.copy2(HARNESS, tmpdir / HARNESS.name)
        harness_result = subprocess.run(
            [shutil.which("node") or "node", str(tmpdir / HARNESS.name),
             str(tmpdir / "encrypted.js"), expected.cid,
             expected.signature, expected.ciphertext],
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

    print("PASS: encrypted posts verified (ciphertext, content ID and "
          "signature match Python, cross-decryption works, tampering "
          "and wrong keys rejected)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
