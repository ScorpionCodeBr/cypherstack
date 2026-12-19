#!/usr/bin/env python3
"""Retract check (frontend retract handling).

Proves the TypeScript retract module
(``frontend/src/lib/retract.ts``) agrees with the Python reference
library (``cypherstack/retract.py``): the same content ID and
signature for a fixed identity, a Python tombstone verifies in
TypeScript and vice versa, tampered/forged/malformed statements are
rejected on both sides, and the reader-side rule — only the
content's own author key can retract it — holds for a stranger's
tombstone. Both CID kinds are proved: a plain post CID and an
encrypted-envelope CID (byte-identical envelope tombstone on both
sides), while a tip-profile TID is rejected on both sides.

It compiles the real module with the project's own ``tsc`` and runs
``scripts/retract_harness.mjs`` against it in Node — the same
pattern as ``scripts/revocation_check.py``. The fixture (fixed
seeds, post, timestamp, statements) is computed here, in Python,
and handed to the harness as JSON.

Run:  python scripts/retract_check.py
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
HARNESS = ROOT / "scripts" / "retract_harness.mjs"

sys.path.insert(0, str(ROOT))

from cypherstack.encrypted import EncryptedPost  # noqa: E402
from cypherstack.identity import Identity  # noqa: E402
from cypherstack.post import Post  # noqa: E402
from cypherstack.retract import create_retract_statement  # noqa: E402

CREATED_AT = 1700000000


def _fixture() -> dict:
    """The Python side of the fixture: fixed seeds and statements."""
    author = Identity.from_seed(bytes.fromhex("11" * 32))
    stranger = Identity.from_seed(bytes.fromhex("33" * 32))
    post = Post.create(author, "Retract me", "body",
                       created_at=CREATED_AT)
    statement = create_retract_statement(author, post.cid,
                                         created_at=CREATED_AT)
    # A stranger's tombstone for the same post: a valid signature
    # over a statement nobody has to honour.
    stranger_statement = create_retract_statement(
        stranger, post.cid, created_at=CREATED_AT)
    # An encrypted envelope by the same author (fixed key and nonce
    # so the CID is deterministic) and its tombstones: the
    # author's, which must be byte-identical in TypeScript, and a
    # stranger's, which must retract nothing.
    envelope, _key = EncryptedPost.create(
        author, "Locked", "sealed body", key=bytes.fromhex("22" * 32),
        created_at=CREATED_AT, nonce=bytes.fromhex("44" * 24))
    envelope_statement = create_retract_statement(
        author, envelope.cid, created_at=CREATED_AT)
    stranger_envelope_statement = create_retract_statement(
        stranger, envelope.cid, created_at=CREATED_AT)
    # A tip-profile TID is never retract-able: Python must refuse
    # to create one here, and the harness proves TypeScript does
    # too (and that a hand-signed tip tombstone verifies nowhere).
    try:
        create_retract_statement(
            author, f"cs1-tip-{'a' * 64}", created_at=CREATED_AT)
    except ValueError:
        pass
    else:
        raise AssertionError("Python created a tip-profile tombstone")
    return {
        "author": author.public_key_hex,
        "stranger": stranger.public_key_hex,
        "post": {"cid": post.cid, "author": post.author},
        "statement": statement.to_dict(),
        "stranger_statement": stranger_statement.to_dict(),
        "envelope": {"cid": envelope.cid, "author": envelope.author},
        "envelope_statement": envelope_statement.to_dict(),
        "stranger_envelope_statement":
            stranger_envelope_statement.to_dict(),
    }


def main() -> int:
    if shutil.which("node") is None:
        print("FAIL: node is not on PATH (needed for the TypeScript side)")
        return 1
    tsc = FRONTEND / "node_modules" / ".bin" / "tsc"
    if not tsc.exists():
        print("FAIL: frontend/node_modules/.bin/tsc not found — run `npm ci` in frontend/")
        return 1

    fixture = _fixture()
    # The Python side must accept its own fixture before TypeScript
    # is asked to agree with it.
    from cypherstack.retract import RetractStatement
    for name in ("statement", "stranger_statement",
                 "envelope_statement",
                 "stranger_envelope_statement"):
        rebuilt = RetractStatement.from_dict(fixture[name])
        if not rebuilt.verify(now=CREATED_AT):
            print(f"FAIL: Python does not verify its own {name}")
            return 1

    tmpdir = Path(tempfile.mkdtemp(prefix="cypherstack-retract-",
                                    dir=FRONTEND))
    try:
        # Compile the real frontend retract module (not a copy) to
        # the temp dir inside frontend/ so node resolves its imports
        # (./crypto.js, tweetnacl) — tsc follows the import graph.
        compile_result = subprocess.run(
            [
                str(tsc),
                "--ignoreConfig",
                "src/lib/retract.ts",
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
            print("FAIL: tsc could not compile frontend/src/lib/retract.ts")
            return 1
        shutil.copy2(HARNESS, tmpdir / HARNESS.name)
        fixture_path = tmpdir / "fixture.json"
        fixture_path.write_text(json.dumps(fixture), encoding="utf-8")
        harness_result = subprocess.run(
            [shutil.which("node") or "node", str(tmpdir / HARNESS.name),
             str(tmpdir / "retract.js"), str(fixture_path)],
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

    # Vice versa: the statement TypeScript created must verify in
    # Python and be identical to the Python one.
    ts_statement = summary["ts_statement"]
    if ts_statement != fixture["statement"]:
        print("FAIL: TypeScript statement differs from Python")
        return 1
    if not RetractStatement.from_dict(ts_statement).verify(
            now=CREATED_AT):
        print("FAIL: Python does not verify the TypeScript statement")
        return 1
    print("  [ok] TypeScript statement verifies in Python")

    # Same vice versa for the envelope tombstone.
    ts_envelope_statement = summary["ts_envelope_statement"]
    if ts_envelope_statement != fixture["envelope_statement"]:
        print("FAIL: TypeScript envelope statement differs from Python")
        return 1
    if not RetractStatement.from_dict(ts_envelope_statement).verify(
            now=CREATED_AT):
        print("FAIL: Python does not verify the TypeScript "
              "envelope statement")
        return 1
    print("  [ok] TypeScript envelope statement verifies in Python")

    print("PASS: retract verified (content ID and signature match "
          "Python for post and envelope tombstones, tampering "
          "rejected, only the author retracts)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
