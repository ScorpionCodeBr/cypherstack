#!/usr/bin/env python3
"""Revocation check (frontend revocation handling).

Proves the TypeScript revocation module
(``frontend/src/lib/revocation.ts``) agrees with the Python
reference library (``cypherstack/revocation.py``): the same content
IDs and signatures for a fixed identity, Python statements verify
in TypeScript and vice versa, tampered/forged/malformed statements
are rejected on both sides, and key-status resolution agrees case
by case (committed, uncommitted, revoked, committed-only, active).

It compiles the real module with the project's own ``tsc`` and runs
``scripts/revocation_harness.mjs`` against it in Node — the same
pattern as ``scripts/tips_check.py``. The fixture (fixed seeds,
sequence numbers, timestamp, statements, expected statuses) is
computed here, in Python, and handed to the harness as JSON.

Run:  python scripts/revocation_check.py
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
HARNESS = ROOT / "scripts" / "revocation_harness.mjs"

sys.path.insert(0, str(ROOT))

from cypherstack.identity import Identity  # noqa: E402
from cypherstack.revocation import (  # noqa: E402
    create_commit_statement,
    create_revoke_statement,
    resolve_status,
    successor_commitment,
    verify_statement,
)

CREATED_AT = 1700000000


def _fixture() -> dict:
    """The Python side of the fixture: fixed seeds and statements."""
    author = Identity.from_seed(bytes.fromhex("11" * 32))
    successor = Identity.from_seed(bytes.fromhex("22" * 32))
    other = Identity.from_seed(bytes.fromhex("33" * 32))

    commit = create_commit_statement(author, successor, seq=1,
                                     created_at=CREATED_AT)
    revoke = create_revoke_statement(author, successor, seq=2,
                                     created_at=CREATED_AT)
    # A rotation nobody pre-committed to, a plain retirement, a
    # commit that only shows up after the revoke (proves nothing,
    # and never un-revokes), and a forged revoke.
    uncommitted = create_revoke_statement(author, other, seq=2,
                                          created_at=CREATED_AT)
    retired = create_revoke_statement(author, None, seq=2,
                                      created_at=CREATED_AT)
    late_commit = create_commit_statement(author, successor, seq=3,
                                          created_at=CREATED_AT)
    forged = revoke.to_dict()
    forged["signature"] = "00" * 64
    foreign = create_revoke_statement(other, None, seq=1,
                                      created_at=CREATED_AT)

    def case(name, statements):
        dicts = [st.to_dict() if not isinstance(st, dict) else st
                 for st in statements]
        return {
            "name": name,
            "statements": dicts,
            "expected": resolve_status(
                dicts, author.public_key_hex, now=CREATED_AT).to_dict(),
        }

    return {
        "author": author.public_key_hex,
        "successor": successor.public_key_hex,
        "other": other.public_key_hex,
        "successor_commit": successor_commitment(successor.public_key_hex),
        "commit": commit.to_dict(),
        "revoke": revoke.to_dict(),
        "cases": [
            case("committed rotation", [commit, revoke]),
            case("uncommitted rotation", [uncommitted]),
            case("revoked, no successor", [retired]),
            case("pre-commitment only", [commit]),
            case("no statements", []),
            case("late commit after revoke", [revoke, late_commit]),
            case("forged revoke ignored", [forged]),
            case("another author's revoke ignored", [foreign]),
        ],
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
    for name in ("commit", "revoke"):
        if not verify_statement(fixture[name], now=CREATED_AT):
            print(f"FAIL: Python does not verify its own {name} statement")
            return 1

    tmpdir = Path(tempfile.mkdtemp(prefix="cypherstack-revocation-",
                                    dir=FRONTEND))
    try:
        # Compile the real frontend revocation module (not a copy) to
        # the temp dir inside frontend/ so node resolves its imports
        # (./crypto.js, tweetnacl) — tsc follows the import graph.
        compile_result = subprocess.run(
            [
                str(tsc),
                "--ignoreConfig",
                "src/lib/revocation.ts",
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
            print("FAIL: tsc could not compile frontend/src/lib/revocation.ts")
            return 1
        shutil.copy2(HARNESS, tmpdir / HARNESS.name)
        fixture_path = tmpdir / "fixture.json"
        fixture_path.write_text(json.dumps(fixture), encoding="utf-8")
        harness_result = subprocess.run(
            [shutil.which("node") or "node", str(tmpdir / HARNESS.name),
             str(tmpdir / "revocation.js"), str(fixture_path)],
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

    # Vice versa: the statements TypeScript created must verify in
    # Python and be identical to the Python ones.
    for name in ("commit", "revoke"):
        ts_statement = summary[f"ts_{name}"]
        if ts_statement != fixture[name]:
            print(f"FAIL: TypeScript {name} differs from Python")
            return 1
        if not verify_statement(ts_statement, now=CREATED_AT):
            print(f"FAIL: Python does not verify the TypeScript {name}")
            return 1
    print("  [ok] TypeScript statements verify in Python")

    print("PASS: revocation verified (content IDs and signatures match "
          "Python, tampering rejected, resolution agrees)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
