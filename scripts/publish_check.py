#!/usr/bin/env python3
"""Publish-confirmation check (frontend publish paths).

Proves the TypeScript ``NodeClient`` publish paths
(``frontend/src/lib/api.ts``: ``publish``, ``publishEncrypted``,
``publishTips``) confirm by read-back as the whole verdict,
whatever the POST answered — the same rule as the Python helpers
in ``cypherstack/node.py``. A POST whose answer was lost or
refused still confirms when the node serves the exact signed
document back (a tip-profile retraction that landed must not be
reported as failed); a lying node answering 200 while serving
nothing, a tampered document, or an echo with the same
CID/signature over altered content confirms nothing; and a
superseded tip profile confirms nothing.

It compiles the real module with the project's own ``tsc`` and
runs ``scripts/publish_harness.mjs`` against it in Node with a
fake fetch — the same pattern as ``scripts/tips_check.py``. The
fixture documents are real signed documents made here, in
Python, and handed to the harness as JSON.

Run:  python scripts/publish_check.py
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
HARNESS = ROOT / "scripts" / "publish_harness.mjs"

sys.path.insert(0, str(ROOT))

from cypherstack.encrypted import EncryptedPost  # noqa: E402
from cypherstack.identity import Identity  # noqa: E402
from cypherstack.post import Post  # noqa: E402
from cypherstack.tips import TipProfile  # noqa: E402

CREATED_AT = 1700000000
BTC = {"network": "bitcoin",
       "address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"}


def _fixture() -> dict:
    author = Identity.from_seed(bytes.fromhex("11" * 32))
    post = Post.create(author, "Hello", "body",
                       created_at=CREATED_AT)
    envelope, _key = EncryptedPost.create(
        author, "Locked", "secret", created_at=CREATED_AT)
    profile = TipProfile.create(author, [BTC],
                                updated_at=CREATED_AT)
    retraction = TipProfile.create(author, [],
                                   updated_at=CREATED_AT + 1000)
    return {
        "post": post.to_dict(),
        "envelope": envelope.to_dict(),
        "profile": profile.to_dict(),
        "retraction": retraction.to_dict(),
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
    tmpdir = Path(tempfile.mkdtemp(prefix="cypherstack-publish-",
                                    dir=FRONTEND))
    try:
        # Compile the real frontend api module (not a copy) to the
        # temp dir inside frontend/ so node resolves its imports
        # (./crypto.js, ./tips.js, tweetnacl) — tsc follows the
        # import graph.
        compile_result = subprocess.run(
            [
                str(tsc),
                "--ignoreConfig",
                "src/lib/api.ts",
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
            print("FAIL: tsc could not compile frontend/src/lib/api.ts")
            return 1
        shutil.copy2(HARNESS, tmpdir / HARNESS.name)
        fixture_path = tmpdir / "fixture.json"
        fixture_path.write_text(json.dumps(fixture), encoding="utf-8")
        harness_result = subprocess.run(
            [shutil.which("node") or "node", str(tmpdir / HARNESS.name),
             str(tmpdir / "api.js"), str(fixture_path)],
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

    print("PASS: publish confirmation verified (read-back is the "
          "whole verdict for post, envelope and tip profile, "
          f"{summary.get('assertions')} assertions)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
