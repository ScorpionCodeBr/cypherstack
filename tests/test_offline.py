"""Offline-cache tests (ROADMAP.md v0.3).

Posts the browser already fetched are cached in localStorage, so the
reader keeps working when the node — or the connection — is gone.
Locked posts cache as envelopes only (ciphertext and teaser, never
a key or a decrypted body), so a key-holder can still unlock
offline, verified retract tombstones cache as exact six-field
shape only, so a retraction this browser verified is not forgotten
when a later node still serves the post, and verified
key-revocation statements cache as exact eight-field shape per
kind, so a revoked/rotated banner this browser verified survives
a reload with no node reachable, and verified tip profiles cache
as exact six-field shape, so a tip panel — or a signed empty
retraction profile — this browser verified survives a reload
with no node reachable and a stale node cannot resurrect
retracted addresses. The
cache logic lives in TypeScript (``frontend/src/lib/offline.ts``), so
these tests drive ``scripts/offline_check.py``, which compiles the real
module and runs it in Node against a fake storage — the same pattern
as the interop tests.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_offline_cache_check_script():
    """End-to-end check: save/load, merge, caps, corrupt and failing storage.

    Skipped where node or the frontend toolchain is unavailable (the
    cache is a progressive enhancement — the reader still works without
    it, it just cannot read offline).
    """
    if shutil.which("node") is None:
        pytest.skip("node is not on PATH")
    if not (ROOT / "frontend" / "node_modules" / ".bin" / "tsc").exists():
        pytest.skip("frontend dependencies not installed (run `npm ci` in frontend/)")
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "offline_check.py")],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS: offline cache verified" in result.stdout
    assert "[ok] corrupt cache loads null" in result.stdout
    assert "[ok] merge lets the fresh copy win on the same CID" in result.stdout
    assert "[ok] union keeps cache-only posts when the node serves none" in result.stdout
    assert "[ok] union is not trimmed to cache bounds" in result.stdout
    assert "[ok] failing storage: save returns false" in result.stdout
    assert "[ok] envelope round-trip keeps both" in result.stdout
    assert "[ok] save drops key/body instead of writing them to disk" in result.stdout
    assert "[ok] cached key/body entry loads null" in result.stdout
    assert "[ok] future-dated envelope orders by first sighting" in result.stdout
    assert "[ok] tombstone round-trip keeps both" in result.stdout
    assert "[ok] tombstone carrying an extra field is refused" in result.stdout
    assert "[ok] same post and author keeps only the newest tombstone" in result.stdout
    assert "[ok] tombstone count cap keeps 1000" in result.stdout
    assert "[ok] remembering a tombstone merges with the cached ones" in result.stdout
    assert "[ok] envelope CID passes tombstone validation" in result.stdout
    assert "[ok] tip-profile CID fails tombstone validation" in result.stdout
    assert "[ok] envelope tombstone is remembered in the cache" in result.stdout
    assert "[ok] revocation round-trip keeps commit and revoke" in result.stdout
    assert "[ok] revocation carrying an extra field is refused" in result.stdout
    assert "[ok] equal-seq revocation keeps the first-seen statement" in result.stdout
    assert "[ok] lower-seq replay never downgrades the remembered revocation" in result.stdout
    assert "[ok] only verified statements for the author may be remembered" in result.stdout
    assert "[ok] active status never replaces a remembered revocation" in result.stdout
    assert "[ok] revocation count cap keeps 500" in result.stdout
    assert "[ok] corrupt revocation entry is deleted" in result.stdout
    assert "[ok] tip profile round-trip keeps profile and retraction" in result.stdout
    assert "[ok] tip profile carrying an extra field is refused" in result.stdout
    assert "[ok] tip address carrying a key field is refused" in result.stdout
    assert "[ok] equal-timestamp tip profile keeps the first-seen profile" in result.stdout
    assert "[ok] older profile never resurrects retracted tip addresses" in result.stdout
    assert "[ok] a stranger's tip profile is never shown for this author" in result.stdout
    assert "[ok] tip profile count cap keeps 250" in result.stdout
    assert "[ok] corrupt tip cache entry is deleted" in result.stdout
