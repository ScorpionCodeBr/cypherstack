"""Node-address tests (frontend chosen-node persistence).

The reader's node address lived only in component state, so
every reload silently reset it to the local default while the
identity, follows/blocks, draft and caches persisted — a reader
pointed at a volunteer node had to retype the address after
every reload. The logic lives in TypeScript
(``frontend/src/lib/nodeUrl.ts``), so these tests drive
``scripts/node_url_check.py``, which compiles the real module
and runs it in Node against a fake storage — the same pattern
as the author-sets tests.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_node_url_check_script():
    """End-to-end check: normalized round-trip, invalid/corrupt
    refusal and deletion, credentials never persisted, an invalid
    save never clobbering, and failing storage.

    Skipped where node or the frontend toolchain is unavailable
    (persistence is a progressive enhancement — the typed address
    still applies for the session without it).
    """
    if shutil.which("node") is None:
        pytest.skip("node is not on PATH")
    if not (ROOT / "frontend" / "node_modules" / ".bin" / "tsc").exists():
        pytest.skip("frontend dependencies not installed (run `npm ci` in frontend/)")
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "node_url_check.py")],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS: node address verified" in result.stdout
    assert "[ok] chosen node address survives a reload" in result.stdout
    assert "[ok] credentials in the address refused" in result.stdout
    assert "[ok] invalid save writes nothing and keeps the stored address" in result.stdout
    assert "[ok] failing storage: save returns null, no throw" in result.stdout
