"""Author-sets tests (frontend followed/blocked persistence).

Follows and blocks were the last reader state loaded with a bare
cast and saved with an unguarded ``setItem`` inside the toggle:
a planted or corrupt entry loaded as-is and was re-saved forever,
and a full storage made blocking an author throw instead of
applying for the session. The logic lives in TypeScript
(``frontend/src/lib/authorSets.ts``), so these tests drive
``scripts/author_sets_check.py``, which compiles the real module
and runs it in Node against a fake storage — the same pattern as
the writer-draft tests.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_author_sets_check_script():
    """End-to-end check: round-trip, junk/non-array refusal and
    healing, entry cap, corrupt and failing storage.

    Skipped where node or the frontend toolchain is unavailable
    (persistence is a progressive enhancement — follows and blocks
    still apply in memory for the session without it).
    """
    if shutil.which("node") is None:
        pytest.skip("node is not on PATH")
    if not (ROOT / "frontend" / "node_modules" / ".bin" / "tsc").exists():
        pytest.skip("frontend dependencies not installed (run `npm ci` in frontend/)")
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "author_sets_check.py")],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS: author sets verified" in result.stdout
    assert "[ok] stored format is the plain JSON array existing readers wrote" in result.stdout
    assert "[ok] only well-formed author keys load, deduplicated" in result.stdout
    assert "[ok] JSON string entry loads empty" in result.stdout
    assert "[ok] over-cap save leaves the stored set intact" in result.stdout
    assert "[ok] failing storage: save returns false, no throw" in result.stdout
