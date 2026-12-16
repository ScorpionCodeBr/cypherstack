"""Writer-draft tests (frontend draft autosave).

The unpublished title/body/tags and the encrypt toggle autosave to
localStorage, bound to the author's public key, so a reload or a
killed mobile tab no longer erases a long draft — or silently
resets a locked-intended draft to publish in the clear. Another
identity restores nothing and clears nothing, corrupt and
extra-field entries are refused, an empty draft clears the
author's own stored one, and failing storage never breaks the
writer. The logic lives in TypeScript
(``frontend/src/lib/draft.ts``), so these tests drive
``scripts/draft_check.py``, which compiles the real module and
runs it in Node against a fake storage — the same pattern as the
offline-cache tests.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_writer_draft_check_script():
    """End-to-end check: round-trip, author binding, caps, corrupt
    and failing storage.

    Skipped where node or the frontend toolchain is unavailable
    (autosave is a progressive enhancement — the writer still works
    without it, it just cannot survive a reload).
    """
    if shutil.which("node") is None:
        pytest.skip("node is not on PATH")
    if not (ROOT / "frontend" / "node_modules" / ".bin" / "tsc").exists():
        pytest.skip("frontend dependencies not installed (run `npm ci` in frontend/)")
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "draft_check.py")],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS: writer draft verified" in result.stdout
    assert "[ok] draft round-trip keeps the encrypt toggle on" in result.stdout
    assert "[ok] another author's draft is not restored" in result.stdout
    assert "[ok] another author's empty draft clears nothing" in result.stdout
    assert "[ok] empty draft save clears and returns true" in result.stdout
    assert "[ok] draft carrying an extra field is refused" in result.stdout
    assert "[ok] over-cap draft leaves the stored draft intact" in result.stdout
    assert "[ok] failing storage: save returns false" in result.stdout
