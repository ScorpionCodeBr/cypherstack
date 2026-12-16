"""Frontend identity backup/persistence tests.

The reader showed a 128-hex tweetnacl secret key as the backup
while its import box asked for (and the Python library exports) a
64-hex seed — and the restore path rejected the 64-hex form, so a
Python backup could not be restored in the browser and a reader
backup could not be restored in Python. Saving was also a bare
``setItem``: full or blocked storage made creating an identity
throw before it was shown and misreported a valid import as an
invalid key. The logic lives in TypeScript
(``frontend/src/lib/crypto.ts``), so these tests drive
``scripts/identity_check.py``, which compiles the real module and
runs it in Node against a fake storage.

Run with: .venv/bin/python -m pytest tests/ -v
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_identity_check_script():
    """Both backup spellings restore the same identity (the 64-hex
    seed pinned to the Python library's derivation by a fixed test
    vector), a mismatched legacy key is refused, only the seed is
    stored, corrupt entries heal, failing storage never throws."""
    if shutil.which("node") is None:
        pytest.skip("node is not on PATH")
    if not (ROOT / "frontend" / "node_modules" / ".bin" / "tsc").exists():
        pytest.skip("frontend dependencies not installed (run `npm ci` in frontend/)")
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "identity_check.py")],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS: identity verified" in result.stdout
    assert "[ok] Python 64-hex backup derives the same public key here" in result.stdout
    assert "[ok] 64-hex seed restores the same identity" in result.stdout
    assert "[ok] legacy 128-hex backup restores the same identity" in result.stdout
    assert "[ok] legacy key with mismatched public half is refused" in result.stdout
    assert "[ok] failing storage: save returns false, no throw" in result.stdout
