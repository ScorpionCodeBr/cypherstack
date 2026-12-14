"""Documentation consistency: every relative Markdown link resolves.

The external reviewer package and the README are the entry points
for a first reader; a relative link that points at a path that does
not exist (``frontend/README.md`` linking ``docs/...`` instead of
``../docs/...``) sends that reader to a dead end and undermines the
package's credibility. This test walks the shipped Markdown files
and asserts each relative link target exists on disk.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")


def _shipped_markdown() -> list[Path]:
    files = sorted(ROOT.glob("*.md"))
    files += sorted((ROOT / "docs").rglob("*.md"))
    files.append(ROOT / "frontend" / "README.md")
    return files


def test_relative_markdown_links_resolve() -> None:
    broken: list[str] = []
    for md in _shipped_markdown():
        text = md.read_text(encoding="utf-8")
        for match in _LINK_RE.finditer(text):
            target = match.group(1).strip().split("#", 1)[0]
            if not target or "://" in target or target.startswith("mailto:"):
                continue
            if not (md.parent / target).exists():
                broken.append(f"{md.relative_to(ROOT)} -> {match.group(1)}")
    assert broken == []
