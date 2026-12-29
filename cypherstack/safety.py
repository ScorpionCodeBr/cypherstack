"""Local unwanted/illegal content filtering and portable hash-blocklist exchange.

CypherStack already ships local per-author anti-spam quotas
(``antispam.py``) and a fail-closed local CID denylist (``denylist.json``
in ``store.py``). This module adds the two complementary operator tools
without introducing any central server or global takedown switch:

1. **Local content filter** (:class:`ContentFilter`, persisted fail-closed
   to ``content_filter.json``): lets a volunteer node refuse incoming
   plain posts whose title, body, or tags match operator-configured
   blocked tags or accent-folded terms before storing or gossiping them.
2. **Portable CID blocklist exchange** (:func:`export_denylist_bundle`,
   :func:`import_denylist_bundle`): exports and imports validated,
   bounded JSON bundles of banned CIDs directly into ``Store.deny()``,
   allowing operators to share or subscribe to trusted community or
   illegal-content hash lists locally.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

CONTENT_FILTER_FILE = "content_filter.json"
CONTENT_FILTER_FORMAT = "cypherstack-content-filter/1"
DENYLIST_BUNDLE_FORMAT = "cypherstack-denylist-bundle/1"

MAX_FILTER_ENTRIES = 512
MAX_FILTER_TERM_LENGTH = 120
MAX_BUNDLE_ENTRIES = 100_000
MAX_STATE_BYTES = 16 * 1024 * 1024

_CID_RE = re.compile(r"^[a-z0-9]{2,8}-[0-9a-f]{64}$")


class SafetyError(ValueError):
    """Raised when a fail-closed safety file or blocklist bundle is invalid."""


def _fold_text(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text or "")
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return " ".join(stripped.lower().split())


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=False).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        try:
            os.write(fd, raw)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _read_bounded_json(path: Path, label: str) -> dict:
    try:
        if path.is_symlink():
            raise SafetyError(f"{label} must not be a symlink: {path}")
        size = path.stat().st_size
        if size > MAX_STATE_BYTES:
            raise SafetyError(f"{label} exceeds size cap ({size} bytes)")
        data = json.loads(path.read_text(encoding="utf-8"))
    except SafetyError:
        raise
    except (OSError, ValueError, UnicodeDecodeError) as error:
        raise SafetyError(f"unreadable {label} in {path}: {error}") from error
    if not isinstance(data, dict):
        raise SafetyError(f"{label} in {path} must be a JSON object")
    return data


@dataclass(frozen=True)
class ContentFilter:
    """Operator-configured local filter refusing unwanted tags or terms."""

    blocked_tags: frozenset[str] = field(default_factory=frozenset)
    blocked_terms: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        for attr in ("blocked_tags", "blocked_terms"):
            raw = getattr(self, attr) or ()
            if len(raw) > MAX_FILTER_ENTRIES:
                raise SafetyError(f"{attr} exceeds {MAX_FILTER_ENTRIES} entries")
            cleaned = set()
            for item in raw:
                if not isinstance(item, str):
                    raise SafetyError(f"{attr} entries must be strings")
                folded = _fold_text(item)
                if not folded:
                    continue
                if len(folded) > MAX_FILTER_TERM_LENGTH:
                    raise SafetyError(f"{attr} entry too long")
                cleaned.add(folded)
            object.__setattr__(self, attr, frozenset(cleaned))

    @property
    def is_empty(self) -> bool:
        return not self.blocked_tags and not self.blocked_terms

    def match_reason(self, *, title: str = "", body: str = "",
                     tags: tuple[str, ...] | list[str] = ()) -> str | None:
        """Return the matched rule label if blocked, or None if allowed."""
        if self.is_empty:
            return None
        if self.blocked_tags and tags:
            for tag in tags:
                folded = _fold_text(str(tag))
                if folded in self.blocked_tags:
                    return f"tag:{folded}"
        if self.blocked_terms:
            haystack = " ".join(
                _fold_text(part)
                for part in (title, body,
                             " ".join(str(t) for t in (tags or ())))
                if part)
            for term in sorted(self.blocked_terms):
                if term in haystack:
                    return f"term:{term}"
        return None

    def to_dict(self) -> dict:
        return {
            "format": CONTENT_FILTER_FORMAT,
            "blocked_tags": sorted(self.blocked_tags),
            "blocked_terms": sorted(self.blocked_terms),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ContentFilter":
        if not isinstance(data, dict) or \
                data.get("format") != CONTENT_FILTER_FORMAT:
            raise SafetyError("invalid content filter format")
        return cls(
            blocked_tags=frozenset(data.get("blocked_tags") or ()),
            blocked_terms=frozenset(data.get("blocked_terms") or ()),
        )

    def save(self, directory: Path) -> None:
        _atomic_write_json(Path(directory) / CONTENT_FILTER_FILE,
                           self.to_dict())

    @classmethod
    def load(cls, directory: Path) -> "ContentFilter":
        path = Path(directory) / CONTENT_FILTER_FILE
        if not os.path.lexists(path):
            return cls()
        return cls.from_dict(_read_bounded_json(path, "content filter"))


def export_denylist_bundle(cids: list[str] | set[str] | frozenset[str],
                           *, reason: str = "illegal") -> dict:
    """Export a validated, portable JSON blocklist bundle of CIDs."""
    cleaned = sorted({str(c).strip().lower() for c in cids if str(c).strip()})
    if len(cleaned) > MAX_BUNDLE_ENTRIES:
        raise SafetyError("denylist bundle exceeds maximum entries")
    for cid in cleaned:
        if not _CID_RE.match(cid):
            raise SafetyError(f"invalid CID in bundle: {cid!r}")
    return {
        "format": DENYLIST_BUNDLE_FORMAT,
        "reason": str(reason or "illegal").strip().lower()[:64],
        "cids": cleaned,
    }


def import_denylist_bundle(store, bundle: dict) -> int:
    """Import a validated CID blocklist bundle into ``store`` via ``deny()``."""
    if not isinstance(bundle, dict) or \
            bundle.get("format") != DENYLIST_BUNDLE_FORMAT:
        raise SafetyError("invalid denylist bundle format")
    cids = bundle.get("cids")
    if not isinstance(cids, list):
        raise SafetyError("bundle cids must be a JSON list")
    if len(cids) > MAX_BUNDLE_ENTRIES:
        raise SafetyError("denylist bundle exceeds maximum entries")
    added = 0
    for raw in cids:
        if not isinstance(raw, str) or not _CID_RE.match(raw):
            raise SafetyError(f"invalid CID in bundle: {raw!r}")
        if not store.is_denied(raw):
            store.deny(raw)
            added += 1
    return added
