"""Storage pruning policy: community archives + opt-in expiry.

A volunteer node is a librarian, not a data center. Text posts are
tiny, but a node that runs forever still grows forever — and an
operator on a Raspberry Pi should not have to choose between keeping
the commons alive and running out of disk. Encrypted envelopes are
not tiny (up to ~1 MiB of ciphertext each), so the node's policy
covers plain posts and envelopes under one unified budget: an
operator who caps disk use caps all of it, not just the plain half.

Pruning is therefore *local, opt-in, and archival*:

- Nothing is pruned unless the operator sets a policy. The default
  is to keep everything, as in v0.1.
- Pruning never deletes from the network. It removes items from
  *this node's* disk only. Every other node that replicated the item
  keeps its copy; the item survives as long as one copy survives.
- Before an item is deleted it can be written to a community
  archive: a plain JSON-lines file of verified posts and encrypted
  envelopes (one JSON document per line, told apart by CID prefix)
  that any node can re-import later (``VolunteerNode.restore_archive``;
  ``restore_archive`` here restores the plain posts), or hand to an
  archive volunteer who keeps cold copies of the commons. The
  archive holds ciphertext only for envelopes — never a decryption
  key, which the node never sees.
- Pinned items (a post CID or an envelope CID) and pinned authors
  are never pruned. An operator who cares about a particular author
  or item can keep them forever, regardless of age or disk budget.

What the policy can limit:

- ``max_age_seconds`` — opt-in expiry: drop items older than this.
  Off by default. An operator who sets it should say so publicly
  (their node's ``/info`` reports the policy), so readers and authors
  know this node is not an archive.
- ``max_posts`` — keep at most this many items in total (plain posts
  plus encrypted envelopes; the field name predates envelopes and
  is kept for the CLI and ``/info``), oldest first out.
- ``max_bytes`` — keep total stored JSON bytes (posts plus
  envelopes) under this budget, oldest first out.

When several limits apply, the union of their selections is pruned,
oldest first. Within a limit, pinned items are skipped and newer
items are kept in preference to older ones.

Reliable time, local half (see ``docs/RELIABLE_TIME.md``): when the
caller supplies the store's node-observed ``first_seen`` record, age
eligibility is measured from receipt time, never the
author-asserted ``created_at`` — a backdated item received today is
not age-pruned today, and a future-dated item cannot evade age
pruning past ``first_seen + max_age_seconds``. Oldest-first
ordering (which items the count/byte caps sacrifice, and the order
of the result) uses effective time, ``min(created_at, first_seen)``,
the same clock the feed orders by. Without a record, both fall back
to ``created_at`` (the pre-policy behaviour for direct callers).
Posts and envelopes both carry receipt records, so both age by the
same clock.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Protocol, TypeVar

from .timekeeping import age_reference_time, effective_time

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .post import Post
    from .store import ContentStore

ARCHIVE_FORMAT = "cypherstack-archive/1"

#: Byte cap on one archive line, checked while streaming, before
#: the line is ever parsed. The same 2 MiB the node allows one post
#: or envelope document on the wire (``node.MAX_POST_JSON_BYTES``;
#: not imported — the node imports this module), and provably above
#: anything this program exports: the largest plain post is a
#: 256 KiB body whose every byte JSON-escapes to six, plus escaped
#: title/tags and fields, under 1.6 MB; the largest envelope is
#: 1 MiB of ciphertext base64-encoded (1,398,104 characters) plus
#: the same small fields, under 1.45 MB. So no legitimate archive
#: this program wrote can hold a refused line, while a 50 MB junk
#: line is skipped by length instead of read and parsed whole.
#: There is deliberately no cap on the archive *file*: a large
#: restore is legitimate, exports may be split or not, and the
#: reader streams line by line, so no line is ever held beyond
#: this cap however long the file runs. The honest limits that
#: remain: restore time is linear in the number of distinct lines,
#: one line hash is remembered per distinct line, and the verified
#: documents themselves are returned as a list, as before.
MAX_ARCHIVE_LINE_BYTES = 2 * 1024 * 1024

#: The canonical forms a pin may name: a prunable CID (a post or an
#: encrypted envelope — the same forms ``store.is_valid_pruned_cid``
#: accepts) and an author key. Kept local so this module stays free
#: of the document modules, as the store's own copies are.
_PINNED_CID_RE = re.compile(r"^cs1-(?:enc-)?[0-9a-f]{64}$")
_PINNED_AUTHOR_RE = re.compile(r"^[0-9a-f]{64}$")


def _normalized_pins(pins, pattern: re.Pattern, what: str) -> frozenset[str]:
    """Operator pins in canonical form, or a refusal naming the pin.

    A pin is a promise that something will never be deleted, so a
    pin that can never match must fail loudly at startup, not be
    counted in ``/info`` while the item it was meant to keep is
    pruned: one character lost in a paste, a tip-profile or
    revocation ID (kinds pruning never touches), or plain garbage
    all used to be accepted exactly as typed. Harmless spellings
    are not typos, though — capitals and stray whitespace normalize
    away, the same leniency reader input gets
    (``post.normalize_author_hex``), so another spelling of a pin
    is the same pin. Documents on the wire get no such leniency.
    """
    if isinstance(pins, (str, bytes)):
        # One bare string would otherwise iterate as single
        # characters, none of them a pin.
        raise ValueError(f"{what} pins must be a collection of pins, "
                         "not one string")
    normalized = set()
    for pin in pins:
        cleaned = ("".join(pin.split()).lower()
                   if isinstance(pin, str) else "")
        if not pattern.match(cleaned):
            shown = repr(pin)
            if len(shown) > 90:
                shown = shown[:87] + "..."
            raise ValueError(f"not a {what} pin: {shown}")
        normalized.add(cleaned)
    return frozenset(normalized)


class PrunableItem(Protocol):
    """What pruning needs from an item, plain post or envelope.

    Both document kinds carry exactly these fields, so one policy
    selection runs over the union: ``cid`` (``cs1-…`` for a post,
    ``cs1-enc-…`` for an envelope), ``author``, ``created_at``, and
    ``to_json()`` for the byte budget.
    """

    cid: str
    author: str
    created_at: int

    def to_json(self) -> str: ...

    def verify(self) -> bool: ...


ItemT = TypeVar("ItemT", bound=PrunableItem)


@dataclass(frozen=True)
class PrunePolicy:
    """An operator's local retention policy. All limits are optional;
    a policy with no limits prunes nothing. At node level the limits
    cover plain posts and encrypted envelopes together:
    ``max_posts`` is the total item count kept, ``max_bytes`` the
    total JSON bytes, and ``pinned_cids`` may name envelope CIDs as
    well as post CIDs."""

    max_posts: int | None = None
    max_bytes: int | None = None
    max_age_seconds: int | None = None
    pinned_cids: frozenset[str] = frozenset()
    pinned_authors: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        for name, value in (("max_posts", self.max_posts),
                            ("max_bytes", self.max_bytes),
                            ("max_age_seconds", self.max_age_seconds)):
            if value is not None and value < 0:
                raise ValueError(f"{name} must not be negative")
        # Pins are validated even when no limit is set: a pin typed
        # today and a limit added next month must not turn a silent
        # typo into a deletion. A well-formed pin for content this
        # node does not hold yet stays legal — pinning ahead of
        # arrival is the point of a pin.
        object.__setattr__(self, "pinned_cids", _normalized_pins(
            self.pinned_cids, _PINNED_CID_RE,
            "post or encrypted-envelope CID (cs1- or cs1-enc- plus "
            "64 hex characters)"))
        object.__setattr__(self, "pinned_authors", _normalized_pins(
            self.pinned_authors, _PINNED_AUTHOR_RE,
            "author public key (64 hex characters)"))

    @property
    def is_empty(self) -> bool:
        return (self.max_posts is None and self.max_bytes is None
                and self.max_age_seconds is None)

    def to_dict(self) -> dict:
        """Public description of the policy (for /info)."""
        return {
            "max_posts": self.max_posts,
            "max_bytes": self.max_bytes,
            "max_age_seconds": self.max_age_seconds,
            "pinned_posts": len(self.pinned_cids),
            "pinned_authors": len(self.pinned_authors),
        }


def _eligible(item: PrunableItem, policy: PrunePolicy) -> bool:
    """An item may be pruned only if neither it nor its author is pinned."""
    return item.cid not in policy.pinned_cids \
        and item.author not in policy.pinned_authors


def select_for_prune(items: Sequence[ItemT], policy: PrunePolicy,
                     now: int | None = None,
                     first_seen: Mapping[str, int] | None = None,
                     ) -> list[ItemT]:
    """Choose which items a policy would remove, oldest first.

    ``items`` are plain posts, encrypted envelopes, or the union of
    both (the node's unified budget), in any order; the result is
    sorted oldest first so a caller that stops early still drops the
    oldest items first. ``max_posts`` caps the total item count and
    ``max_bytes`` the total JSON bytes across everything passed in.

    ``first_seen`` is the store's node-observed receipt record
    (CID -> Unix seconds). Age eligibility is measured from it and
    oldest-first ordering uses effective time
    ``min(created_at, first_seen)``; an item missing from the record
    (or no record at all) falls back to its claimed ``created_at``.
    """
    if policy.is_empty:
        return []
    now = int(now if now is not None else time.time())
    seen = first_seen if first_seen is not None else {}

    def order_key(item: ItemT) -> tuple[int, str]:
        return (effective_time(item.created_at, seen.get(item.cid)),
                item.cid)

    # Oldest first: pruning always sacrifices the oldest eligible item.
    ordered = sorted(items, key=order_key)
    eligible = [p for p in ordered if _eligible(p, policy)]
    selected: dict[str, ItemT] = {}

    # 1. Opt-in expiry: anything older than the age limit goes.
    if policy.max_age_seconds is not None:
        cutoff = now - policy.max_age_seconds
        for item in eligible:
            if age_reference_time(item.created_at,
                                  seen.get(item.cid)) <= cutoff:
                selected[item.cid] = item

    # 2. Item-count cap: keep the newest max_posts items in total,
    #    drop the rest. Items already selected by the age rule count
    #    toward the excess — they are leaving anyway.
    if policy.max_posts is not None:
        remaining = len(items) - len(selected) - policy.max_posts
        dropped = 0
        for item in eligible:
            if dropped >= remaining:
                break
            if item.cid not in selected:
                selected[item.cid] = item
                dropped += 1

    # 3. Byte cap: drop the oldest eligible items until under budget.
    #    Pinned items count toward the total but are never dropped, so
    #    a node full of pins can exceed the budget — that is the
    #    operator's explicit choice, not a bug. Items already selected
    #    above no longer count toward the total.
    if policy.max_bytes is not None:
        total = sum(len(p.to_json().encode("utf-8")) for p in items
                    if p.cid not in selected)
        for item in eligible:
            if total <= policy.max_bytes:
                break
            if item.cid not in selected:
                selected[item.cid] = item
                total -= len(item.to_json().encode("utf-8"))

    return [selected[cid] for cid in
            sorted(selected, key=lambda c: order_key(selected[c]))]


# ---------------------------------------------------------------------------
# Community archives: plain JSON-lines files any node can re-import.
# One verified document per line — a plain post (``cs1-…``) or an
# encrypted envelope (``cs1-enc-…``, ciphertext only, never a key).
# The header/format string is unchanged from the posts-only era:
# an older reader skips envelope lines as unverified non-posts, and
# this reader skips post lines when asked for envelopes.
# ---------------------------------------------------------------------------

def write_archive(items: Sequence[PrunableItem], path: str | Path,
                  now: int | None = None) -> int:
    """Append verified posts/envelopes to an archive. Returns written.

    The file is one JSON object per line: a header line first, then
    one document per line. Appending keeps a long-running archive in
    a single file an operator can copy, share, or hand to an archive
    volunteer. Only items that verify are written.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    now = int(now if now is not None else time.time())
    written = 0
    with path.open("a", encoding="utf-8") as fh:
        if path.stat().st_size == 0:
            fh.write(json.dumps(
                {"archive": ARCHIVE_FORMAT, "created_at": now},
                sort_keys=True) + "\n")
        for item in items:
            if not item.verify():
                continue
            fh.write(item.to_json() + "\n")
            written += 1
    return written


def _bounded_archive_lines(fh):
    """Yield archive lines within ``MAX_ARCHIVE_LINE_BYTES``, streaming.

    ``readline`` is given a bound, so an oversized line is never
    held whole: its first chunk already proves it too long, and the
    rest is discarded in small chunks up to its newline, after
    which the next line is read normally — one giant junk line
    costs its own length in I/O, never memory, and never the valid
    lines around it.
    """
    # Room for a full-size line plus its terminator (\r\n at most);
    # a chunk that fills this without a newline is oversized.
    bound = MAX_ARCHIVE_LINE_BYTES + 3
    while True:
        chunk = fh.readline(bound)
        if not chunk:
            return
        if len(chunk) == bound and not chunk.endswith(b"\n"):
            while chunk and not chunk.endswith(b"\n"):
                chunk = fh.readline(64 * 1024)
            continue
        line = chunk.rstrip(b"\r\n")
        if len(line) <= MAX_ARCHIVE_LINE_BYTES:
            yield line


def _archive_documents(path: str | Path):
    """Yield the JSON objects in an archive file, skipping junk lines.

    An archive is untrusted input, just like a peer's gossip:
    malformed lines and non-objects never reach the parsers. That
    now covers the lines that used to abort the whole restore — a
    line nested too deeply for the JSON parser (``RecursionError``
    inside ``json.loads``, refused cleanly by
    ``post.loads_strict_json``), a line that is not UTF-8 at all
    (the old whole-file ``read_text`` raised on it), and a line
    over ``MAX_ARCHIVE_LINE_BYTES`` — each skipped on its own, with
    the valid posts around it kept. Signed documents are read
    strictly, as on the wire: a duplicated key gets no second
    reading. Identical lines are yielded once, by hash, before any
    parsing: the same valid post pasted 5,000 times is parsed and
    verified once, not 5,000 times.
    """
    from .post import loads_strict_json

    seen_lines: set[bytes] = set()
    with Path(path).open("rb") as fh:
        for raw in _bounded_archive_lines(fh):
            raw = raw.strip()
            if not raw:
                continue
            digest = hashlib.sha256(raw).digest()
            if digest in seen_lines:
                continue
            seen_lines.add(digest)
            try:
                data = loads_strict_json(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            if isinstance(data, dict) and "cid" in data:
                yield data


def read_archive(path: str | Path) -> list["Post"]:
    """Read the verified plain posts from an archive file.

    Envelope lines, malformed lines, and unverified posts are
    skipped — an archive is untrusted input, just like gossip.
    """
    from .post import Post

    posts: list[Post] = []
    verified: set[str] = set()
    for data in _archive_documents(path):
        if str(data.get("cid", "")).startswith("cs1-enc-"):
            continue
        # A CID already verified in this file is not verified again
        # under a different spelling of the same line (identical
        # lines never even reach here). Only *verified* CIDs are
        # remembered: a forged line squatting on a CID must never
        # block the genuine post further down the file.
        if isinstance(data.get("cid"), str) \
                and data["cid"] in verified:
            continue
        try:
            post = Post.from_dict(data)
        except (ValueError, KeyError, TypeError):
            continue
        if post.verify():
            verified.add(post.cid)
            posts.append(post)
    return posts


def read_archive_envelopes(path: str | Path) -> list:
    """Read the verified encrypted envelopes from an archive file.

    Plain-post lines, malformed lines, and unverified envelopes
    are skipped. What comes back is ciphertext with its public
    teaser — an archive never contains a decryption key.
    """
    from .encrypted import EncryptedPost

    envelopes = []
    verified: set[str] = set()
    for data in _archive_documents(path):
        if not str(data.get("cid", "")).startswith("cs1-enc-"):
            continue
        # As in read_archive: verified CIDs only, so a forged line
        # cannot squat on a genuine envelope's CID.
        if isinstance(data.get("cid"), str) \
                and data["cid"] in verified:
            continue
        try:
            envelope = EncryptedPost.from_dict(data)
        except (ValueError, KeyError, TypeError):
            continue
        if envelope.verify():
            verified.add(envelope.cid)
            envelopes.append(envelope)
    return envelopes


def restore_archive(store: "ContentStore", path: str | Path) -> int:
    """Re-import an archive's verified plain posts into a store.

    Returns the number of posts newly stored. Posts already held are
    a no-op (content addressing); unverified lines never enter.
    Envelopes in the same file are not this function's business —
    a node restores both kinds with ``VolunteerNode.restore_archive``.

    Restoring is an explicit operator action, so it lifts the pruned
    memory for the posts it brings back — that is how an archive
    volunteer un-prunes. It never lifts an operator deletion: a
    denied CID in the archive stays refused, because a deletion the
    operator made on purpose (possibly under a legal order) must not
    be undone by re-importing a file.
    """
    new = 0
    for post in read_archive(path):
        if store.has(post.cid) or store.is_denied(post.cid):
            continue
        store.forget_pruned(post.cid)
        if store.put(post):
            new += 1
    return new
