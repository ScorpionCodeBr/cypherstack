"""Storage pruning policy: community archives + opt-in expiry.

A volunteer node is a librarian, not a data center. Text posts are
tiny, but a node that runs forever still grows forever — and an
operator on a Raspberry Pi should not have to choose between keeping
the commons alive and running out of disk.

Pruning is therefore *local, opt-in, and archival*:

- Nothing is pruned unless the operator sets a policy. The default
  is to keep everything, as in v0.1.
- Pruning never deletes from the network. It removes posts from
  *this node's* disk only. Every other node that replicated the post
  keeps its copy; the post survives as long as one copy survives.
- Before anything is deleted it can be written to a community
  archive: a plain JSON-lines file of verified posts that any node
  can re-import later (`restore_archive`), or hand to an archive
  volunteer who keeps cold copies of the commons.
- Pinned posts and pinned authors are never pruned. An operator who
  cares about a particular author or post can keep them forever,
  regardless of age or disk budget.

What the policy can limit:

- ``max_age_seconds`` — opt-in expiry: drop posts older than this.
  Off by default. An operator who sets it should say so publicly
  (their node's ``/info`` reports the policy), so readers and authors
  know this node is not an archive.
- ``max_posts`` — keep at most this many posts, oldest first out.
- ``max_bytes`` — keep total stored bytes under this budget, oldest
  first out.

When several limits apply, the union of their selections is pruned,
oldest first. Within a limit, pinned posts are skipped and newer
posts are kept in preference to older ones.

Reliable time, local half (see ``docs/RELIABLE_TIME.md``): when the
caller supplies the store's node-observed ``first_seen`` record, age
eligibility is measured from receipt time, never the
author-asserted ``created_at`` — a backdated post received today is
not age-pruned today, and a future-dated post cannot evade age
pruning past ``first_seen + max_age_seconds``. Oldest-first
ordering (which posts the count/byte caps sacrifice, and the order
of the result) uses effective time, ``min(created_at, first_seen)``,
the same clock the feed orders by. Without a record, both fall back
to ``created_at`` (the pre-policy behaviour for direct callers).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from collections.abc import Mapping
from typing import TYPE_CHECKING

from .timekeeping import age_reference_time, effective_time

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .post import Post
    from .store import ContentStore

ARCHIVE_FORMAT = "cypherstack-archive/1"


@dataclass(frozen=True)
class PrunePolicy:
    """An operator's local retention policy. All limits are optional;
    a policy with no limits prunes nothing."""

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


def _eligible(post: "Post", policy: PrunePolicy) -> bool:
    """A post may be pruned only if neither it nor its author is pinned."""
    return post.cid not in policy.pinned_cids and post.author not in policy.pinned_authors


def select_for_prune(posts: list["Post"], policy: PrunePolicy,
                     now: int | None = None,
                     first_seen: Mapping[str, int] | None = None,
                     ) -> list["Post"]:
    """Choose which posts a policy would remove, oldest first.

    ``posts`` may be in any order; the result is sorted oldest first
    so a caller that stops early still drops the oldest posts first.

    ``first_seen`` is the store's node-observed receipt record
    (CID -> Unix seconds). Age eligibility is measured from it and
    oldest-first ordering uses effective time
    ``min(created_at, first_seen)``; a post missing from the record
    (or no record at all) falls back to its claimed ``created_at``.
    """
    if policy.is_empty:
        return []
    now = int(now if now is not None else time.time())
    seen = first_seen if first_seen is not None else {}

    def order_key(post: "Post") -> tuple[int, str]:
        return (effective_time(post.created_at, seen.get(post.cid)),
                post.cid)

    # Oldest first: pruning always sacrifices the oldest eligible post.
    ordered = sorted(posts, key=order_key)
    eligible = [p for p in ordered if _eligible(p, policy)]
    selected: dict[str, Post] = {}

    # 1. Opt-in expiry: anything older than the age limit goes.
    if policy.max_age_seconds is not None:
        cutoff = now - policy.max_age_seconds
        for post in eligible:
            if age_reference_time(post.created_at,
                                  seen.get(post.cid)) <= cutoff:
                selected[post.cid] = post

    # 2. Post-count cap: keep the newest max_posts, drop the rest.
    #    Posts already selected by the age rule count toward the
    #    excess — they are leaving anyway.
    if policy.max_posts is not None:
        remaining = len(posts) - len(selected) - policy.max_posts
        dropped = 0
        for post in eligible:
            if dropped >= remaining:
                break
            if post.cid not in selected:
                selected[post.cid] = post
                dropped += 1

    # 3. Byte cap: drop the oldest eligible posts until under budget.
    #    Pinned posts count toward the total but are never dropped, so
    #    a store full of pins can exceed the budget — that is the
    #    operator's explicit choice, not a bug. Posts already selected
    #    above no longer count toward the total.
    if policy.max_bytes is not None:
        total = sum(len(p.to_json().encode("utf-8")) for p in posts
                    if p.cid not in selected)
        for post in eligible:
            if total <= policy.max_bytes:
                break
            if post.cid not in selected:
                selected[post.cid] = post
                total -= len(post.to_json().encode("utf-8"))

    return [selected[cid] for cid in
            sorted(selected, key=lambda c: order_key(selected[c]))]


# ---------------------------------------------------------------------------
# Community archives: plain JSON-lines files any node can re-import.
# ---------------------------------------------------------------------------

def write_archive(posts: list["Post"], path: str | Path,
                  now: int | None = None) -> int:
    """Append verified posts to an archive file. Returns posts written.

    The file is one JSON object per line: a header line first, then
    one post per line. Appending keeps a long-running archive in a
    single file an operator can copy, share, or hand to an archive
    volunteer. Only posts that verify are written.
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
        for post in posts:
            if not post.verify():
                continue
            fh.write(post.to_json() + "\n")
            written += 1
    return written


def read_archive(path: str | Path) -> list["Post"]:
    """Read the verified posts from an archive file.

    Lines that are malformed, unverified, or not posts are skipped —
    an archive is untrusted input, just like a peer's gossip.
    """
    from .post import Post

    posts: list[Post] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict) or "cid" not in data:
            continue
        try:
            post = Post.from_dict(data)
        except (ValueError, KeyError, TypeError):
            continue
        if post.verify():
            posts.append(post)
    return posts


def restore_archive(store: "ContentStore", path: str | Path) -> int:
    """Re-import an archive's verified posts into a store.

    Returns the number of posts newly stored. Posts already held are
    a no-op (content addressing); unverified lines never enter.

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
