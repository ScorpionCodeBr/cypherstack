"""Reader-side feed and client-side moderation.

A feed is built locally, on the reader's machine, from the posts the
reader's node holds:

- *Follow* a publication by its author's public key. Following is a
  local list — no server is told, no subscription is registered anywhere.
- Entries are ordered newest first by *effective time*,
  ``min(created_at, first_seen)`` — the same local reliable-time
  rule nodes use (``docs/RELIABLE_TIME.md``). The feed records when
  this reader first ingested each post, so a future-dated post
  cannot pin itself above posts the reader actually received
  earlier, while an honest old post keeps its claimed date. The
  record is local to this reader, never sent anywhere, and never
  refreshed by re-ingesting a post already held.
- *Moderation is client-side only.* There is no global takedown switch
  in CypherStack, so filtering happens where it belongs: in the reader's
  hands. A reader can block an author (by public key) or hide posts
  containing chosen keywords. That choice affects only their own feed —
  never anyone else's. Two readers of the same network can see two
  different feeds, and neither can impose theirs on the other.

The library ships a small ``Feed`` class that does this; the React
frontend uses the same rules in TypeScript.
"""

from __future__ import annotations

import time

from .post import Post, normalize_author_hex
from .timekeeping import effective_time as _effective_time


class Feed:
    """A local, chronological feed over followed authors."""

    def __init__(self) -> None:
        self.follows: set[str] = set()        # author public keys (hex)
        self.blocked_authors: set[str] = set()
        self.blocked_keywords: set[str] = set()  # matched case-insensitively
        self._posts: dict[str, Post] = {}
        # Reader-observed receipt time per CID (reliable time, local
        # half): set on first ingest, never refreshed.
        self._first_seen: dict[str, int] = {}

    # -- subscriptions (local only) -----------------------------------------
    # Author keys are normalised on the way in (F9): following or
    # blocking the uppercase/spaced spelling of a key must affect the
    # same identity that publishes under the canonical lowercase form.
    # A string that is not a key at all is ignored, never stored.
    def follow(self, author_pubkey_hex: str) -> None:
        author = normalize_author_hex(author_pubkey_hex)
        if author is not None:
            self.follows.add(author)

    def unfollow(self, author_pubkey_hex: str) -> None:
        author = normalize_author_hex(author_pubkey_hex)
        if author is not None:
            self.follows.discard(author)

    def is_following(self, author_pubkey_hex: str) -> bool:
        author = normalize_author_hex(author_pubkey_hex)
        return author is not None and author in self.follows

    # -- moderation (local only) --------------------------------------------
    def block_author(self, author_pubkey_hex: str) -> None:
        author = normalize_author_hex(author_pubkey_hex)
        if author is not None:
            self.blocked_authors.add(author)

    def unblock_author(self, author_pubkey_hex: str) -> None:
        author = normalize_author_hex(author_pubkey_hex)
        if author is not None:
            self.blocked_authors.discard(author)

    def block_keyword(self, keyword: str) -> None:
        if keyword.strip():
            self.blocked_keywords.add(keyword.strip().lower())

    # -- ingestion ------------------------------------------------------------
    def ingest(self, post: Post, now: int | None = None) -> bool:
        """Add a verified post to the local pool. Unverified posts refused.

        ``now`` is the reader-observed receipt time recorded as the
        post's ``first_seen`` on first ingest (default: wall clock);
        re-ingesting a held post never refreshes it.
        """
        if not post.verify():
            return False
        if post.cid not in self._posts:
            self._first_seen[post.cid] = \
                int(time.time()) if now is None else int(now)
        self._posts[post.cid] = post
        return True

    def ingest_many(self, posts: list[Post],
                    now: int | None = None) -> int:
        return sum(1 for p in posts if self.ingest(p, now=now))

    def first_seen(self, cid: str) -> int | None:
        """When this reader first ingested ``cid``, or None."""
        return self._first_seen.get(cid)

    def effective_time(self, post: Post) -> int:
        """Ordering time: ``min(created_at, first_seen)``."""
        return _effective_time(post.created_at,
                               self._first_seen.get(post.cid))

    # -- reading ---------------------------------------------------------------
    def _visible(self, post: Post) -> bool:
        if normalize_author_hex(post.author) in self.blocked_authors:
            return False
        haystack = f"{post.title}\n{post.body}".lower()
        return not any(kw in haystack for kw in self.blocked_keywords)

    def entries(self, followed_only: bool = True) -> list[Post]:
        """Visible posts, newest first.

        ``followed_only=True`` (default) shows only followed authors;
        ``False`` shows everything held locally — the public square.
        """
        posts = [p for p in self._posts.values() if self._visible(p)]
        if followed_only:
            posts = [p for p in posts
                     if normalize_author_hex(p.author) in self.follows]
        return sorted(
            posts,
            key=lambda p: (self.effective_time(p), p.cid),
            reverse=True)
