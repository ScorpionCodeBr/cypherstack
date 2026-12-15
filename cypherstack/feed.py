"""Reader-side feed and client-side moderation.

A feed is built locally, on the reader's machine, from the posts the
reader's node holds:

- *Follow* a publication by its author's public key. Following is a
  local list — no server is told, no subscription is registered anywhere.
- Entries are ordered newest first.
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

from .post import Post, normalize_author_hex


class Feed:
    """A local, chronological feed over followed authors."""

    def __init__(self) -> None:
        self.follows: set[str] = set()        # author public keys (hex)
        self.blocked_authors: set[str] = set()
        self.blocked_keywords: set[str] = set()  # matched case-insensitively
        self._posts: dict[str, Post] = {}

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
    def ingest(self, post: Post) -> bool:
        """Add a verified post to the local pool. Unverified posts refused."""
        if not post.verify():
            return False
        self._posts[post.cid] = post
        return True

    def ingest_many(self, posts: list[Post]) -> int:
        return sum(1 for p in posts if self.ingest(p))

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
        return sorted(posts, key=lambda p: (p.created_at, p.cid), reverse=True)
