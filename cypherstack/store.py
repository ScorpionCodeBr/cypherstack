"""Local content-addressed store.

A store is just a directory of verified posts, keyed by CID. It is the
same structure a volunteer node keeps on disk: no database server, no
accounts table, no logs of who asked for what — just files named by their
content hash.

Verification happens at the door: ``put()`` refuses any post that does
not verify, so a corrupt or forged post can never enter the store, and
therefore can never be replicated to other nodes.
"""

from __future__ import annotations

import json
from pathlib import Path

from .post import Post
from .search import SearchIndex


class ContentStore:
    """A directory-backed store of verified posts, indexed by CID."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.mkdir(parents=True, exist_ok=True)
        self._posts: dict[str, Post] = {}
        self._index = SearchIndex()
        self._load_all()

    # -- persistence --------------------------------------------------------
    def _file_for(self, cid: str) -> Path:
        return self.path / f"{cid}.json"

    def _load_all(self) -> None:
        for file in self.path.glob("cs1-*.json"):
            try:
                post = Post.from_json(file.read_text(encoding="utf-8"))
                if post.verify():
                    self._posts[post.cid] = post
                    self._index.add(post)
            except (ValueError, KeyError, json.JSONDecodeError):
                continue  # a damaged file is skipped, never trusted

    # -- write --------------------------------------------------------------
    def put(self, post: Post) -> bool:
        """Store a post after verifying it. Returns False if rejected.

        Rejection reasons: bad signature, hash/CID mismatch, malformed
        fields. A rejected post is never written to disk.
        """
        if not post.verify():
            return False
        if post.cid in self._posts:
            return True  # already stored; content addressing makes this a no-op
        self._posts[post.cid] = post
        self._index.add(post)
        self._file_for(post.cid).write_text(post.to_json(), encoding="utf-8")
        return True

    # -- read ---------------------------------------------------------------
    def get(self, cid: str) -> Post | None:
        return self._posts.get(cid)

    def has(self, cid: str) -> bool:
        return cid in self._posts

    def all(self) -> list[Post]:
        """All stored posts, newest first."""
        return sorted(self._posts.values(),
                      key=lambda p: (p.created_at, p.cid), reverse=True)

    def by_author(self, author_pubkey_hex: str) -> list[Post]:
        return [p for p in self.all() if p.author == author_pubkey_hex]

    def cids(self) -> set[str]:
        return set(self._posts)

    def search(self, query: str, limit: int | None = None) -> list[Post]:
        """Full-text search over the posts held locally, best match first.

        The index is built from this store only — no server is asked, and
        a post this node never fetched cannot be found. See
        ``cypherstack/search.py`` and ``docs/SEARCH.md``.
        """
        return self._index.search(query, limit)

    def __len__(self) -> int:
        return len(self._posts)

    # -- storage pruning ------------------------------------------------------
    def disk_usage_bytes(self) -> int:
        """Bytes currently used by stored post files on disk."""
        total = 0
        for file in self.path.glob("cs1-*.json"):
            try:
                total += file.stat().st_size
            except OSError:
                continue
        return total

    def prune(self, policy, now: int | None = None,
              archive_path: str | Path | None = None) -> list[str]:
        """Apply a pruning policy to this store. Returns pruned CIDs.

        Posts are archived first (when ``archive_path`` is given) and
        only then deleted from disk. A policy with no limits prunes
        nothing. Pruning is local: it never touches any other node.
        """
        from .pruning import select_for_prune, write_archive

        selected = select_for_prune(self.all(), policy, now)
        if not selected:
            return []
        if archive_path is not None:
            write_archive(selected, archive_path, now)
        pruned: list[str] = []
        for post in selected:
            self._posts.pop(post.cid, None)
            self._index.remove(post.cid)
            try:
                self._file_for(post.cid).unlink(missing_ok=True)
            except OSError:
                pass
            pruned.append(post.cid)
        return pruned
