"""Local content-addressed store.

A store is just a directory of verified posts, keyed by CID. It is the
same structure a volunteer node keeps on disk: no database server, no
accounts table, no logs of who asked for what — just files named by their
content hash.

Verification happens at the door: ``put()`` refuses any post that does
not verify, so a corrupt or forged post can never enter the store, and
therefore can never be replicated to other nodes.

Deletion that sticks (adversarial review 2026-12-09, finding C2): a
post the operator deletes, and a post the pruning policy removes, must
not walk back in on the next gossip round. The store therefore keeps a
persistent local record, ``denylist.json`` in the data directory, with
two sets of CIDs:

- ``denied`` — CIDs the operator deleted from this node (for any
  reason, including a legal order in their jurisdiction). ``put()``
  refuses them, gossip never re-fetches them, and the refusal survives
  restarts. Only an explicit operator action (``undeny``) lifts it.
- ``pruned`` — CIDs the pruning policy removed to bound disk use.
  ``put()`` refuses them too, so pruning actually bounds disk on a
  connected node instead of oscillating. An explicit operator action
  (``forget_pruned``, or restoring a community archive) lifts it;
  gossip and direct publication cannot.

This is local policy, not a protocol feature: the denylist is never
advertised to peers (what an operator deleted is their business), no
other node is affected, and there is still no network-wide delete.
The author-signed retract message the review also asks for is a
protocol change and is deliberately not decided here.

The record fails closed: a ``denylist.json`` that exists but cannot be
parsed raises instead of being silently ignored, because silently
forgetting a deletion is exactly the failure this file exists to
prevent. The operator fixes or removes the file by hand.

Concurrency (internal adversarial review 2026-12-15, F4): the node
server is multithreaded and deletion is an operator action, so
``put`` racing ``deny`` is a real interleaving, not a theoretical
one — a large post verified slowly, the operator denied it meanwhile,
and the in-flight ``put`` then stored and served the deleted post
until the next restart. Every mutation therefore runs under one
lock, and ``put`` re-checks the refusal record *inside* that lock,
immediately before writing: whichever of put/deny wins the lock, the
denial is the final state.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from pathlib import Path

from .post import Post, normalize_author_hex
from .search import SearchIndex

#: Local deletion record, kept beside the post files. It does not match
#: the ``cs1-*.json`` post glob, so the loader never mistakes it for a
#: post.
DENYLIST_FILE = "denylist.json"
DENYLIST_FORMAT = "cypherstack-denylist/1"

_CID_RE = re.compile(r"^cs1-[0-9a-f]{64}$")


def is_valid_cid(cid: object) -> bool:
    """True for a well-formed post CID (``cs1-`` + 64 lowercase hex)."""
    return isinstance(cid, str) and _CID_RE.match(cid) is not None


class ContentStore:
    """A directory-backed store of verified posts, indexed by CID."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.mkdir(parents=True, exist_ok=True)
        self._posts: dict[str, Post] = {}
        self._index = SearchIndex()
        # One lock for every mutation and for reads that must see a
        # consistent snapshot (F4). Re-entrant: prune/deny compose
        # the helpers below while holding it.
        self._lock = threading.RLock()
        # The deletion record loads first, so a denied/pruned post file
        # still sitting on disk (crash between recording the deletion
        # and unlinking, or a file copied back by hand) is never
        # loaded, served, or re-gossiped.
        self._denied: set[str] = set()
        self._pruned: set[str] = set()
        self._load_denylist()
        self._load_all()

    # -- persistence --------------------------------------------------------
    def _file_for(self, cid: str) -> Path:
        return self.path / f"{cid}.json"

    def _load_all(self) -> None:
        for file in self.path.glob("cs1-*.json"):
            # A refused post's file still on disk (crash between
            # recording the deletion and unlinking, a restored
            # backup, a hand copy-back) is unlinked, not merely
            # skipped: skipping would leave the deleted body readable
            # on disk forever, counted by disk_usage_bytes() and
            # unreachable by pruning. The filename alone decides when
            # it names a refused CID, even if the contents no longer
            # parse; restoring such a post requires undeny() first,
            # then gossip or republication.
            if self.refuses(file.name.removesuffix(".json")):
                file.unlink(missing_ok=True)
                continue
            try:
                post = Post.from_json(file.read_text(encoding="utf-8"))
            except (ValueError, KeyError, TypeError, json.JSONDecodeError):
                continue  # a damaged file is skipped, never trusted
            if self.refuses(post.cid):
                # Refused content under an innocent filename.
                file.unlink(missing_ok=True)
            elif post.verify():
                self._posts[post.cid] = post
                self._index.add(post)

    # -- local deletion record (denylist + pruned memory) -------------------
    def _load_denylist(self) -> None:
        file = self.path / DENYLIST_FILE
        if not file.exists():
            return
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
            if not isinstance(data, dict) \
                    or data.get("format") != DENYLIST_FORMAT:
                raise ValueError("unknown format")
            for key in ("denied", "pruned"):
                entries = data.get(key)
                if not isinstance(entries, list) \
                        or not all(is_valid_cid(c) for c in entries):
                    raise ValueError(f"{key} is not a list of CIDs")
            self._denied = set(data["denied"])
            self._pruned = set(data["pruned"]) - self._denied
        except (ValueError, json.JSONDecodeError) as exc:
            # Fail closed: starting with a forgotten denylist would
            # resurrect posts the operator deleted on purpose.
            raise ValueError(
                f"{file} is unreadable ({exc}); refusing to start "
                "with a forgotten deletion record — fix or remove "
                "the file by hand") from exc

    def _save_denylist(self) -> None:
        """Persist the deletion record atomically (tmp file + rename),
        so a crash mid-write cannot leave a truncated record that the
        next start would have to reject."""
        payload = {
            "format": DENYLIST_FORMAT,
            "denied": sorted(self._denied),
            "pruned": sorted(self._pruned),
        }
        # Unique tmp name: concurrent denies used to collide on the
        # fixed "denylist.json.tmp" and raise FileNotFoundError from
        # os.replace into the operator's face (F4, related).
        fd, tmp_name = tempfile.mkstemp(
            dir=self.path, prefix=f"{DENYLIST_FILE}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, sort_keys=True) + "\n")
            os.replace(tmp_name, self.path / DENYLIST_FILE)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def refuses(self, cid: str) -> bool:
        """True if this node will not store ``cid``: the operator
        deleted it, or pruning removed it and no operator action has
        lifted that since."""
        with self._lock:
            return cid in self._denied or cid in self._pruned

    def is_denied(self, cid: str) -> bool:
        with self._lock:
            return cid in self._denied

    def is_pruned(self, cid: str) -> bool:
        with self._lock:
            return cid in self._pruned

    def denied_cids(self) -> list[str]:
        with self._lock:
            return sorted(self._denied)

    def pruned_cids(self) -> list[str]:
        with self._lock:
            return sorted(self._pruned)

    def _remove(self, cid: str) -> bool:
        """Drop a stored post from memory, index, and disk."""
        present = self._posts.pop(cid, None) is not None
        self._index.remove(cid)
        try:
            self._file_for(cid).unlink(missing_ok=True)
        except OSError:
            pass
        return present

    def deny(self, cid: str) -> bool:
        """Delete ``cid`` from this node and refuse it from now on.

        The CID is recorded persistently *before* the post file is
        unlinked, so even a crash in between cannot resurrect it: the
        next start loads the record first and skips the file. Denying
        a CID this node does not hold yet is allowed and meaningful —
        it pre-blocks a post the operator must not store. Returns
        True if the CID was newly denied.
        """
        if not is_valid_cid(cid):
            raise ValueError(f"not a post CID: {cid!r}")
        with self._lock:
            newly = cid not in self._denied
            self._denied.add(cid)
            self._pruned.discard(cid)  # denied is the stronger record
            self._save_denylist()
            self._remove(cid)
            return newly

    def undeny(self, cid: str) -> bool:
        """Lift an operator deletion. The post is not re-fetched here;
        the next gossip round (or a direct publication) may store it
        again. Returns True if the CID was denied."""
        with self._lock:
            if cid not in self._denied:
                return False
            self._denied.discard(cid)
            self._save_denylist()
            return True

    def forget_pruned(self, cid: str) -> bool:
        """Lift the pruned memory for ``cid`` (operator action only),
        so gossip may fetch it again. Never lifts a denial. Returns
        True if the CID was remembered as pruned."""
        with self._lock:
            if cid not in self._pruned:
                return False
            self._pruned.discard(cid)
            self._save_denylist()
            return True

    # -- write --------------------------------------------------------------
    def put_status(self, post: Post) -> str:
        """Store a post; return "new", "present", "refused", or "invalid".

        Verification (hashing a maximal post) runs *outside* the
        lock so a slow verify does not stall the operator, but the
        refusal check that decides the outcome runs again *inside*
        the lock, immediately before the write (F4): a deny that
        landed during verification wins, and the post is never
        stored, indexed, or served — not even until restart.
        """
        if self.refuses(post.cid):
            # Still verify, so callers that must not leak the refusal
            # (the HTTP door, F5) can tell a valid-but-refused post
            # from a forgery without a timing difference either.
            return "refused" if post.verify() else "invalid"
        if not post.verify():
            return "invalid"
        with self._lock:
            if self.refuses(post.cid):
                return "refused"
            if post.cid in self._posts:
                return "present"
            self._file_for(post.cid).write_text(
                post.to_json(), encoding="utf-8")
            self._posts[post.cid] = post
            self._index.add(post)
            return "new"

    def put(self, post: Post) -> bool:
        """Store a post after verifying it. Returns False if rejected.

        Rejection reasons: the operator deleted this CID from this
        node, pruning removed it (see the module docstring), bad
        signature, hash/CID mismatch, malformed fields. A rejected
        post is never written to disk. A post already stored returns
        True — content addressing makes re-putting it a no-op.
        """
        return self.put_status(post) in ("new", "present")

    def put_new(self, post: Post) -> bool:
        """Like :meth:`put`, but True only when newly stored.

        Gossip accounting and live-push notification must use this:
        counting or re-pushing a duplicate is how one valid post
        amplified into unbounded subscriber traffic (F3).
        """
        return self.put_status(post) == "new"

    # -- read ---------------------------------------------------------------
    def get(self, cid: str) -> Post | None:
        with self._lock:
            return self._posts.get(cid)

    def has(self, cid: str) -> bool:
        with self._lock:
            return cid in self._posts

    def all(self) -> list[Post]:
        """All stored posts, newest first."""
        with self._lock:
            posts = list(self._posts.values())
        return sorted(posts, key=lambda p: (p.created_at, p.cid),
                      reverse=True)

    def by_author(self, author_pubkey_hex: str) -> list[Post]:
        """This author's posts. Input is normalised (F9): an uppercase
        or spaced spelling of the key finds the same publication."""
        author = normalize_author_hex(author_pubkey_hex)
        if author is None:
            return []
        return [p for p in self.all() if p.author == author]

    def cids(self) -> set[str]:
        with self._lock:
            return set(self._posts)

    def search(self, query: str, limit: int | None = None) -> list[Post]:
        """Full-text search over the posts held locally, best match first.

        The index is built from this store only — no server is asked, and
        a post this node never fetched cannot be found. See
        ``cypherstack/search.py`` and ``docs/SEARCH.md``.
        """
        with self._lock:
            return self._index.search(query, limit)

    def __len__(self) -> int:
        with self._lock:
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

        Pruned CIDs are remembered persistently (the ``pruned`` set
        in ``denylist.json``) before their files are unlinked, so the
        next gossip round does not simply download them again —
        without that memory, pruning on a connected node oscillates
        instead of bounding disk (adversarial review C2). The memory
        is lifted only by an operator action: ``forget_pruned`` or
        restoring a community archive.
        """
        from .pruning import select_for_prune, write_archive

        with self._lock:
            selected = select_for_prune(self.all(), policy, now)
            if not selected:
                return []
            if archive_path is not None:
                write_archive(selected, archive_path, now)
            for post in selected:
                if post.cid not in self._denied:
                    self._pruned.add(post.cid)
            self._save_denylist()
            pruned: list[str] = []
            for post in selected:
                self._remove(post.cid)
                pruned.append(post.cid)
            return pruned
