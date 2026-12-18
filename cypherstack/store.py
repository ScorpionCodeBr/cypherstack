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
two sets of content IDs:

- ``denied`` — content IDs the operator deleted from this node (for
  any reason, including a legal order in their jurisdiction): post
  CIDs (``cs1-…``), encrypted-envelope CIDs (``cs1-enc-…``), and
  tip-profile TIDs (``cs1-tip-…``). ``put()`` refuses denied posts,
  the node refuses denied envelopes and tip profiles at its own
  doors, gossip never re-fetches a denied post or envelope, and the
  refusal survives restarts. Only an explicit operator action
  (``undeny``) lifts it. Deletion is per content ID: a different
  profile or envelope from the same author is different content and
  is not refused by deleting one ID.
- ``pruned`` — CIDs the pruning policy removed to bound disk use:
  post CIDs and encrypted-envelope CIDs (the node's policy covers
  both under one budget; tip profiles are never pruned, so a TID
  here is corrupt). ``put()`` refuses pruned posts and the node
  refuses pruned envelopes at its own doors, so pruning actually
  bounds disk on a connected node instead of oscillating. An
  explicit operator action (``forget_pruned``, or restoring a
  community archive for a post) lifts it; gossip and direct
  publication cannot.

This is local policy, not a protocol feature: the denylist is never
advertised to peers (what an operator deleted is their business), no
other node is affected, and there is still no network-wide delete.
The author-signed retract message the review also asks for is a
protocol change and is deliberately not decided here.

The record fails closed: a ``denylist.json`` that exists but cannot be
parsed raises instead of being silently ignored, because silently
forgetting a deletion is exactly the failure this file exists to
prevent. The operator fixes or removes the file by hand.

Reliable time, local half (adversarial-review open question 4): the
author-asserted ``created_at`` used to control ordering and pruning
age, so future-dating pinned a post above earlier arrivals,
backdating got a post age-pruned the day it arrived, and
future-dating evaded age pruning. The store therefore persists a
node-observed first-seen receipt time per CID in ``first_seen.json``
(``cypherstack/timekeeping.py``): ordering uses
``min(created_at, first_seen)`` and pruning age is measured from
``first_seen``. This is local policy, not consensus — other nodes
saw the post at other times and order it by their own receipt. A
corrupt ``first_seen.json`` deliberately does *not* fail closed the
way the denylist does: forgetting a deletion resurrects a post the
operator removed on purpose, while forgetting a receipt time only
resets it to load time, which is conservative (nothing becomes
prune-eligible early; ordering falls back toward arrival). Bricking
a volunteer node over a clock record would be the worse failure.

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
import time
from pathlib import Path

from .post import Post, normalize_author_hex
from .search import SearchIndex
from .timekeeping import effective_time as _effective_time

#: Local deletion record, kept beside the post files. It does not match
#: the ``cs1-*.json`` post glob, so the loader never mistakes it for a
#: post.
DENYLIST_FILE = "denylist.json"
DENYLIST_FORMAT = "cypherstack-denylist/1"

#: Node-observed first-seen receipt record, beside the denylist. It
#: does not match the ``cs1-*.json`` post glob either.
FIRST_SEEN_FILE = "first_seen.json"
FIRST_SEEN_FORMAT = "cypherstack-first-seen/1"

#: Append-only journal of receipt-record changes since the last
#: compaction into ``first_seen.json`` (speed round 2026-12-18, D3:
#: rewriting the whole sorted record on every put made ingesting N
#: posts O(N^2) bytes under the lock). One line per change,
#: ``+ <cid> <stamp>`` or ``- <cid>``, newline-terminated; a line
#: without its newline is a torn append and is discarded. When the
#: journal holds as many entries as the compacted record it is
#: folded back into ``first_seen.json`` atomically and removed —
#: doubling, so total compaction work over N puts is O(N) and a put
#: is O(1) except for the rare compaction put itself.
FIRST_SEEN_JOURNAL_FILE = "first_seen.journal"

#: Longest journal line ever read back. A real line is at most
#: ``+ cs1-enc-<64 hex> <stamp>`` — well under 128 bytes; anything
#: longer is damage or hostility and is skipped in bounded chunks,
#: never read into memory whole.
_FIRST_SEEN_JOURNAL_LINE_BYTES = 256

#: Byte cap for one post file at load, checked before parse (speed
#: round 2026-12-18, D4: a 50 MB ``cs1-*.json`` was read and parsed
#: whole). The store holds only plain posts (envelopes live in the
#: node's own directory), and this can never refuse a file the
#: program itself wrote: a verified post serialises to at most
#: 6 x MAX_BODY_BYTES (JSON ``\\u00XX`` escaping of a 256 KiB body
#: of control characters = 1,572,864 bytes) + 6 x 300 title +
#: 20 x (6 x 64 + quotes) tags + under 1 KiB of fixed fields
#: < 1.59 MB < 2 MiB, the same bound the node already applies at
#: network ingress. A file over the cap is a damaged file: skipped.
MAX_STORE_POST_FILE_BYTES = 2 * 1024 * 1024

_CID_RE = re.compile(r"^cs1-[0-9a-f]{64}$")
_ENCRYPTED_CID_RE = re.compile(r"^cs1-enc-[0-9a-f]{64}$")
_CONTENT_ID_RE = re.compile(r"^cs1-(?:enc-|tip-)?[0-9a-f]{64}$")


def is_valid_cid(cid: object) -> bool:
    """True for a well-formed post CID (``cs1-`` + 64 lowercase hex)."""
    return isinstance(cid, str) and _CID_RE.match(cid) is not None


def is_valid_content_id(content_id: object) -> bool:
    """True for any deletable content ID: a post CID (``cs1-…``), an
    encrypted-envelope CID (``cs1-enc-…``), or a tip-profile TID
    (``cs1-tip-…``)."""
    return isinstance(content_id, str) \
        and _CONTENT_ID_RE.match(content_id) is not None


def is_valid_pruned_cid(cid: object) -> bool:
    """True for a CID pruning may remove: a post CID (``cs1-…``) or
    an encrypted-envelope CID (``cs1-enc-…``). Tip profiles are
    never pruned, so a TID in the pruned set is corrupt and the
    record fails closed on it, exactly like garbage."""
    return isinstance(cid, str) and (
        _CID_RE.match(cid) is not None
        or _ENCRYPTED_CID_RE.match(cid) is not None)


class ContentStore:
    """A directory-backed store of verified posts, indexed by CID."""

    def __init__(self, path: str | Path,
                 now: int | float | None = None) -> None:
        # ``now`` is injectable load time (tests); posts already on
        # disk with no first-seen record are stamped with it.
        load_now = int(time.time() if now is None else now)
        self.path = Path(path)
        self.path.mkdir(parents=True, exist_ok=True)
        self._posts: dict[str, Post] = {}
        # The search index is derived state, built lazily by the
        # first search() and kept current from then on — never at
        # startup. Indexing (folding and tokenizing every held
        # body) was the largest single startup cost, measured
        # 2026-12-18 at roughly two thirds of load CPU for accented
        # essay-length posts, ahead of signature verification and
        # parsing combined; and neither the node nor the desktop
        # app ever searches through the store (there is no search
        # route — the reader searches its own fetched copies), so
        # every start paid it for an index nothing consulted.
        # Verification is NOT deferred with it: every file is still
        # parsed and fully verified at load, so a tampered or
        # forged file on disk is refused exactly as before. None
        # means "not built yet"; mutations before the first search
        # need no index bookkeeping because the build reads the
        # posts held at that moment.
        self._index: SearchIndex | None = None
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
        self._first_seen: dict[str, int] = {}
        # Entries in the compacted record / in the journal since,
        # for the doubling compaction trigger.
        self._first_seen_base_entries = 0
        self._first_seen_journal_entries = 0
        self._load_denylist()
        self._load_first_seen()
        self._load_all()
        self._reconcile_first_seen(load_now)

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
                # Bounded read before parse (D4): cap+1 bytes at
                # most, so an oversized file is refused by size
                # without ever being held or parsed whole, even if
                # it grows between a stat and the read.
                with file.open("rb") as fh:
                    raw = fh.read(MAX_STORE_POST_FILE_BYTES + 1)
                if len(raw) > MAX_STORE_POST_FILE_BYTES:
                    continue  # larger than any post this program wrote
                post = Post.from_json(raw.decode("utf-8"))
            except (ValueError, KeyError, TypeError, OSError,
                    RecursionError):
                # A damaged file is skipped, never trusted — and
                # never bricks startup: deeply nested JSON raises
                # RecursionError from the parser (D1), undecodable
                # bytes raise UnicodeDecodeError (a ValueError),
                # an unreadable file raises OSError. Skipping is
                # silent, the existing convention here.
                continue
            if self.refuses(post.cid):
                # Refused content under an innocent filename.
                file.unlink(missing_ok=True)
            elif post.verify():
                self._posts[post.cid] = post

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
            # ``denied`` may hold any deletable content ID (post,
            # envelope, tip profile); ``pruned`` holds post and
            # envelope CIDs (the unified pruning budget) but never
            # a tip TID — tip profiles are not pruned.
            for key, valid in (("denied", is_valid_content_id),
                               ("pruned", is_valid_pruned_cid)):
                entries = data.get(key)
                if not isinstance(entries, list) \
                        or not all(valid(c) for c in entries):
                    raise ValueError(f"{key} is not a list of CIDs")
            self._denied = set(data["denied"])
            self._pruned = set(data["pruned"]) - self._denied
        except (ValueError, RecursionError) as exc:
            # Fail closed: starting with a forgotten denylist would
            # resurrect posts the operator deleted on purpose.
            # Deeply nested JSON (RecursionError from the parser,
            # D1) is the same refusal, not a crash with a traceback
            # the operator cannot act on. No byte cap here: the
            # record legitimately grows with every deletion and
            # prune, so a cap could refuse a real record — its cost
            # is linear in entries the operator's own node created.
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

    # -- node-observed first-seen record (reliable time, local half) ------
    def _load_first_seen(self) -> None:
        """Load receipt times; a corrupt record resets, never bricks.

        Unlike the denylist (fail closed — forgetting a deletion
        resurrects a post), forgetting a receipt time is safe:
        ``_reconcile_first_seen`` stamps every held post with load
        time, which only delays age pruning and orders by arrival.
        Individual malformed entries are dropped the same way, so
        one bad line cannot discard every other post's history.
        """
        file = self.path / FIRST_SEEN_FILE
        if file.exists():
            try:
                data = json.loads(file.read_text(encoding="utf-8"))
                if not isinstance(data, dict) \
                        or data.get("format") != FIRST_SEEN_FORMAT \
                        or not isinstance(data.get("first_seen"), dict):
                    raise ValueError("unknown format")
            except (ValueError, OSError, RecursionError):
                # Deeply nested JSON included (D1): the documented
                # safe reset, never a bricked start. The journal is
                # discarded with the record it was journaling
                # against — replaying changes onto a record that no
                # longer parses could resurrect stamps the reset is
                # supposed to forget.
                self._first_seen = {}
                (self.path / FIRST_SEEN_JOURNAL_FILE).unlink(
                    missing_ok=True)
                return
            for cid, stamp in data["first_seen"].items():
                # Posts and encrypted envelopes carry receipt records
                # (2026-12-16: envelopes joined the reliable-time
                # rule); tip profiles do not — their newer-wins rule
                # is signed protocol semantics, not local ordering.
                if self._valid_first_seen(cid, stamp):
                    self._first_seen[cid] = stamp
            self._first_seen_base_entries = len(self._first_seen)
        # No compacted record but a journal (the record file removed
        # by hand, or a crash in a narrow window) still replays: the
        # stamps in it are real receipts, and forgetting them would
        # only be the conservative reset, never a requirement.
        self._replay_first_seen_journal()

    @staticmethod
    def _valid_first_seen(cid: object, stamp: object) -> bool:
        return (is_valid_cid(cid)
                or (isinstance(cid, str)
                    and _ENCRYPTED_CID_RE.match(cid) is not None)) \
            and isinstance(stamp, int) \
            and not isinstance(stamp, bool) and stamp >= 0

    def _replay_first_seen_journal(self) -> None:
        """Apply journalled receipt changes, in order, over the
        compacted record.

        ``+`` applies only when the CID has no stamp yet (the first
        sighting wins, exactly as in memory; a stamp after a ``-``
        is a fresh first sighting), ``-`` drops the stamp. That
        makes replay idempotent over a record the journal was
        already compacted into, so a crash between the atomic
        record replace and the journal unlink changes nothing.
        Malformed, oversized, and torn (newline-less) lines are
        skipped: a torn append could otherwise parse as a truncated
        stamp, and a lost stamp only resets conservatively at
        reconcile.
        """
        file = self.path / FIRST_SEEN_JOURNAL_FILE
        try:
            fh = file.open("rb")
        except OSError:
            return  # absent or unreadable: the record alone stands
        with fh:
            while True:
                line = fh.readline(_FIRST_SEEN_JOURNAL_LINE_BYTES + 1)
                if not line:
                    break
                if len(line) > _FIRST_SEEN_JOURNAL_LINE_BYTES:
                    # Oversized line: consume its rest in bounded
                    # chunks, never whole.
                    while not line.endswith(b"\n"):
                        line = fh.readline(
                            _FIRST_SEEN_JOURNAL_LINE_BYTES + 1)
                        if not line:
                            break
                    continue
                if not line.endswith(b"\n"):
                    break  # torn final append
                self._first_seen_journal_entries += 1
                parts = line.decode("ascii", "replace").split()
                if len(parts) == 3 and parts[0] == "+" \
                        and parts[2].isascii() and parts[2].isdigit():
                    stamp = int(parts[2])
                    if self._valid_first_seen(parts[1], stamp):
                        self._first_seen.setdefault(parts[1], stamp)
                elif len(parts) == 2 and parts[0] == "-":
                    if is_valid_cid(parts[1]) or \
                            _ENCRYPTED_CID_RE.match(parts[1]):
                        self._first_seen.pop(parts[1], None)

    def _save_first_seen(self) -> None:
        """Compact: persist the whole receipt record atomically
        (tmp file + rename), like the denylist, then remove the
        journal it now contains. A crash between the replace and
        the unlink replays the journal over a record that already
        holds it, which changes nothing (see
        ``_replay_first_seen_journal``). This is the startup
        reconcile path and the doubling trigger — never the per-put
        path any more (D3). Caller holds the lock (or is still in
        ``__init__``)."""
        payload = {
            "format": FIRST_SEEN_FORMAT,
            "first_seen": dict(sorted(self._first_seen.items())),
        }
        fd, tmp_name = tempfile.mkstemp(
            dir=self.path, prefix=f"{FIRST_SEEN_FILE}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, sort_keys=True) + "\n")
            os.replace(tmp_name, self.path / FIRST_SEEN_FILE)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        (self.path / FIRST_SEEN_JOURNAL_FILE).unlink(missing_ok=True)
        self._first_seen_base_entries = len(self._first_seen)
        self._first_seen_journal_entries = 0

    def _journal_first_seen(self, line: str) -> None:
        """Persist one receipt change in O(1): append its line.

        Durability is the one the full rewrite had, decided
        consciously (D3): the append is flushed and closed before
        the caller returns, so it survives a process crash exactly
        like the old atomic replace did; neither fsyncs, so a power
        loss can still lose the last stamps — which is the
        documented safe reset (load time, nothing prunes early),
        never a weakened deletion or a fabricated receipt. The
        post file itself is written before its stamp, so a lost
        stamp always has a held post to re-stamp. When the journal
        reaches the compacted record's size it is folded back in
        (doubling: O(N) total compaction over N puts, one
        compaction put in O(N) puts pays O(N), every other put is
        flat). Caller holds the lock.
        """
        with (self.path / FIRST_SEEN_JOURNAL_FILE).open(
                "a", encoding="ascii", newline="\n") as fh:
            fh.write(line)
        self._first_seen_journal_entries += 1
        if self._first_seen_journal_entries \
                >= max(1, self._first_seen_base_entries):
            self._save_first_seen()

    def _reconcile_first_seen(self, load_now: int) -> None:
        """Align the record with the posts actually held at startup.

        Records for CIDs no longer held (denied/pruned/removed, or a
        crash between unlinking a post and saving this record) are
        dropped. Held posts with no record — a pre-existing store
        from before this policy, an archive restore, a hand copy, a
        corrupt record — are stamped with load time: conservative,
        because nothing becomes age-prune-eligible early. The
        reconciled record is persisted so the stamp survives the
        next restart instead of sliding forward at every start.
        """
        held = set(self._posts)
        # Envelope records survive this pass: the node loads its
        # envelopes after the store and reconciles them itself
        # (reconcile_encrypted_first_seen), dropping records for
        # envelopes it no longer holds and stamping held ones that
        # have no record yet.
        reconciled = {cid: stamp for cid, stamp
                      in self._first_seen.items()
                      if cid in held
                      or _ENCRYPTED_CID_RE.match(cid)}
        for cid in held:
            reconciled.setdefault(cid, load_now)
        if reconciled != self._first_seen:
            self._first_seen = reconciled
            if reconciled or (self.path / FIRST_SEEN_FILE).exists() \
                    or (self.path / FIRST_SEEN_JOURNAL_FILE).exists():
                self._save_first_seen()

    def first_seen(self, cid: str) -> int | None:
        """When this node first stored ``cid`` (Unix seconds), or
        None if it holds no such post. Node-observed receipt time,
        never the author-asserted ``created_at``."""
        with self._lock:
            return self._first_seen.get(cid)

    def first_seen_count(self) -> int:
        """How many held posts and envelopes have a receipt record
        (for /info; counts only, never the per-item times)."""
        with self._lock:
            return len(self._first_seen)

    def first_seen_map(self) -> dict[str, int]:
        """Snapshot of the receipt record, for local ordering only.

        Callers (the publication renderer) use it to order by
        effective time; it is never advertised to peers or readers —
        when this node first saw an item is this node's business.
        """
        with self._lock:
            return dict(self._first_seen)

    def record_first_seen(self, cid: str,
                          now: int | float | None = None) -> int:
        """Record first receipt of an encrypted envelope, once.

        The envelope twin of the stamp ``put_status`` writes for a
        post: the first stamp wins and is never refreshed, so
        re-gossip cannot move an envelope's effective time. Returns
        the recorded stamp.
        """
        if not _ENCRYPTED_CID_RE.match(cid or ""):
            raise ValueError(f"not an encrypted-envelope CID: {cid!r}")
        with self._lock:
            stamp = self._first_seen.get(cid)
            if stamp is None:
                stamp = int(time.time() if now is None else now)
                self._first_seen[cid] = stamp
                self._journal_first_seen(f"+ {cid} {stamp}\n")
            return stamp

    def reconcile_encrypted_first_seen(
            self, held_cids, load_now: int | None = None) -> None:
        """Align envelope receipt records with envelopes held.

        Called by the node after loading its envelopes: records for
        envelopes no longer held (deleted, hand-removed) are
        dropped, and held envelopes with no record — a store from
        before envelopes joined the rule, a hand copy — are stamped
        with load time and persisted, so the stamp does not slide
        forward at every restart.
        """
        stamp_now = int(time.time() if load_now is None else load_now)
        held = {cid for cid in held_cids
                if _ENCRYPTED_CID_RE.match(cid or "")}
        with self._lock:
            reconciled = {
                cid: stamp for cid, stamp in self._first_seen.items()
                if not _ENCRYPTED_CID_RE.match(cid) or cid in held}
            for cid in held:
                reconciled.setdefault(cid, stamp_now)
            if reconciled != self._first_seen:
                self._first_seen = reconciled
                self._save_first_seen()

    def effective_time(self, post) -> int:
        """The timestamp ``post`` orders by on this node:
        ``min(created_at, first_seen)`` (see timekeeping.py).
        Duck-typed: a plain post or an encrypted envelope."""
        with self._lock:
            return _effective_time(post.created_at,
                                   self._first_seen.get(post.cid))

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
        """Denied *post* CIDs only (envelope/tip IDs are in
        :meth:`denied_ids`)."""
        with self._lock:
            return sorted(c for c in self._denied if is_valid_cid(c))

    def denied_ids(self) -> list[str]:
        """Every denied content ID: posts, envelopes, tip profiles."""
        with self._lock:
            return sorted(self._denied)

    def pruned_cids(self) -> list[str]:
        """Every pruned CID: plain posts and encrypted envelopes."""
        with self._lock:
            return sorted(self._pruned)

    def pruned_post_cids(self) -> list[str]:
        """Pruned *post* CIDs only (envelopes are in
        :meth:`pruned_encrypted_cids`)."""
        with self._lock:
            return sorted(c for c in self._pruned if is_valid_cid(c))

    def pruned_encrypted_cids(self) -> list[str]:
        """Pruned encrypted-envelope CIDs only."""
        with self._lock:
            return sorted(c for c in self._pruned
                          if _ENCRYPTED_CID_RE.match(c))

    def remember_pruned(self, cids) -> None:
        """Persistently remember CIDs as pruned, before unlinking.

        The recording half of a prune, split out so the node's
        unified prune can remember plain posts and envelopes in one
        atomic record write before any file is unlinked — a crash
        in between cannot resurrect either kind: the next start
        loads the record first and unlinks the files. Denied CIDs
        stay denied (the stronger record) and are not duplicated
        into the pruned set. Raises ValueError, recording nothing,
        if any CID is not a post or envelope CID.
        """
        cids = list(cids)
        for cid in cids:
            if not is_valid_pruned_cid(cid):
                raise ValueError(f"not a prunable CID: {cid!r}")
        with self._lock:
            self._pruned.update(c for c in cids if c not in self._denied)
            self._save_denylist()

    def forget_first_seen(self, cid: str) -> bool:
        """Drop the receipt record for ``cid`` (pruned/removed
        envelope; posts drop theirs in ``_remove``). If the item
        ever returns it is a fresh first sighting. Returns True if
        a record was held."""
        with self._lock:
            if self._first_seen.pop(cid, None) is None:
                return False
            self._journal_first_seen(f"- {cid}\n")
            return True

    def remove_stored_posts(self, cids) -> list[str]:
        """Remove stored plain posts from memory, index, and disk.

        The removal half of the node's unified prune: the caller
        has already archived what it archives and remembered the
        CIDs via :meth:`remember_pruned`, so this records nothing.
        Returns the CIDs that were actually held and removed, in
        the order given.
        """
        with self._lock:
            return [cid for cid in cids if self._remove(cid)]

    def _remove(self, cid: str) -> bool:
        """Drop a stored post from memory, index, and disk."""
        present = self._posts.pop(cid, None) is not None
        if self._first_seen.pop(cid, None) is not None:
            # Denied/pruned/removed posts keep no receipt record; if
            # the post ever returns it is a fresh first sighting.
            self._journal_first_seen(f"- {cid}\n")
        if self._index is not None:
            self._index.remove(cid)
        try:
            self._file_for(cid).unlink(missing_ok=True)
        except OSError:
            pass
        return present

    def deny(self, cid: str) -> bool:
        """Delete ``cid`` from this node and refuse it from now on.

        ``cid`` may be a post CID, an encrypted-envelope CID, or a
        tip-profile TID; for the latter two this records the refusal
        and the node removes its copy (the store itself holds only
        posts). The ID is recorded persistently *before* any file is
        unlinked, so even a crash in between cannot resurrect it: the
        next start loads the record first and unlinks the file.
        Denying an ID this node does not hold yet is allowed and
        meaningful — it pre-blocks content the operator must not
        store. Returns True if the ID was newly denied.
        """
        if not is_valid_content_id(cid):
            raise ValueError(f"not a content ID: {cid!r}")
        with self._lock:
            newly = cid not in self._denied
            self._denied.add(cid)
            self._pruned.discard(cid)  # denied is the stronger record
            self._save_denylist()
            if is_valid_cid(cid):
                self._remove(cid)
            elif self._first_seen.pop(cid, None) is not None:
                # A denied envelope keeps no receipt record either;
                # if it ever returns (undeny + gossip) that is a
                # fresh first sighting.
                self._journal_first_seen(f"- {cid}\n")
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
        """Lift the pruned memory for ``cid`` — a post or an
        encrypted envelope (operator action only) — so gossip may
        fetch it again. Never lifts a denial. Returns True if the
        CID was remembered as pruned."""
        with self._lock:
            if cid not in self._pruned:
                return False
            self._pruned.discard(cid)
            self._save_denylist()
            return True

    # -- write --------------------------------------------------------------
    def put_status(self, post: Post,
                   now: int | float | None = None) -> str:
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
            if self._index is not None:
                self._index.add(post)
            stamp = int(time.time() if now is None else now)
            self._first_seen[post.cid] = stamp
            self._journal_first_seen(f"+ {post.cid} {stamp}\n")
            return "new"

    def put(self, post: Post,
            now: int | float | None = None) -> bool:
        """Store a post after verifying it. Returns False if rejected.

        Rejection reasons: the operator deleted this CID from this
        node, pruning removed it (see the module docstring), bad
        signature, hash/CID mismatch, malformed fields. A rejected
        post is never written to disk. A post already stored returns
        True — content addressing makes re-putting it a no-op.
        """
        return self.put_status(post, now=now) in ("new", "present")

    def put_new(self, post: Post,
                now: int | float | None = None) -> bool:
        """Like :meth:`put`, but True only when newly stored.

        Gossip accounting and live-push notification must use this:
        counting or re-pushing a duplicate is how one valid post
        amplified into unbounded subscriber traffic (F3).
        """
        return self.put_status(post, now=now) == "new"

    # -- read ---------------------------------------------------------------
    def get(self, cid: str) -> Post | None:
        with self._lock:
            return self._posts.get(cid)

    def has(self, cid: str) -> bool:
        with self._lock:
            return cid in self._posts

    def all(self) -> list[Post]:
        """All stored posts, newest first by effective time.

        Effective time is ``min(created_at, first_seen)``: a
        future-dated post cannot pin above posts this node received
        earlier, and an honest old post keeps its claimed date.
        Ties break by CID, so the order is stable and total.
        """
        with self._lock:
            posts = list(self._posts.values())
            seen = dict(self._first_seen)
        return sorted(
            posts,
            key=lambda p: (_effective_time(p.created_at,
                                           seen.get(p.cid)), p.cid),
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
        a post this node never fetched cannot be found. Score ties
        break by effective time, ``min(created_at, first_seen)``,
        from this store's receipt record — a future-dated post
        cannot win a search tie over earlier arrivals, the same
        reliable-time rule as ``all()``. See
        ``cypherstack/search.py`` and ``docs/SEARCH.md``.

        The first search builds the index from the posts held at
        that moment (startup never does — see ``__init__``), under
        the store lock, so the build sees one consistent set and
        every later put/remove keeps the built index current. That
        first call therefore costs what indexing the held archive
        costs, once; results are the same as an index maintained
        since load, because ranking is a total order (score,
        effective time, CID) that does not depend on insertion
        order, and only verified, currently held posts are ever in
        ``_posts`` to be indexed.
        """
        with self._lock:
            if self._index is None:
                self._index = SearchIndex(list(self._posts.values()))
            return self._index.search(
                query, limit, first_seen=dict(self._first_seen))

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

        Plain posts only — this is the store-level API; the node's
        ``prune`` applies one policy across posts and encrypted
        envelopes together. Posts are archived first (when
        ``archive_path`` is given) and only then deleted from disk.
        A policy with no limits prunes nothing. Pruning is local:
        it never touches any other node.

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
            selected = select_for_prune(
                self.all(), policy, now,
                first_seen=dict(self._first_seen))
            if not selected:
                return []
            if archive_path is not None:
                write_archive(selected, archive_path, now)
            self.remember_pruned(post.cid for post in selected)
            self.remove_stored_posts(post.cid for post in selected)
            return [post.cid for post in selected]
