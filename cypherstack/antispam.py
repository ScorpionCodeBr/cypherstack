"""Local anti-spam admission policy: per-author quota + new-author budget.

Adversarial review finding C1: identities are free, publishing is free,
and gossip amplifies whatever one node accepts, so a single spammer
with many fresh keys could fill every volunteer's disk. The bounds
that already existed were global and blunt: a direct-ingress rate
limit (120/minute, all authors together), size caps, and sync caps
(see ``node.py``). This module adds the per-author half:

- ``max_posts_per_author_per_hour`` / ``..._per_day`` — one author key
  may newly store at most this many posts (plain posts and encrypted
  envelopes share the quota) in a sliding window;
- ``max_new_authors_per_day`` — at most this many author keys this
  node has never seen may start publishing per day, which bounds how
  fast fresh Sybil identities can each claim a full per-author quota;
- ``exempt_authors`` — author keys the operator trusts (the node also
  exempts its pinned authors automatically): always admitted, never
  counted.

Windows are keyed on **node-observed receipt time** — when this node
first stored the post — never on the author-asserted ``created_at``.
Backdating or future-dating a post therefore cannot evade the quota;
``created_at`` is not read here at all.

Spec v1 freeze (maintainer decision 2026-12-15): anti-spam is
**hybrid**. The defaults below are the **protocol floor** — every
node enforces at least this bound (see
:meth:`AdmissionPolicy.with_protocol_floor`, applied by the node);
an operator may tighten caps for their community, never loosen them
below the floor. Local policy layers on top of the floor. Honest
limits:

- Sybil identities are bounded, not eliminated: an attacker who stays
  under the new-author budget still gets a full per-author quota per
  key, every day. Stronger protocol-wide mechanisms (proof-of-work,
  web-of-trust, stake) are post-v1 options, not v1 requirements.
- Other nodes may accept what this node refuses, and gossip will offer
  a quota-refused post again next round; re-downloads are bounded by
  the sync caps, not eliminated. There is no global takedown.
- The ledger persists to ``admission.json`` in the data directory
  (atomic tmp-file + rename on every admission), so a restart does
  not reset the per-author windows or the new-author budget. A
  corrupt state file resets the windows instead of bricking the
  node — forgetting quota is safe the way forgetting a receipt time
  is, unlike forgetting a deletion — and the aggregate refusal
  count is since-startup only, never persisted.
- Receipt time is this node's wall clock; a wrong clock shifts the
  windows. Nothing here is trusted time.

See ``docs/ANTI_SPAM.md`` for operator guidance.
"""

from __future__ import annotations

import collections
import json
import math
import os
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .post import normalize_author_hex

HOUR_SECONDS = 3600.0
DAY_SECONDS = 86400.0

#: Most author keys whose admission events are tracked at once. Beyond
#: this, a previously untracked author is refused (fail closed) rather
#: than letting the ledger grow without bound; expired entries are
#: pruned first, so this only bites under a sustained flood of fresh
#: keys — exactly when refusing is the point. With the default
#: new-author budget (100/day) the cap is unreachable in normal use.
MAX_TRACKED_AUTHORS = 10_000

#: How often (in receipt-time seconds) a full expiry sweep runs. The
#: author being admitted is always pruned; the sweep keeps authors
#: who never come back from lingering in memory.
_PRUNE_INTERVAL_SECONDS = 60.0

#: Persisted admission state, kept in the node's data directory beside
#: ``denylist.json`` / ``first_seen.json``. It does not match the
#: ``cs1-*.json`` post glob, so the store loader never mistakes it
#: for a post. Receipt times and author keys only — the same data
#: the in-memory ledger holds, never reader data (there is none).
ADMISSION_STATE_FILE = "admission.json"
ADMISSION_STATE_FORMAT = "cypherstack-admission/1"

#: A state file larger than this is treated as corrupt and reset
#: rather than parsed: the ledger's own bounds (tracked-author cap,
#: day window) keep a genuine file far below it.
_MAX_STATE_BYTES = 16 * 1024 * 1024

#: Most admission events kept per author when loading state. The
#: protocol floor admits at most 50/day, so this only bites a
#: hand-edited or corrupt file; the newest events are kept.
_MAX_EVENTS_PER_AUTHOR = 10_000


#: Protocol floor (spec v1 freeze): the loosest admission caps a
#: conforming node may run. Operators may tighten, never loosen.
PROTOCOL_FLOOR_MAX_POSTS_PER_AUTHOR_PER_HOUR = 20
PROTOCOL_FLOOR_MAX_POSTS_PER_AUTHOR_PER_DAY = 50
PROTOCOL_FLOOR_MAX_NEW_AUTHORS_PER_DAY = 100


@dataclass(frozen=True)
class AdmissionPolicy:
    """An operator's local admission quotas.

    Defaults are generous for a newsletter commons: a human author
    publishing 20 posts an hour, every hour, is already far outside
    newsletter behaviour, and 100 brand-new authors a day is a lot of
    growth for one volunteer node. A limit of ``None`` disables that
    cap (operator opt-out); ``0`` admits nothing under that cap.
    Negative limits are a configuration error.
    """

    max_posts_per_author_per_hour: int | None = 20
    max_posts_per_author_per_day: int | None = 50
    max_new_authors_per_day: int | None = 100
    exempt_authors: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        for name in ("max_posts_per_author_per_hour",
                     "max_posts_per_author_per_day",
                     "max_new_authors_per_day"):
            value = getattr(self, name)
            if value is None:
                continue
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{name} must be an integer or None")
            if value < 0:
                raise ValueError(f"{name} must not be negative")
        exempt = set()
        for author in self.exempt_authors:
            normalized = normalize_author_hex(author)
            if normalized is None:
                raise ValueError(
                    f"exempt_authors entry is not an author key: "
                    f"{author!r}")
            exempt.add(normalized)
        object.__setattr__(self, "exempt_authors", frozenset(exempt))

    def with_protocol_floor(self) -> "AdmissionPolicy":
        """Clamp this policy to the spec v1 protocol floor.

        ``None`` (disabled) and values looser than the floor become
        the floor; tighter operator values are kept. Exempt authors
        are an operator trust decision and are preserved.
        """
        def clamp(value, floor):
            return floor if value is None else min(value, floor)
        return AdmissionPolicy(
            max_posts_per_author_per_hour=clamp(
                self.max_posts_per_author_per_hour,
                PROTOCOL_FLOOR_MAX_POSTS_PER_AUTHOR_PER_HOUR),
            max_posts_per_author_per_day=clamp(
                self.max_posts_per_author_per_day,
                PROTOCOL_FLOOR_MAX_POSTS_PER_AUTHOR_PER_DAY),
            max_new_authors_per_day=clamp(
                self.max_new_authors_per_day,
                PROTOCOL_FLOOR_MAX_NEW_AUTHORS_PER_DAY),
            exempt_authors=self.exempt_authors)

    @property
    def is_unlimited(self) -> bool:
        """True when every cap is disabled (operator opt-out)."""
        return (self.max_posts_per_author_per_hour is None
                and self.max_posts_per_author_per_day is None
                and self.max_new_authors_per_day is None)

    def to_dict(self) -> dict:
        """Public description of the policy (for /info).

        Counts only for exempt authors: which keys an operator trusts
        is their business, like which CIDs they deleted.
        """
        return {
            "max_posts_per_author_per_hour":
                self.max_posts_per_author_per_hour,
            "max_posts_per_author_per_day":
                self.max_posts_per_author_per_day,
            "max_new_authors_per_day": self.max_new_authors_per_day,
            "exempt_authors": len(self.exempt_authors),
        }


class AdmissionLedger:
    """Sliding-window admission accounting for one node.

    Thread-safe. ``admit`` records an admission only on success, so a
    refused post consumes no quota and a refused new author consumes
    no new-author budget — retrying after the window slides can still
    succeed. ``now`` is injectable receipt time (seconds, wall-clock
    scale) for tests; the node passes ``None`` and gets ``time.time()``.

    With ``state_path`` the windows persist across restarts: state is
    loaded at construction and rewritten atomically (tmp file +
    rename, like the denylist) on every admission and rollback, so
    an operator restarting in a loop — or a spammer waiting for a
    restart — does not get fresh windows. Without it the ledger is
    memory-only (tests, embeddings).
    """

    def __init__(self, policy: AdmissionPolicy,
                 state_path: str | Path | None = None,
                 now: float | None = None) -> None:
        self.policy = policy
        self._state_path = Path(state_path) \
            if state_path is not None else None
        self._lock = threading.Lock()
        # author -> receipt times of admitted posts, oldest first.
        self._events: dict[str, collections.deque] = {}
        # Receipt times at which a never-before-seen author was first
        # admitted, oldest first (the new-author budget window).
        self._new_author_events: collections.deque = collections.deque()
        # author -> last receipt time at which they were admitted (or
        # seeded as known at startup). An author remembered here is
        # not "new" again within the day window, even if their posts
        # were deleted or pruned meanwhile.
        self._known: dict[str, float] = {}
        self._refused = 0
        self._last_prune = 0.0
        if self._state_path is not None:
            self._load(time.time() if now is None else now)

    # -- persistence --------------------------------------------------------
    @staticmethod
    def _valid_stamp(value, load_now: float) -> float | None:
        """A persisted receipt time, or None if malformed/expired.

        Future stamps (clock moved backwards, hand-edited file) are
        clamped to load time: they still count against the window,
        but cannot lock an author out past load time + the window.
        """
        if isinstance(value, bool) \
                or not isinstance(value, (int, float)) \
                or not math.isfinite(value) or value < 0:
            return None
        stamp = min(float(value), load_now)
        return stamp if stamp > load_now - DAY_SECONDS else None

    def _load(self, load_now: float) -> None:
        """Load persisted windows; a corrupt record resets, never bricks.

        Unlike the denylist (fail closed — forgetting a deletion
        resurrects a post), forgetting quota only reopens the
        restart-reset this file exists to close, so a corrupt or
        oversized file starts empty instead of refusing to start.
        Individual malformed entries are dropped the same way, so one
        bad line cannot discard every other author's window. Expired
        entries are dropped here, not carried into memory.
        """
        try:
            # Bounded read, not read-then-measure: an oversized
            # planted file is refused after cap+1 bytes, never held
            # whole, and with no stat/read race.
            with self._state_path.open("rb") as fh:
                raw = fh.read(_MAX_STATE_BYTES + 1)
            if len(raw) > _MAX_STATE_BYTES:
                return
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict) \
                    or data.get("format") != ADMISSION_STATE_FORMAT \
                    or not isinstance(data.get("events"), dict) \
                    or not isinstance(data.get("new_author_events"), list) \
                    or not isinstance(data.get("known"), dict):
                return
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
            # RecursionError: json.loads recurses, so a hand-planted
            # state file nested ~100,000 deep (well under the byte
            # cap) is corrupt like any other, never a bricked start.
            return
        events: dict[str, list[float]] = {}
        for author, stamps in data["events"].items():
            if normalize_author_hex(author) != author \
                    or author in self.policy.exempt_authors \
                    or not isinstance(stamps, list):
                continue
            kept = sorted(
                stamp for stamp in (
                    self._valid_stamp(s, load_now) for s in stamps)
                if stamp is not None)
            if kept:
                events[author] = kept[-_MAX_EVENTS_PER_AUTHOR:]
        # Memory bound, as in admit(): keep the most recently active
        # authors if a hand-edited file names more than the cap.
        if len(events) > MAX_TRACKED_AUTHORS:
            events = dict(sorted(
                events.items(), key=lambda item: item[1][-1],
                reverse=True)[:MAX_TRACKED_AUTHORS])
        self._events = {author: collections.deque(stamps)
                        for author, stamps in events.items()}
        self._new_author_events = collections.deque(sorted(
            stamp for stamp in (
                self._valid_stamp(s, load_now)
                for s in data["new_author_events"])
            if stamp is not None)[-MAX_TRACKED_AUTHORS:])
        for author, stamp in data["known"].items():
            if normalize_author_hex(author) != author \
                    or author in self.policy.exempt_authors:
                continue
            kept = self._valid_stamp(stamp, load_now)
            if kept is not None:
                self._known[author] = kept

    def _save_locked(self, now: float) -> None:
        """Persist the windows atomically (caller holds the lock).

        Expired entries are swept first so the file holds only the
        live day window. A failed write is swallowed: the in-memory
        ledger stays authoritative for this process, and a data
        directory that cannot be written cannot store posts either —
        quota persistence must never be the thing that breaks
        publishing. The next admission retries the write.
        """
        if self._state_path is None:
            return
        cutoff = now - DAY_SECONDS
        while self._new_author_events \
                and self._new_author_events[0] <= cutoff:
            self._new_author_events.popleft()
        for author in list(self._events):
            self._prune_author(author, now)
        for author, known_at in list(self._known.items()):
            if known_at <= cutoff:
                del self._known[author]
        payload = {
            "format": ADMISSION_STATE_FORMAT,
            "events": {author: list(stamps) for author, stamps
                       in sorted(self._events.items())},
            "new_author_events": list(self._new_author_events),
            "known": dict(sorted(self._known.items())),
        }
        try:
            fd, tmp_name = tempfile.mkstemp(
                dir=self._state_path.parent,
                prefix=f"{ADMISSION_STATE_FILE}.", suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps(payload, sort_keys=True) + "\n")
                os.replace(tmp_name, self._state_path)
            except BaseException:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
        except OSError:
            pass

    @property
    def refused_count(self) -> int:
        """Aggregate quota refusals since startup (no author list)."""
        with self._lock:
            return self._refused

    @property
    def tracked_authors(self) -> int:
        """Author keys with unexpired admission events (memory bound)."""
        with self._lock:
            return len(self._events)

    def seed_known(self, authors, now: float | None = None) -> None:
        """Remember authors who already have stored content here.

        Called at node startup with the authors of stored posts and
        envelopes, so a restart does not treat established authors as
        new (and charge them against the new-author budget). Seeding
        records no admission events. An author already remembered
        (persisted admission state) keeps their earlier stamp, so
        restarting does not slide their known window forward; newly
        seeded authors are persisted, so deleting their content and
        restarting within the day window does not make them new.
        """
        now = time.time() if now is None else now
        with self._lock:
            changed = False
            for author in authors:
                if author not in self.policy.exempt_authors \
                        and author not in self._known:
                    self._known[author] = now
                    changed = True
            if changed:
                self._save_locked(now)

    def is_known(self, author: str, now: float | None = None) -> bool:
        """True if this author was admitted (or seeded) within the
        day window — i.e. they are not a new author here."""
        now = time.time() if now is None else now
        with self._lock:
            self._prune_author(author, now)
            return author in self._known

    def admit(self, author: str, *, is_new_author: bool,
              now: float | None = None) -> bool:
        """Try to admit one newly stored post by ``author``.

        Returns True and records the admission when every applicable
        cap allows it; returns False and records nothing (but the
        aggregate refusal count) when a cap is full. Exempt authors
        are always admitted and never counted. ``is_new_author`` is
        the caller's determination (no stored content here); an
        author this ledger already remembers is never charged as new
        twice, whatever the caller says.
        """
        if not isinstance(author, str) or not author:
            raise ValueError("author must be a non-empty string")
        if author in self.policy.exempt_authors:
            return True
        if self.policy.is_unlimited:
            return True
        now = time.time() if now is None else now
        policy = self.policy
        with self._lock:
            self._prune(now)
            self._prune_author(author, now)
            events = self._events.get(author)
            new_author = is_new_author and author not in self._known
            if new_author and policy.max_new_authors_per_day is not None:
                if len(self._new_author_events) \
                        >= policy.max_new_authors_per_day:
                    self._refused += 1
                    return False
            if events is not None:
                if policy.max_posts_per_author_per_day is not None \
                        and len(events) \
                        >= policy.max_posts_per_author_per_day:
                    self._refused += 1
                    return False
                if policy.max_posts_per_author_per_hour is not None:
                    hour_count = sum(
                        1 for t in events if t > now - HOUR_SECONDS)
                    if hour_count \
                            >= policy.max_posts_per_author_per_hour:
                        self._refused += 1
                        return False
            elif policy.max_posts_per_author_per_hour == 0 \
                    or policy.max_posts_per_author_per_day == 0:
                self._refused += 1
                return False
            # Memory bound: tracking a fresh author beyond the cap is
            # refused (fail closed) instead of growing without limit.
            tracks_events = (
                policy.max_posts_per_author_per_hour is not None
                or policy.max_posts_per_author_per_day is not None)
            if tracks_events and events is None \
                    and len(self._events) >= MAX_TRACKED_AUTHORS:
                self._refused += 1
                return False
            if tracks_events:
                if events is None:
                    events = self._events[author] = collections.deque()
                events.append(now)
            if new_author and policy.max_new_authors_per_day is not None:
                self._new_author_events.append(now)
            self._known[author] = now
            # Persist before returning: the caller stores the post
            # next, and a crash between store and a later save would
            # reopen exactly the restart-reset this closes. A crash
            # between this save and the store counts one admission
            # for a post that never landed — conservative, bounded
            # by the crash, and the safer side to err on.
            self._save_locked(now)
            return True

    def rollback(self, author: str, *, is_new_author: bool,
                 now: float) -> None:
        """Undo one admission recorded at ``now``.

        The node admits, then stores, under one lock; the only way the
        store can still decline is a deletion landing in between.
        Quota must be consumed only by posts actually stored, so the
        node rolls the admission back in that race. A rollback is not
        a refusal and does not touch the refusal count.
        """
        with self._lock:
            events = self._events.get(author)
            if events is not None:
                try:
                    events.remove(now)
                except ValueError:
                    pass
                if not events:
                    del self._events[author]
            if is_new_author:
                try:
                    self._new_author_events.remove(now)
                except ValueError:
                    pass
                if self._known.get(author) == now and not events:
                    del self._known[author]
            self._save_locked(now)

    # -- expiry -------------------------------------------------------------
    def _prune_author(self, author: str, now: float) -> None:
        """Drop one author's expired entries (caller holds the lock)."""
        events = self._events.get(author)
        if events is not None:
            cutoff = now - DAY_SECONDS
            while events and events[0] <= cutoff:
                events.popleft()
            if not events:
                del self._events[author]
        known_at = self._known.get(author)
        if known_at is not None and known_at <= now - DAY_SECONDS:
            del self._known[author]

    def _prune(self, now: float) -> None:
        """Periodic full expiry sweep (caller holds the lock).

        Bounds memory: authors who never come back are forgotten once
        their windows expire, instead of accumulating for the life of
        the process.
        """
        if now - self._last_prune < _PRUNE_INTERVAL_SECONDS \
                and len(self._events) < MAX_TRACKED_AUTHORS:
            return
        self._last_prune = now
        cutoff = now - DAY_SECONDS
        while self._new_author_events \
                and self._new_author_events[0] <= cutoff:
            self._new_author_events.popleft()
        for author in list(self._events):
            self._prune_author(author, now)
        for author, known_at in list(self._known.items()):
            if known_at <= cutoff:
                del self._known[author]
