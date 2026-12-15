"""Reliable time, local half: order and prune by observed receipt.

Adversarial-review open question 4: ``created_at`` is author-asserted,
yet it controlled feed order and pruning eligibility on every node.
An author could future-date a post (within the sanity skew) to pin
it above posts a node actually received earlier, backdate a post so
an age-pruning node dropped it the day it arrived, or future-date
it to evade age pruning past any honest retention window.

The only clock a node can trust is its own observation: when it
first stored the post (``first_seen``, persisted by
``cypherstack/store.py`` in ``first_seen.json``). This module is the
pure policy over that observation:

- **Ordering** uses :func:`effective_time` —
  ``min(created_at, first_seen)``. A future-dated post cannot order
  above posts this node received before it arrived; an honest old
  post keeps its claimed date, so archives and back-catalogues do
  not all collapse to "today" on the node that imports them.
- **Pruning age** is measured from ``first_seen`` alone
  (:func:`age_reference_time`), never from ``created_at``: a
  backdated post received today is not age-pruned today, and a
  future-dated post cannot evade age pruning past
  ``first_seen + max_age``.

This is **local policy, not consensus**, and it is only the local
half of the reliable-time answer. Honest limits:

- Different nodes saw the same post at different times, so they
  order it differently. Nothing here creates trusted or agreed time.
- The author-claimed date is still what readers are shown; this
  policy only stops that claim from pinning order or gaming local
  retention.
- The first node to see a post bounds nothing for other nodes; each
  node's bound is its own receipt.
- Restoring an archive or hand-copying post files into a fresh data
  directory resets ``first_seen`` to load time (conservative: nothing
  becomes prune-eligible early, but ordering history is lost).
- Encrypted envelopes and tip profiles are not covered yet; they
  still order and age by their author-asserted timestamps.
- Protocol-wide trustworthy time (a transparency log, witnessed
  timestamps, ...) is an undecided maintainer decision and is
  deliberately not invented or adopted here.

See ``docs/RELIABLE_TIME.md``.
"""

from __future__ import annotations

#: Public description of the policy (for /info). A plain string so a
#: reader can tell exactly which clock this node orders and prunes
#: by, without the node advertising per-post receipt times.
TIMEKEEPING_POLICY = (
    "order by min(author-claimed created_at, node-observed "
    "first_seen); prune by first_seen age; local policy, "
    "not consensus"
)


def effective_time(created_at: int, first_seen: int | None) -> int:
    """The timestamp a post orders by on this node.

    ``min(created_at, first_seen)``: the author's claim can make a
    post older than its arrival (an honest back-catalogue keeps its
    dates) but never newer than the moment this node first stored
    it, so future-dating cannot pin a post above earlier arrivals.
    ``first_seen=None`` (no local record — a direct caller that does
    not track receipt) falls back to the claimed date, preserving
    the pre-policy behaviour for such callers.
    """
    if first_seen is None:
        return created_at
    return min(created_at, first_seen)


def age_reference_time(created_at: int, first_seen: int | None) -> int:
    """The timestamp pruning age is measured from on this node.

    Receipt time when the node has a record, so neither backdating
    (instant age-prune on arrival) nor future-dating (age-prune
    evasion) works. ``first_seen=None`` falls back to the claimed
    date for direct callers that do not track receipt.
    """
    if first_seen is None:
        return created_at
    return first_seen
