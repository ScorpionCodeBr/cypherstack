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

Spec v1 freeze (maintainer decision 2026-12-15): reliable time is
**hybrid** — the local rule above is the v1 rule, and signed time
receipts (below) are an optional reinforcement: a witness signs
"post CID existed by observed_at", and a node may tighten its
effective-time bound with the median of distinct witnesses'
receipts. Receipts never replace the local bound and are never
required. Honest limits:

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
- Encrypted envelopes joined the rule 2026-12-16 (same receipt
  record, ordering by effective time, and age pruning from
  ``first_seen`` under the unified pruning policy).
  Tip profiles remain uncovered by design: newer-wins compares
  the signed ``updated_at``, protocol semantics every node must
  agree on, so a local receipt clock there would fork the answer.
- A witness can lie about when it saw a post; the median of
  distinct witnesses bounds one liar, it does not create trusted
  time. A transparency log remains a post-v1 option.

See ``docs/RELIABLE_TIME.md``.
"""

from __future__ import annotations

import hashlib
import json
import re
import statistics
import time
from dataclasses import dataclass

from .identity import Identity
from .post import (canonical_bytes, check_exact_fields,
                   is_canonical_author, is_canonical_signature,
                   is_sane_timestamp, loads_strict_json)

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


# -- signed time receipts (optional reinforcement, spec v1) ---------------

RECEIPT_VERSION = 1
_CID_RE = re.compile(r"^cs1-[0-9a-f]{64}$")
RECEIPT_PREFIX = "cs1-time-"
_RECEIPT_RE = re.compile(r"^cs1-time-[0-9a-f]{64}$")
RECEIPT_FIELDS = frozenset({
    "version", "witness", "cid", "observed_at", "rid", "signature",
})


def _receipt_rid(payload: dict) -> str:
    digest = hashlib.sha256(canonical_bytes(payload)).hexdigest()
    return f"{RECEIPT_PREFIX}{digest}"


@dataclass
class TimeReceipt:
    """A witness's signed claim: this CID existed by observed_at."""

    witness: str
    cid: str
    observed_at: int
    signature: str = ""
    rid: str = ""
    version: int = RECEIPT_VERSION

    def _unsigned_payload(self) -> dict:
        return {"version": self.version, "witness": self.witness,
                "cid": self.cid, "observed_at": self.observed_at}

    def to_dict(self) -> dict:
        payload = self._unsigned_payload()
        payload["rid"] = self.rid
        payload["signature"] = self.signature
        return payload

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True,
                          ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "TimeReceipt":
        if not isinstance(data, dict):
            raise ValueError("time receipt must be a JSON object")
        check_exact_fields(data, RECEIPT_FIELDS, "time receipt")
        if not isinstance(data["observed_at"], int) \
                or isinstance(data["observed_at"], bool):
            raise ValueError("observed_at must be an integer")
        return cls(witness=data["witness"], cid=data["cid"],
                   observed_at=data["observed_at"],
                   signature=data["signature"], rid=data["rid"],
                   version=data["version"])

    @classmethod
    def from_json(cls, raw: str) -> "TimeReceipt":
        return cls.from_dict(loads_strict_json(raw))

    def verify(self, now: int | None = None) -> bool:
        if self.version != RECEIPT_VERSION \
                or isinstance(self.version, bool):
            return False
        if not is_canonical_author(self.witness) \
                or not (isinstance(self.cid, str)
                        and _CID_RE.match(self.cid)) \
                or not isinstance(self.rid, str) \
                or not _RECEIPT_RE.match(self.rid) \
                or not is_canonical_signature(self.signature):
            return False
        if not is_sane_timestamp(self.observed_at, now):
            return False
        if _receipt_rid(self._unsigned_payload()) != self.rid:
            return False
        return Identity.verify(bytes.fromhex(self.witness),
                               self.rid.encode("utf-8"),
                               bytes.fromhex(self.signature))


def create_time_receipt(witness: Identity, cid: str,
                        observed_at: int | None = None) -> TimeReceipt:
    """Sign a receipt claiming ``cid`` existed by ``observed_at``."""
    if not isinstance(cid, str) or not _CID_RE.match(cid):
        raise ValueError(f"not a post CID: {cid!r}")
    stamp = int(observed_at if observed_at is not None else time.time())
    if not is_sane_timestamp(stamp):
        raise ValueError("observed_at is outside the sane window")
    receipt = TimeReceipt(witness=witness.public_key_hex, cid=cid,
                          observed_at=stamp)
    receipt.rid = _receipt_rid(receipt._unsigned_payload())
    receipt.signature = witness.sign(receipt.rid.encode("utf-8")).hex()
    return receipt


def receipt_bound(receipts, cid: str,
                  now: int | None = None) -> int | None:
    """Median observed_at over distinct verified witnesses, or None.

    One receipt per witness counts (the earliest claim per witness);
    the median means a single lying witness cannot move the bound
    alone when honest receipts exist.
    """
    earliest: dict[str, int] = {}
    for receipt in receipts:
        if receipt.cid != cid or not receipt.verify(now):
            continue
        current = earliest.get(receipt.witness)
        if current is None or receipt.observed_at < current:
            earliest[receipt.witness] = receipt.observed_at
    if not earliest:
        return None
    return int(statistics.median(earliest.values()))


def effective_time_with_receipts(created_at: int,
                                 first_seen: int | None,
                                 receipts, cid: str,
                                 now: int | None = None) -> int:
    """Local effective time, tightened by the receipt bound if any."""
    bound = effective_time(created_at, first_seen)
    receipts_at = receipt_bound(receipts, cid, now)
    if receipts_at is None:
        return bound
    return min(bound, receipts_at)
