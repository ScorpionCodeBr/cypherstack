"""Public network-status page (v1.0): health from public gossip only.

Any volunteer can publish a status page showing how healthy the
network looks *from where they stand*: how many sampled nodes answered,
and how many copies of each post those nodes report holding. The page
is computed exclusively from the public node API every peer already
exposes to gossip (``GET /posts``, ``GET /encrypted``,
``GET /retracts``, ``GET /revocations``, and ``GET /tips`` — the same
listings sync uses). Encrypted posts
are counted by envelope CID only: never ciphertext, title, or key,
none of which the listing carries. Author retract tombstones are
counted by the retracted post or envelope CID they name: a tombstone held by one
sampled node is as fragile as a single-copy post, because if that
node dies the retracted post can resurrect from peers that never saw
the tombstone, so tombstone copies belong on the page too. Key
revocation/rotation statements are counted the same way, by the
public summary each node already gossips (author key, kind, seq, and
the statement RID — never a successor key, commitment, or signature,
none of which the summary carries): a revocation held by one sampled
node is as fragile as a single-copy post, because if that node dies
a stolen or rotated key looks active again to everyone who never saw
the statement. Author tip profiles are counted the same way, by
the public summary each node already gossips (author key,
``updated_at``, and the profile TID — never a payment address,
label, or signature, none of which the summary carries): a tip
profile held by one sampled node is as fragile as a single-copy
post, because if that node disappears the author's published
support addresses vanish from the sampled network even though
their posts survive. Nothing about readers is collected, requested, or shown:
there is no reader input to this module at all, and the rendered
page carries no JavaScript, no external resources, and no analytics.

Honest limits, stated on the page itself:

- This is a *sample*, not a census. It covers only the peers the
  operator configured (or passed to ``scripts/status_page.py``);
  nodes outside the sample are invisible, so "copies" means "copies
  among sampled nodes that answered", never a network-wide total.
- A peer's listing is self-reported. A lying or Sybil peer can claim
  to hold posts it does not hold, or many fake peers can inflate a
  copy count. The page proves what sampled nodes *claim*, which is
  exactly what public gossip can prove and no more.
- Unreachable peers are counted, not hidden: a sample where half the
  nodes are down must look like one.
- Encrypted coverage can be *unknown* per node (an older peer, or a
  failed ``GET /encrypted`` fetch): unknown is reported as unknown,
  never as zero envelopes claimed. The same holds for retract
  coverage (a failed ``GET /retracts`` fetch): unknown, never zero
  tombstones claimed. The same holds for revocation coverage (a
  failed ``GET /revocations`` fetch, or an older peer whose listing
  names authors but carries no per-statement summaries): unknown,
  never zero statements claimed. The same holds for tip-profile
  coverage (a failed ``GET /tips`` fetch, or an older peer whose
  listing names authors but carries no per-profile summaries):
  unknown, never zero profiles claimed.
"""

from __future__ import annotations

import html
import time
from collections import Counter
from dataclasses import dataclass, field

from .encrypted import is_valid_encrypted_cid
from .post import is_canonical_author, is_sane_timestamp
from .revocation import KINDS as REVOCATION_KINDS, MAX_SEQ, is_valid_rid
from .retract import is_retractable_cid
from .store import is_valid_cid
from .tips import is_valid_tip_tid

#: Most sampled peers one status computation will poll. A status page
#: must never become an amplifier: the peer list is operator-configured
#: (never requester-supplied), and it is still bounded.
MAX_STATUS_PEERS = 100

#: Most CIDs accepted from one peer's listing. Beyond this the listing
#: is truncated for counting and the truncation is reported, so a peer
#: listing millions of CIDs cannot inflate memory or the page.
MAX_STATUS_CIDS_PER_PEER = 10_000

#: Most per-post rows rendered on the HTML page (the JSON form carries
#: the same cap). Least-copied posts come first — those are the ones
#: at risk — so truncation hides the safest posts, not the fragile.
MAX_STATUS_ROWS = 200


@dataclass
class NodeSample:
    """One sampled node: what it claimed, or that it did not answer."""

    url: str
    reachable: bool
    cids: frozenset = frozenset()
    truncated: bool = False
    #: Envelope CIDs claimed, or ``None`` when unknown (not sampled:
    #: an older peer/fetcher, or the encrypted listing failed).
    #: ``None`` is distinct from a known-empty ``frozenset()``.
    encrypted_cids: frozenset | None = None
    encrypted_truncated: bool = False
    #: Retracted post CIDs this node claims a tombstone for, or
    #: ``None`` when unknown (not sampled: an older peer/fetcher, or
    #: the retract listing failed). ``None`` is distinct from a
    #: known-empty ``frozenset()``.
    retracted_cids: frozenset | None = None
    retracted_truncated: bool = False
    #: Revocation statements claimed, as ``(rid, author, kind, seq)``
    #: tuples from the public summary, or ``None`` when unknown (not
    #: sampled: an older peer/fetcher, a listing without summaries,
    #: or the revocation listing failed). ``None`` is distinct from
    #: a known-empty ``frozenset()``.
    revocations: frozenset | None = None
    revocation_truncated: bool = False
    #: Tip profiles claimed, as ``(tid, author, updated_at)`` tuples
    #: from the public summary, or ``None`` when unknown (not
    #: sampled: an older peer/fetcher, a listing without summaries,
    #: or the tip listing failed). ``None`` is distinct from a
    #: known-empty ``frozenset()``.
    tip_profiles: frozenset | None = None
    tip_truncated: bool = False


@dataclass
class NetworkStatus:
    """Aggregated health of a peer sample at one moment."""

    generated_at: int
    samples: list[NodeSample] = field(default_factory=list)
    #: True when this snapshot holds only the operator's own node
    #: because a peer poll was already in progress and no earlier
    #: snapshot existed. Peers are *unknown* here, never absent or
    #: unreachable: readers must not mistake it for a full sample.
    local_only: bool = False
    #: True when this snapshot was served while a refresh was
    #: running (the previous snapshot, or the local-only one), so
    #: a stale page says so instead of posing as current.
    refresh_in_progress: bool = False
    #: Configured peers never polled because the collection
    #: deadline passed first. They are not in ``samples`` at all:
    #: their state is unknown, not unreachable — nobody asked.
    peers_not_polled: int = 0

    @property
    def nodes_sampled(self) -> int:
        return len(self.samples)

    @property
    def nodes_reachable(self) -> int:
        return sum(1 for sample in self.samples if sample.reachable)

    @property
    def nodes_unreachable(self) -> int:
        return self.nodes_sampled - self.nodes_reachable

    def copies_per_post(self) -> dict[str, int]:
        """CID -> number of reachable sampled nodes claiming to hold it.

        Each node counts at most once per post, however many times its
        listing repeats the CID.
        """
        counts: Counter = Counter()
        for sample in self.samples:
            if sample.reachable:
                counts.update(sample.cids)
        return dict(counts)

    def copies_per_encrypted_post(self) -> dict[str, int]:
        """Envelope CID -> reachable sampled nodes claiming to hold it.

        Only samples whose encrypted coverage is known
        (``encrypted_cids is not None``) count; unknown coverage is
        never treated as zero. Each node counts at most once per
        envelope.
        """
        counts: Counter = Counter()
        for sample in self.samples:
            if sample.reachable and sample.encrypted_cids is not None:
                counts.update(sample.encrypted_cids)
        return dict(counts)

    def copies_per_retract(self) -> dict[str, int]:
        """Retracted post CID -> sampled nodes claiming its tombstone.

        Only samples whose retract coverage is known
        (``retracted_cids is not None``) count; unknown coverage is
        never treated as zero. Each node counts at most once per
        tombstone.
        """
        counts: Counter = Counter()
        for sample in self.samples:
            if sample.reachable and sample.retracted_cids is not None:
                counts.update(sample.retracted_cids)
        return dict(counts)

    def copies_per_revocation(self) -> dict[tuple, int]:
        """Statement key -> sampled nodes claiming to hold it.

        The key is the public summary tuple ``(rid, author, kind,
        seq)``. Only samples whose revocation coverage is known
        (``revocations is not None``) count; unknown coverage is
        never treated as zero. Each node counts at most once per
        statement. A claimed summary whose fields do not belong
        together (the RID is a hash over author/kind/seq and more)
        counts as its own claimed statement, never inflating the
        real one's copy count.
        """
        counts: Counter = Counter()
        for sample in self.samples:
            if sample.reachable and sample.revocations is not None:
                counts.update(sample.revocations)
        return dict(counts)

    def copies_per_tip_profile(self) -> dict[tuple, int]:
        """Profile key -> sampled nodes claiming to hold it.

        The key is the public summary tuple ``(tid, author,
        updated_at)``: the TID is a hash over the author, the
        addresses, and ``updated_at``, so the whole tuple names
        one exact signed profile — a node holding an older version
        of an author's profile does not count as a copy of the
        newer one a reader needs. Only samples whose tip coverage
        is known (``tip_profiles is not None``) count; unknown
        coverage is never treated as zero. Each node counts at
        most once per profile. A claimed summary whose fields do
        not belong together (a forged TID beside a real author and
        timestamp) counts as its own claimed profile, never
        inflating the real one's copy count.
        """
        counts: Counter = Counter()
        for sample in self.samples:
            if sample.reachable and sample.tip_profiles is not None:
                counts.update(sample.tip_profiles)
        return dict(counts)

    def to_dict(self) -> dict:
        copies = self.copies_per_post()
        # Least-copied first (most at risk), CID as a stable tiebreak.
        rows = sorted(copies.items(), key=lambda item: (item[1], item[0]))
        histogram: Counter = Counter(copies.values())
        encrypted_copies = self.copies_per_encrypted_post()
        encrypted_rows = sorted(
            encrypted_copies.items(), key=lambda item: (item[1], item[0]))
        encrypted_histogram: Counter = Counter(encrypted_copies.values())
        retract_copies = self.copies_per_retract()
        retract_rows = sorted(
            retract_copies.items(), key=lambda item: (item[1], item[0]))
        retract_histogram: Counter = Counter(retract_copies.values())
        revocation_copies = self.copies_per_revocation()
        revocation_rows = sorted(
            revocation_copies.items(),
            key=lambda item: (item[1], item[0]))
        revocation_histogram: Counter = Counter(
            revocation_copies.values())
        tip_copies = self.copies_per_tip_profile()
        tip_rows = sorted(
            tip_copies.items(), key=lambda item: (item[1], item[0]))
        tip_histogram: Counter = Counter(tip_copies.values())
        return {
            "generated_at": self.generated_at,
            "local_only": self.local_only,
            "refresh_in_progress": self.refresh_in_progress,
            "peers_not_polled": self.peers_not_polled,
            "nodes_sampled": self.nodes_sampled,
            "nodes_reachable": self.nodes_reachable,
            "nodes_unreachable": self.nodes_unreachable,
            "distinct_posts": len(copies),
            "copies_histogram": {
                str(copies_count): histogram[copies_count]
                for copies_count in sorted(histogram)
            },
            "posts": [
                {"cid": cid, "copies": count}
                for cid, count in rows[:MAX_STATUS_ROWS]
            ],
            "posts_truncated": len(rows) > MAX_STATUS_ROWS,
            "distinct_encrypted_posts": len(encrypted_copies),
            "encrypted_copies_histogram": {
                str(copies_count): encrypted_histogram[copies_count]
                for copies_count in sorted(encrypted_histogram)
            },
            "encrypted_posts": [
                {"cid": cid, "copies": count}
                for cid, count in encrypted_rows[:MAX_STATUS_ROWS]
            ],
            "encrypted_posts_truncated":
                len(encrypted_rows) > MAX_STATUS_ROWS,
            "distinct_retracts": len(retract_copies),
            "retract_copies_histogram": {
                str(copies_count): retract_histogram[copies_count]
                for copies_count in sorted(retract_histogram)
            },
            "retracts": [
                {"cid": cid, "copies": count}
                for cid, count in retract_rows[:MAX_STATUS_ROWS]
            ],
            "retracts_truncated": len(retract_rows) > MAX_STATUS_ROWS,
            "distinct_revocations": len(revocation_copies),
            "revocation_copies_histogram": {
                str(copies_count): revocation_histogram[copies_count]
                for copies_count in sorted(revocation_histogram)
            },
            "revocations": [
                {"rid": rid, "author": author, "kind": kind,
                 "seq": seq, "copies": count}
                for (rid, author, kind, seq), count
                in revocation_rows[:MAX_STATUS_ROWS]
            ],
            "revocations_truncated":
                len(revocation_rows) > MAX_STATUS_ROWS,
            "distinct_tip_profiles": len(tip_copies),
            "tip_profile_copies_histogram": {
                str(copies_count): tip_histogram[copies_count]
                for copies_count in sorted(tip_histogram)
            },
            "tip_profiles": [
                {"tid": tid, "author": author,
                 "updated_at": updated_at, "copies": count}
                for (tid, author, updated_at), count
                in tip_rows[:MAX_STATUS_ROWS]
            ],
            "tip_profiles_truncated":
                len(tip_rows) > MAX_STATUS_ROWS,
            "nodes": [
                {
                    "url": sample.url,
                    "reachable": sample.reachable,
                    "posts": len(sample.cids) if sample.reachable else None,
                    "listing_truncated": sample.truncated,
                    "encrypted_posts": (
                        len(sample.encrypted_cids)
                        if sample.reachable
                        and sample.encrypted_cids is not None else None),
                    "encrypted_listing_truncated":
                        sample.encrypted_truncated,
                    "retracts": (
                        len(sample.retracted_cids)
                        if sample.reachable
                        and sample.retracted_cids is not None else None),
                    "retract_listing_truncated":
                        sample.retracted_truncated,
                    "revocations": (
                        len(sample.revocations)
                        if sample.reachable
                        and sample.revocations is not None else None),
                    "revocation_listing_truncated":
                        sample.revocation_truncated,
                    "tip_profiles": (
                        len(sample.tip_profiles)
                        if sample.reachable
                        and sample.tip_profiles is not None else None),
                    "tip_listing_truncated":
                        sample.tip_truncated,
                }
                for sample in self.samples
            ],
            "basis": (
                "sample of operator-configured peers, from the public "
                "GET /posts, GET /encrypted, GET /retracts, "
                "GET /revocations, and GET /tips gossip listings "
                "(envelope CIDs only, never ciphertext, title, or "
                "key; retracts counted by the retracted post or envelope CID "
                "each tombstone names; revocations counted by the "
                "public author/kind/seq/RID summary only, never a "
                "successor key, commitment, or signature; tip "
                "profiles counted by the public "
                "author/updated_at/TID summary only, never a "
                "payment address, label, or signature; encrypted, "
                "retract, revocation, or tip coverage unknown for a "
                "node is reported as unknown, not zero); copies are "
                "self-reported claims among reachable sampled nodes, "
                "not a network-wide census; no reader data is "
                "collected"),
        }


def sample_from_listing(url: str, listing) -> NodeSample:
    """Build a sample from one peer's listings (untrusted input).

    ``listing`` is the peer's ``/posts`` JSON, optionally carrying an
    ``encrypted_cids`` list merged in from its ``/encrypted`` JSON, a
    ``retracted_cids`` list merged in from its ``/retracts`` JSON, a
    ``revocation_statements`` list merged in from its
    ``/revocations`` JSON, and a ``tip_profiles`` list merged in
    from its ``/tips`` JSON by the fetcher. Anything that is not an object with a ``cids`` list
    counts as unreachable rather than crashing the page or inventing
    copies: a malformed answer proves nothing about that node.
    Duplicate and invalid entries are dropped; a node never counts
    twice for one post or envelope. An absent ``encrypted_cids`` key
    (older peer/fetcher) or a non-list value means encrypted coverage
    is unknown (``None``) — never zero, and never a reason to mark
    the node unreachable when its posts listing is valid. The same
    holds for an absent or non-list ``retracted_cids``: retract
    coverage is unknown (``None``), never zero. A retract names a
    plain post CID or an encrypted-envelope CID, so entries are
    validated as retractable CIDs (tip-profile TIDs never count).
    The same
    holds for an absent or non-list ``revocation_statements`` (an
    older peer's ``/revocations`` listing names authors but carries
    no per-statement summaries): revocation coverage is unknown
    (``None``), never zero. A revocation summary entry survives only
    with a canonical author key, a known kind, an in-range integer
    seq, and a well-formed RID; any other field an entry carries
    (a smuggled successor, commitment, or signature) is dropped, so
    nothing beyond the public summary is ever counted or shown.
    The same holds for an absent or non-list ``tip_profiles`` (an
    older peer's ``/tips`` listing names authors but carries no
    per-profile summaries): tip coverage is unknown (``None``),
    never zero. A tip summary entry survives only with a canonical
    author key, a well-formed TID, and a sane integer
    ``updated_at`` — the same validation WebSocket gossip applies
    to tip summaries; any other field an entry carries (smuggled
    payment addresses, labels, or a signature) is dropped, so
    nothing beyond the public summary is ever counted or shown.
    """
    if not isinstance(listing, dict):
        return NodeSample(url=url, reachable=False)
    raw = listing.get("cids")
    if not isinstance(raw, list):
        return NodeSample(url=url, reachable=False)
    valid = {cid for cid in raw
             if isinstance(cid, str) and is_valid_cid(cid)}
    truncated = len(valid) > MAX_STATUS_CIDS_PER_PEER
    if truncated:
        valid = set(sorted(valid)[:MAX_STATUS_CIDS_PER_PEER])
    encrypted_cids: frozenset | None = None
    encrypted_truncated = False
    raw_encrypted = listing.get("encrypted_cids")
    if isinstance(raw_encrypted, list):
        valid_encrypted = {cid for cid in raw_encrypted
                           if is_valid_encrypted_cid(cid)}
        encrypted_truncated = (
            len(valid_encrypted) > MAX_STATUS_CIDS_PER_PEER)
        if encrypted_truncated:
            valid_encrypted = set(
                sorted(valid_encrypted)[:MAX_STATUS_CIDS_PER_PEER])
        encrypted_cids = frozenset(valid_encrypted)
    retracted_cids: frozenset | None = None
    retracted_truncated = False
    raw_retracted = listing.get("retracted_cids")
    if isinstance(raw_retracted, list):
        valid_retracted = {cid for cid in raw_retracted
                           if is_retractable_cid(cid)}
        retracted_truncated = (
            len(valid_retracted) > MAX_STATUS_CIDS_PER_PEER)
        if retracted_truncated:
            valid_retracted = set(
                sorted(valid_retracted)[:MAX_STATUS_CIDS_PER_PEER])
        retracted_cids = frozenset(valid_retracted)
    revocations: frozenset | None = None
    revocation_truncated = False
    raw_revocations = listing.get("revocation_statements")
    if isinstance(raw_revocations, list):
        valid_revocations = set()
        for entry in raw_revocations:
            if not isinstance(entry, dict):
                continue
            author = entry.get("author")
            kind = entry.get("kind")
            seq = entry.get("seq")
            rid = entry.get("rid")
            if (is_canonical_author(author)
                    and kind in REVOCATION_KINDS
                    and isinstance(seq, int)
                    and not isinstance(seq, bool)
                    and 1 <= seq <= MAX_SEQ
                    and is_valid_rid(rid)):
                valid_revocations.add((rid, author, kind, seq))
        revocation_truncated = (
            len(valid_revocations) > MAX_STATUS_CIDS_PER_PEER)
        if revocation_truncated:
            valid_revocations = set(
                sorted(valid_revocations)[:MAX_STATUS_CIDS_PER_PEER])
        revocations = frozenset(valid_revocations)
    tip_profiles: frozenset | None = None
    tip_truncated = False
    raw_tips = listing.get("tip_profiles")
    if isinstance(raw_tips, list):
        valid_tips = set()
        for entry in raw_tips:
            if not isinstance(entry, dict):
                continue
            author = entry.get("author")
            updated_at = entry.get("updated_at")
            tid = entry.get("tid")
            if (is_canonical_author(author)
                    and is_valid_tip_tid(tid)
                    and is_sane_timestamp(updated_at)):
                valid_tips.add((tid, author, updated_at))
        tip_truncated = len(valid_tips) > MAX_STATUS_CIDS_PER_PEER
        if tip_truncated:
            valid_tips = set(
                sorted(valid_tips)[:MAX_STATUS_CIDS_PER_PEER])
        tip_profiles = frozenset(valid_tips)
    return NodeSample(url=url, reachable=True,
                      cids=frozenset(valid), truncated=truncated,
                      encrypted_cids=encrypted_cids,
                      encrypted_truncated=encrypted_truncated,
                      retracted_cids=retracted_cids,
                      retracted_truncated=retracted_truncated,
                      revocations=revocations,
                      revocation_truncated=revocation_truncated,
                      tip_profiles=tip_profiles,
                      tip_truncated=tip_truncated)


def collect_status(peer_urls, fetch_listing, *,
                   now: int | None = None,
                   local: NodeSample | None = None,
                   deadline: float | None = None) -> NetworkStatus:
    """Poll ``peer_urls`` through ``fetch_listing(url) -> parsed JSON``.

    ``fetch_listing`` raises on any transport/parse failure; that peer
    is recorded unreachable and polling continues — one dead node must
    not blank the page. Duplicate URLs are sampled once. ``local``
    optionally contributes the operator's own node without a network
    round-trip. ``deadline`` (a ``time.monotonic()`` instant) bounds
    the whole collection, the way gossip bounds a sync round:
    per-request timeouts alone let a hundred slow peers hold one
    status poll for tens of minutes. No peer is *started* past the
    deadline — the fetcher caps its own requests by the same instant
    — and peers never asked are counted in ``peers_not_polled``,
    unknown rather than unreachable.
    """
    samples: list[NodeSample] = []
    seen: set[str] = set()
    not_polled = 0
    if local is not None:
        samples.append(local)
        seen.add(local.url)
    for url in peer_urls:
        if len(samples) + not_polled >= MAX_STATUS_PEERS:
            break
        if not isinstance(url, str) or not url or url in seen:
            continue
        seen.add(url)
        if deadline is not None and time.monotonic() >= deadline:
            not_polled += 1
            continue
        try:
            listing = fetch_listing(url)
        except Exception:
            samples.append(NodeSample(url=url, reachable=False))
            continue
        samples.append(sample_from_listing(url, listing))
    return NetworkStatus(
        generated_at=int(time.time()) if now is None else now,
        samples=samples, peers_not_polled=not_polled)


def render_status_page(status: NetworkStatus) -> str:
    """The public status page: static HTML, no JS, nothing external."""
    data = status.to_dict()
    esc = html.escape
    node_rows = "\n".join(
        "<tr><td>{url}</td><td>{state}</td><td>{posts}</td>"
        "<td>{encrypted}</td><td>{retracts}</td>"
        "<td>{revocations}</td><td>{tips}</td></tr>".format(
            url=esc(node["url"]),
            state="reachable" if node["reachable"] else "unreachable",
            posts=("—" if node["posts"] is None else
                   str(node["posts"]) +
                   (" (listing truncated)" if node["listing_truncated"]
                    else "")),
            encrypted=(
                "—" if node["encrypted_posts"] is None else
                str(node["encrypted_posts"]) +
                (" (encrypted listing truncated)"
                 if node["encrypted_listing_truncated"] else "")),
            retracts=(
                "—" if node["retracts"] is None else
                str(node["retracts"]) +
                (" (retract listing truncated)"
                 if node["retract_listing_truncated"] else "")),
            revocations=(
                "—" if node["revocations"] is None else
                str(node["revocations"]) +
                (" (revocation listing truncated)"
                 if node["revocation_listing_truncated"] else "")),
            tips=(
                "—" if node["tip_profiles"] is None else
                str(node["tip_profiles"]) +
                (" (tip listing truncated)"
                 if node["tip_listing_truncated"] else "")))
        for node in data["nodes"]) or \
        '<tr><td colspan="7">No peers sampled yet.</td></tr>'
    post_rows = "\n".join(
        f"<tr><td><code>{esc(row['cid'])}</code></td>"
        f"<td>{row['copies']}</td></tr>"
        for row in data["posts"]) or \
        '<tr><td colspan="2">No posts seen in this sample.</td></tr>'
    truncated_note = (
        f"<p>Showing the {MAX_STATUS_ROWS} least-copied of "
        f"{data['distinct_posts']} distinct posts.</p>"
        if data["posts_truncated"] else "")
    encrypted_rows = "\n".join(
        f"<tr><td><code>{esc(row['cid'])}</code></td>"
        f"<td>{row['copies']}</td></tr>"
        for row in data["encrypted_posts"]) or \
        ('<tr><td colspan="2">No encrypted posts seen in this '
         'sample.</td></tr>')
    encrypted_truncated_note = (
        f"<p>Showing the {MAX_STATUS_ROWS} least-copied of "
        f"{data['distinct_encrypted_posts']} distinct encrypted "
        f"posts.</p>"
        if data["encrypted_posts_truncated"] else "")
    retract_rows = "\n".join(
        f"<tr><td><code>{esc(row['cid'])}</code></td>"
        f"<td>{row['copies']}</td></tr>"
        for row in data["retracts"]) or \
        ('<tr><td colspan="2">No retract tombstones seen in this '
         'sample.</td></tr>')
    retract_truncated_note = (
        f"<p>Showing the {MAX_STATUS_ROWS} least-copied of "
        f"{data['distinct_retracts']} distinct retract "
        f"tombstones.</p>"
        if data["retracts_truncated"] else "")
    revocation_rows = "\n".join(
        f"<tr><td><code>{esc(row['rid'])}</code></td>"
        f"<td><code>{esc(row['author'])}</code></td>"
        f"<td>{esc(row['kind'])}</td><td>{row['seq']}</td>"
        f"<td>{row['copies']}</td></tr>"
        for row in data["revocations"]) or \
        ('<tr><td colspan="5">No revocation statements seen in '
         'this sample.</td></tr>')
    revocation_truncated_note = (
        f"<p>Showing the {MAX_STATUS_ROWS} least-copied of "
        f"{data['distinct_revocations']} distinct revocation "
        f"statements.</p>"
        if data["revocations_truncated"] else "")
    tip_rows = "\n".join(
        f"<tr><td><code>{esc(row['tid'])}</code></td>"
        f"<td><code>{esc(row['author'])}</code></td>"
        f"<td>{row['updated_at']}</td>"
        f"<td>{row['copies']}</td></tr>"
        for row in data["tip_profiles"]) or \
        ('<tr><td colspan="4">No tip profiles seen in '
         'this sample.</td></tr>')
    tip_truncated_note = (
        f"<p>Showing the {MAX_STATUS_ROWS} least-copied of "
        f"{data['distinct_tip_profiles']} distinct tip "
        f"profiles.</p>"
        if data["tip_profiles_truncated"] else "")
    snapshot_notes = ""
    if data["local_only"]:
        snapshot_notes += (
            "<p><strong>A peer poll is in progress and no earlier "
            "snapshot exists, so this page shows only this node. "
            "Its peers are unknown here, not absent or unreachable; "
            "reload shortly for the full sample.</strong></p>\n")
    elif data["refresh_in_progress"]:
        snapshot_notes += (
            "<p><strong>A refresh is in progress; this is the "
            "previous snapshot, from the Unix time below, not a "
            "fresh poll.</strong></p>\n")
    if data["peers_not_polled"]:
        snapshot_notes += (
            f"<p><strong>{data['peers_not_polled']} configured "
            "peer(s) were not polled before the collection "
            "deadline; their state is unknown, not "
            "unreachable.</strong></p>\n")
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8">
<title>CypherStack network status</title></head>
<body>
<h1>CypherStack network status</h1>
<p>Computed from public gossip only (each sampled node's public
<code>GET /posts</code>, <code>GET /encrypted</code>,
<code>GET /retracts</code>, <code>GET /revocations</code>, and
<code>GET /tips</code> listings).
Encrypted posts are counted by envelope CID only — never ciphertext,
title, or key. Retract tombstones are counted by the retracted post
or envelope CID each one names: a tombstone held by a single sampled
node is as fragile as a single-copy post, because the retracted
content can
resurrect from peers that never saw it. Key revocation/rotation
statements are counted by their public summary only (author key,
kind, seq, statement RID — never a successor key, commitment, or
signature): a revocation held by a single sampled node is as fragile
as a single-copy post, because if that node disappears a stolen or
rotated key looks active again to everyone who never saw the
statement. Author tip profiles are counted by their public
summary only (author key, updated_at, profile TID — never a
payment address, label, or signature): a tip profile held by a
single sampled node is as fragile as a single-copy post, because
if that node disappears the author's published support addresses
vanish from the sampled network. No reader data is collected
or shown; this page has
no JavaScript and loads nothing external.</p>
{snapshot_notes}
<p><strong>{data['nodes_reachable']} of {data['nodes_sampled']}</strong>
sampled nodes reachable; {data['distinct_posts']} distinct posts,
{data['distinct_encrypted_posts']} distinct encrypted posts,
{data['distinct_retracts']} distinct retract tombstones,
{data['distinct_revocations']} distinct revocation statements, and
{data['distinct_tip_profiles']} distinct tip profiles seen
in the sample. Generated at Unix time {data['generated_at']}.</p>
<p><em>This is a sample of operator-configured peers, not a census of
the network. Copy counts are what reachable sampled nodes claim to
hold; a lying or Sybil peer can inflate them. Unreachable nodes are
counted above, not hidden. A node whose encrypted, retract,
revocation, or tip coverage is unknown
(an older peer, or a failed listing of that kind) shows — for that
kind claimed, not zero:
unknown is not the same as holding none.</em></p>
<h2>Sampled nodes</h2>
<table>
<tr><th>Node</th><th>State</th><th>Posts claimed</th>
<th>Encrypted posts claimed</th><th>Retracts claimed</th>
<th>Revocations claimed</th><th>Tip profiles claimed</th></tr>
{node_rows}
</table>
<h2>Copies per post (least-copied first)</h2>
{truncated_note}
<table>
<tr><th>Post CID</th><th>Copies in sample</th></tr>
{post_rows}
</table>
<h2>Copies per encrypted post (least-copied first)</h2>
{encrypted_truncated_note}
<table>
<tr><th>Encrypted post CID</th><th>Copies in sample</th></tr>
{encrypted_rows}
</table>
<h2>Copies per retract tombstone (least-copied first)</h2>
{retract_truncated_note}
<table>
<tr><th>Retracted post CID</th><th>Copies in sample</th></tr>
{retract_rows}
</table>
<h2>Copies per revocation statement (least-copied first)</h2>
{revocation_truncated_note}
<table>
<tr><th>Statement RID</th><th>Author key</th><th>Kind</th>
<th>Seq</th><th>Copies in sample</th></tr>
{revocation_rows}
</table>
<h2>Copies per tip profile (least-copied first)</h2>
{tip_truncated_note}
<table>
<tr><th>Profile TID</th><th>Author key</th><th>Updated at</th>
<th>Copies in sample</th></tr>
{tip_rows}
</table>
</body>
</html>
"""
