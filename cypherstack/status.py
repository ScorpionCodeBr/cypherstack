"""Public network-status page (v1.0): health from public gossip only.

Any volunteer can publish a status page showing how healthy the
network looks *from where they stand*: how many sampled nodes answered,
and how many copies of each post those nodes report holding. The page
is computed exclusively from the public node API every peer already
exposes to gossip (``GET /posts`` — the same CID listing sync uses).
Nothing about readers is collected, requested, or shown: there is no
reader input to this module at all, and the rendered page carries no
JavaScript, no external resources, and no analytics.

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
"""

from __future__ import annotations

import html
import time
from collections import Counter
from dataclasses import dataclass, field

from .store import is_valid_cid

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


@dataclass
class NetworkStatus:
    """Aggregated health of a peer sample at one moment."""

    generated_at: int
    samples: list[NodeSample] = field(default_factory=list)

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

    def to_dict(self) -> dict:
        copies = self.copies_per_post()
        # Least-copied first (most at risk), CID as a stable tiebreak.
        rows = sorted(copies.items(), key=lambda item: (item[1], item[0]))
        histogram: Counter = Counter(copies.values())
        return {
            "generated_at": self.generated_at,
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
            "nodes": [
                {
                    "url": sample.url,
                    "reachable": sample.reachable,
                    "posts": len(sample.cids) if sample.reachable else None,
                    "listing_truncated": sample.truncated,
                }
                for sample in self.samples
            ],
            "basis": (
                "sample of operator-configured peers, from the public "
                "GET /posts gossip listing; copies are self-reported "
                "claims among reachable sampled nodes, not a "
                "network-wide census; no reader data is collected"),
        }


def sample_from_listing(url: str, listing) -> NodeSample:
    """Build a sample from one peer's ``/posts`` JSON (untrusted input).

    Anything that is not an object with a ``cids`` list of valid CIDs
    counts as unreachable rather than crashing the page or inventing
    copies: a malformed answer proves nothing about that node.
    Duplicate and invalid entries are dropped; a node never counts
    twice for one post.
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
    return NodeSample(url=url, reachable=True,
                      cids=frozenset(valid), truncated=truncated)


def collect_status(peer_urls, fetch_listing, *,
                   now: int | None = None,
                   local: NodeSample | None = None) -> NetworkStatus:
    """Poll ``peer_urls`` through ``fetch_listing(url) -> parsed JSON``.

    ``fetch_listing`` raises on any transport/parse failure; that peer
    is recorded unreachable and polling continues — one dead node must
    not blank the page. Duplicate URLs are sampled once. ``local``
    optionally contributes the operator's own node without a network
    round-trip.
    """
    samples: list[NodeSample] = []
    seen: set[str] = set()
    if local is not None:
        samples.append(local)
        seen.add(local.url)
    for url in peer_urls:
        if len(samples) >= MAX_STATUS_PEERS:
            break
        if not isinstance(url, str) or not url or url in seen:
            continue
        seen.add(url)
        try:
            listing = fetch_listing(url)
        except Exception:
            samples.append(NodeSample(url=url, reachable=False))
            continue
        samples.append(sample_from_listing(url, listing))
    return NetworkStatus(
        generated_at=int(time.time()) if now is None else now,
        samples=samples)


def render_status_page(status: NetworkStatus) -> str:
    """The public status page: static HTML, no JS, nothing external."""
    data = status.to_dict()
    esc = html.escape
    node_rows = "\n".join(
        "<tr><td>{url}</td><td>{state}</td><td>{posts}</td></tr>".format(
            url=esc(node["url"]),
            state="reachable" if node["reachable"] else "unreachable",
            posts=("—" if node["posts"] is None else
                   str(node["posts"]) +
                   (" (listing truncated)" if node["listing_truncated"]
                    else "")))
        for node in data["nodes"]) or \
        '<tr><td colspan="3">No peers sampled yet.</td></tr>'
    post_rows = "\n".join(
        f"<tr><td><code>{esc(row['cid'])}</code></td>"
        f"<td>{row['copies']}</td></tr>"
        for row in data["posts"]) or \
        '<tr><td colspan="2">No posts seen in this sample.</td></tr>'
    truncated_note = (
        f"<p>Showing the {MAX_STATUS_ROWS} least-copied of "
        f"{data['distinct_posts']} distinct posts.</p>"
        if data["posts_truncated"] else "")
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8">
<title>CypherStack network status</title></head>
<body>
<h1>CypherStack network status</h1>
<p>Computed from public gossip only (each sampled node's public
<code>GET /posts</code> listing). No reader data is collected or shown;
this page has no JavaScript and loads nothing external.</p>
<p><strong>{data['nodes_reachable']} of {data['nodes_sampled']}</strong>
sampled nodes reachable; {data['distinct_posts']} distinct posts seen
in the sample. Generated at Unix time {data['generated_at']}.</p>
<p><em>This is a sample of operator-configured peers, not a census of
the network. Copy counts are what reachable sampled nodes claim to
hold; a lying or Sybil peer can inflate them. Unreachable nodes are
counted above, not hidden.</em></p>
<h2>Sampled nodes</h2>
<table>
<tr><th>Node</th><th>State</th><th>Posts claimed</th></tr>
{node_rows}
</table>
<h2>Copies per post (least-copied first)</h2>
{truncated_note}
<table>
<tr><th>Post CID</th><th>Copies in sample</th></tr>
{post_rows}
</table>
</body>
</html>
"""
