# Public network-status page

Implemented 2026-12-15 (v1.0 roadmap item): a public, volunteer-run
status page showing network health — sampled node count, reachable
vs. unreachable, and copies per post and per encrypted post —
computed from public gossip, never from tracking readers.

## How it works

Every volunteer node already exposes public CID listings for gossip
sync: `GET /posts` for plain posts and `GET /encrypted` for encrypted
envelopes. The status page polls both listings on each
operator-configured peer and counts, per post and per envelope, how
many reachable sampled nodes claim to hold it
(`cypherstack/status.py`), least-copied first in each section, so a
fragile envelope with a single copy is visible instead of invisible.
Encrypted posts are counted by envelope CID only: the listing carries
no ciphertext, title, or key, and none is fetched or shown. Nothing
else is fetched: no post bodies, no reader data — readers never
touch this path at all.

The encrypted listing is fetched best-effort after the posts listing:
if it fails (an older peer without the route, a timeout, malformed
JSON), that node's encrypted coverage is reported as *unknown* —
shown as — in the node table and `null` in the JSON — never as zero,
and the node still counts as reachable for its posts. A node that
answers with an empty encrypted listing is a known zero, which is a
different statement from unknown.

Two ways to publish it:

- **From your node**: `GET /status` serves the HTML page and
  `GET /status.json` the machine-readable form, computed from your
  node's configured peers plus your own node. `/info` reports
  `"status_page": true`. The snapshot is cached for 60 seconds, so
  unauthenticated requests cannot turn your node into a polling
  amplifier against your peers; the peer list is always yours, never
  supplied by the requester.
- **As a static page**: `scripts/status_page.py --peer <url> ...`
  writes the same page (or `--json`) to a file or stdout, for a
  volunteer to regenerate on a schedule and host anywhere. Anyone
  can run their own; there is no official status page, by design.

The page itself is static HTML: no JavaScript, no external
resources, no analytics. Posts are listed least-copied first — the
fragile ones lead. Peer URLs and CIDs are escaped; a hostile peer
name cannot inject markup.

## Bounds

Polling is bounded so the status page cannot become a load tool:
at most 100 sampled peers, each listing (posts and encrypted alike)
read with the same 1 MiB byte cap as gossip, at most 10,000 CIDs
counted per peer per listing (truncation is reported on the page,
separately for each listing), duplicate peers sampled once,
duplicate CIDs from one node counted once, a 5-second timeout per
listing from a node (10 seconds from the script), and a malformed
posts listing counted as unreachable rather than trusted or crashing
the page. A malformed or missing encrypted listing only makes that
node's encrypted coverage unknown (see above); it never marks the
node unreachable and never invents a zero. `ws://` /
`wss://` peers are sampled over their `http://` / `https://`
equivalent; `.onion` peers go through the node's Tor proxy exactly
like gossip, and fail closed without one.

## Honest limits

- **A sample, not a census.** Only configured peers are counted.
  "Copies" means copies among reachable sampled nodes, never a
  network-wide total, and the page says so.
- **Listings are self-reported.** A lying peer can claim posts it
  does not hold; Sybil peers can inflate copy counts. Public gossip
  cannot prove more than what nodes claim, and the page does not
  pretend otherwise.
- **Unreachable is shown, not hidden.** A sample where half the
  nodes are down reads that way.
- **Unknown encrypted coverage is not zero.** Copy counts for
  envelopes cover only sampled nodes whose encrypted listing was
  actually read; a node shown as — may hold envelopes the sample
  could not see, so an envelope's true sampled copy count can only
  be higher than shown, never lower, when unknowns are present.
- The page proves nothing about adoption, readers, or real-world
  scale. It is a health view from one volunteer's vantage point.
