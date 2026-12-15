# Public network-status page

Implemented 2026-12-15 (v1.0 roadmap item): a public, volunteer-run
status page showing network health — sampled node count, reachable
vs. unreachable, and copies per post — computed from public gossip,
never from tracking readers.

## How it works

Every volunteer node already exposes a public CID listing for gossip
sync: `GET /posts`. The status page polls that listing on each
operator-configured peer and counts, per post, how many reachable
sampled nodes claim to hold it (`cypherstack/status.py`). Nothing
else is fetched: no post bodies, no reader data — readers never
touch this path at all.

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
at most 100 sampled peers, each listing read with the same 1 MiB
byte cap as gossip, at most 10,000 CIDs counted per peer (truncation
is reported on the page), duplicate peers sampled once, duplicate
CIDs from one node counted once, a 5-second timeout per peer from a
node (10 seconds from the script), and malformed listings counted as
unreachable rather than trusted or crashing the page. `ws://` /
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
- The page proves nothing about adoption, readers, or real-world
  scale. It is a health view from one volunteer's vantage point.
