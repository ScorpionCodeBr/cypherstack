# Public network-status page

Implemented 2026-12-15 (v1.0 roadmap item): a public, volunteer-run
status page showing network health — sampled node count, reachable
vs. unreachable, and copies per post, per encrypted post, per
author retract tombstone, per key revocation/rotation statement,
and per author tip profile
— computed from public gossip, never from tracking readers.

## How it works

Every volunteer node already exposes public CID listings for gossip
sync: `GET /posts` for plain posts, `GET /encrypted` for encrypted
envelopes, `GET /retracts` for author retract tombstones (the
retracted post or envelope CIDs), `GET /revocations` for key
revocation/rotation statements (the public per-statement summaries:
author key, kind, seq, and statement RID), and `GET /tips` for
author tip profiles (the public per-profile summaries: author key,
`updated_at`, and profile TID). The status page polls
all five listings on each operator-configured peer and counts, per
post, per envelope, per tombstone, per statement, and per profile,
how many
reachable sampled nodes claim to hold it
(`cypherstack/status.py`), least-copied first in each section, so a
fragile envelope with a single copy is visible instead of invisible.
A tombstone held by one sampled node is as fragile as a single-copy
post: if that node dies, the retracted content can resurrect from peers
that never saw the tombstone, so tombstone copies are shown too. A
revocation statement held by one sampled node is fragile the same
way: if that node dies, a stolen or rotated key looks active again
to everyone who never saw the statement, so statement copies are
shown too — by public summary only, never a successor key,
commitment, or signature, none of which the summary carries. A
tip profile held by one sampled node is fragile the same way: if
that node dies, the author's published support addresses vanish
from the sampled network even though their posts survive, so
profile copies are shown too — by public summary only, never a
payment address, label, or signature, none of which the summary
carries. Profiles are counted by the whole summary (TID, author,
`updated_at`), so a node holding an older version of an author's
profile does not count as a copy of the newer one.
Encrypted posts are counted by envelope CID only: the listing carries
no ciphertext, title, or key, and none is fetched or shown. Nothing
else is fetched: no post bodies, no reader data — readers never
touch this path at all.

The encrypted, retract, revocation, and tip listings are fetched
best-effort after the posts listing: if one fails (an older peer
without the route, a timeout, malformed JSON), that node's coverage
of that kind is reported as *unknown* — shown as — in the node table
and `null` in the JSON — never as zero, and the node still counts as
reachable for its posts. An older peer's `GET /revocations` listing
names author keys but carries no per-statement summaries; that is
unknown revocation coverage, not zero statements. The same holds
for an older peer's `GET /tips` listing, which names author keys
but carries no per-profile summaries: unknown tip coverage, not
zero profiles. A node that
answers with an empty listing of a kind is a known zero, which is a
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
at most 100 sampled peers, each listing (posts, encrypted,
retracts, revocations, and tips alike) read with the same 1 MiB
byte cap
as gossip, at most 10,000 entries counted per peer per listing
(truncation is reported on the page, separately for each listing),
duplicate peers sampled once, duplicate entries from one node
counted once, a 5-second timeout per listing from a node (10
seconds from the script), and a malformed posts listing counted as
unreachable rather than trusted or crashing the page. A malformed
or missing encrypted, retract, revocation, or tip listing only
makes
that node's coverage of that kind unknown (see above); it never
marks the node unreachable and never invents a zero. Retract
entries are validated as plain post or encrypted-envelope CIDs,
because a tombstone names one of those (never a tip-profile TID). Revocation summary entries survive only with a
canonical author key, a known kind (`commit`/`revoke`), an in-range
integer seq, and a well-formed RID; any other field an entry
carries is dropped, so nothing beyond the public summary is counted
or shown. A claimed summary whose fields do not belong together
(the RID is a hash over the statement) counts as its own claimed
statement and never inflates the real one's copy count. Tip
summary entries survive only with a canonical author key, a
well-formed TID, and a sane integer `updated_at` (the same
validation WebSocket gossip applies to tip summaries); any other
field an entry carries — smuggled payment addresses, labels, a
signature — is dropped, so nothing beyond the public summary is
counted or shown. A claimed tip summary whose fields do not
belong together (the TID is a hash over the profile) counts as
its own claimed profile and never inflates the real one's copy
count. `ws://` /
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
- **Unknown encrypted, retract, revocation, or tip coverage is
  not zero.** Copy counts for envelopes, tombstones, statements,
  and profiles
  cover only sampled nodes whose listing of that kind was actually
  read; a node shown as — may hold items the sample could not see,
  so a true sampled copy count can only be higher than shown, never
  lower, when unknowns are present. In particular, a tombstone,
  revocation, or tip profile shown with one copy may already be
  safer than it looks
  — or exactly that fragile; the page cannot tell, and says so.
- The page proves nothing about adoption, readers, or real-world
  scale. It is a health view from one volunteer's vantage point.
