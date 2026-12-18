# Reliable time: hybrid (local rule + signed receipts)

`created_at` is author-asserted. Nothing in a post proves when it
was written, yet that claim controlled two local decisions on every
node: the order posts are listed in, and whether a post is old
enough for age pruning (adversarial-review open question 4). An
author could therefore:

- **future-date** a post (within the sanity skew verification
  allows) to pin it above posts a node actually received earlier;
- **backdate** a post so an age-pruning node dropped it the day it
  arrived, however new it was to that node;
- **future-date** a post to evade age pruning long past any honest
  retention window.

This document describes the hybrid answer frozen into spec v1
(maintainer decision 2026-12-15): the local rule below is the v1
rule, and signed time receipts are an optional reinforcement. It
is **local policy, not consensus**: each node orders and prunes by
what it observed itself, no node's clock binds any other node, and
nothing here creates trusted or agreed time.

## The mechanism

The only clock a node can trust is its own observation. When a post
is first successfully stored, the store records that moment —
`first_seen`, node-observed receipt time — in `first_seen.json`
(`cypherstack-first-seen/1`) in the data directory, beside
`denylist.json`, written atomically (temporary file + rename) under
the store's lock. The record is never refreshed: re-putting a post
or receiving it again over gossip is not a new first sighting. It
survives restarts, and an entry is removed when its post is denied,
pruned, or otherwise removed — if the post ever returns, that is a
fresh first sighting.

Two decisions use it (`cypherstack/timekeeping.py`):

- **Ordering** uses *effective time*, `min(created_at, first_seen)`.
  A future-dated post cannot order above posts this node received
  before it arrived. An honest old post keeps its claimed date, so
  importing an archive or a back-catalogue does not collapse every
  post to "today". Ties break by CID, so the order is stable and
  total. `ContentStore.all()`, author listings, publication pages
  built from them, and `VolunteerNode.list_posts()` all order this
  way, and search-result score ties break by the same effective
  time (closed 2026-12-16: `ContentStore.search()` and
  `VolunteerNode.search_encrypted()` pass the store's record, the
  reader passes its own — see `docs/SEARCH.md`).
- **Pruning age** is measured from `first_seen` alone, never from
  `created_at`. A backdated post received today is not age-pruned
  today; it becomes eligible after this node has actually held it
  for `max_age_seconds`. A future-dated post cannot evade age
  pruning past `first_seen + max_age_seconds`. The count/byte caps
  sacrifice posts oldest-first by effective time, the same clock
  the feed orders by. `select_for_prune` takes the record as an
  optional mapping; direct callers without one fall back to the
  claimed date, the pre-policy behaviour.

Posts already on disk with no record — a store from before this
policy, an archive restore, a hand copy — are stamped with load
time at startup and the stamp is persisted, so it does not slide
forward at every restart. That is conservative: nothing becomes
prune-eligible early. A `first_seen.json` that exists but cannot be
parsed resets the same way instead of bricking the node. That
deliberately differs from `denylist.json`, which fails closed:
forgetting a deletion would resurrect a post the operator removed
on purpose, while forgetting a receipt time only delays age
pruning and orders by arrival. Malformed individual entries are
dropped (and re-stamped at load) without discarding the rest.

Receipt changes between compactions are appended to
`first_seen.journal` beside `first_seen.json` (one bounded line per
change, replayed in order at startup, idempotent over a record that
already contains it), so accepting a post no longer rewrites the
whole record — ingest stays linear in the number of posts held
instead of quadratic. The record and the journal are both read
under declared size caps, and a file too large, too deeply nested,
or otherwise unparseable resets the same safe way as above rather
than bricking the start. The same bounded-read rule covers the
other files a node or the app loads from its own folder (posts,
denylist, settings, launcher state): a giant or hostile file
planted there is refused or skipped, never loaded whole.

`/info` reports a `timekeeping` note: the policy in one string,
plus how many held posts carry a receipt record. Per-post receipt
times are not advertised — when this node first saw a post is this
node's business, like which CIDs it deleted. For the same reason
the `/posts` CID listing and the single-post JSON are unchanged:
they carry the signed post exactly as authored, and receipt
metadata does not belong inside it.

## What this fixes

- Future-dating no longer pins a post above earlier arrivals on
  any node that received those arrivals first.
- Backdating no longer gets a post age-pruned on arrival; a node
  keeps what it just accepted for the retention window it chose.
- Future-dating no longer evades age pruning; retention is bounded
  by receipt plus the operator's `max_age_seconds`.
- Anti-spam windows already keyed on receipt time; ordering and
  pruning now use the same trustworthy local clock instead of the
  author's claim.

## Honest limits

- **Local observation only.** Different nodes saw the same post at
  different times, so they order it differently and age-prune it on
  different days. There is no consensus time and this does not
  create one.
- **The claimed date is still displayed.** Readers see
  `created_at` as the author asserted it; the policy only stops the
  claim from pinning order or gaming local retention. A post can
  still *say* it is from next week.
- **The first node to see a post bounds nothing for others.** Each
  node's bound is its own receipt. A post withheld and released
  later is "new" to every node that had not seen it, whatever its
  claim — and a post gossiped slowly ages at different rates on
  different nodes.
- **Archive restore and hand-copying reset `first_seen`** to the
  restore/load time (conservative for pruning, lossy for ordering history).
  Receipt history does not travel with an archive.
- **The reader side keeps its own record** (implemented
  2026-12-16, closing the recorded follow-up): the Python `Feed`
  class records reader-observed receipt on first ingest and orders
  `entries()` by effective time, and the TypeScript frontend keeps
  the same record in localStorage (`frontend/src/lib/timekeeping.ts`,
  `cypherstack.first_seen`, at most 1,000 sightings, oldest dropped
  first; corrupt records reset empty instead of breaking the
  reader), ordering the feed and the offline cache's eviction by
  effective time, and search-result tie-breaking uses the same
  record on both sides (closed 2026-12-16, the last claim-ordered
  surface: a future-dated post or envelope no longer wins an
  equal-score search tie over earlier arrivals on the node or in
  the reader; a post missing from the record — including one
  dropped from the reader's bounded record — still ties on its
  claim until seen again). It is the same local policy: two
  readers who first saw a post on different days order it
  differently, clearing site data resets the record (posts
  re-stamp at next sighting), and the record is never sent
  anywhere.
- **Encrypted envelopes joined the rule 2026-12-16** (closing the
  recorded gap): an envelope's first receipt is recorded in the
  same `first_seen.json`, never refreshed, removed on deletion,
  and pre-existing envelopes are stamped at load; author listings
  order by effective time, and the publication page and RSS/Atom
  feeds order posts and envelopes by effective time too (the
  renderer previously re-sorted by the claim, quietly undoing the
  node's order). Since 2026-12-16 the record also ages envelopes:
  the unified pruning policy (see `docs/STORAGE_PRUNING.md`)
  age-prunes posts and envelopes alike from `first_seen`, so a
  backdated envelope is not dropped on arrival and a future-dated
  one cannot evade expiry. **Tip profiles remain uncovered by design:**
  their newer-wins rule compares the signed `updated_at`, which is
  protocol semantics every node must agree on — a local receipt
  clock there would make nodes disagree about which profile is
  current. A far-future `updated_at` is bounded by the sanity
  window verification enforces.
- **The node's wall clock can be wrong.** Receipt time is only as
  good as the operator's clock; a clock set far in the future makes
  everything look old. Nothing here is trusted time.
- **Signed time receipts are the optional reinforcement** (spec v1
  freeze): a witness signs that a CID existed by an observed time
  (`cs1-time-<sha256>`); a node may tighten its effective-time
  bound with the median of distinct witnesses' receipts. Receipts
  never replace the local bound and are never required; a witness
  can lie, and the median only bounds one liar. A transparency
  log remains a post-v1 option (see `docs/SPEC.md` §9).

## Tests

`tests/test_reliable_time.py` (23 tests) pins the mechanism with
injected receipt times (no sleeps): future-dated posts order by
receipt, honest old posts keep their dates, ties break stably by
CID across restarts, backdated posts are not age-pruned on receipt
day but are after `max_age` from receipt, future-dated posts are
pruned at receipt + `max_age`, the record persists and is never
refreshed by re-put, pre-existing posts get load-time stamps that
do not slide, a corrupt record resets conservatively instead of
bricking the node, denied/pruned records are removed, and `/info`
shows the policy and a count without per-post times. The reader
tests pin the same ordering on the `Feed` class and drive
`scripts/timekeeping_check.py`, which compiles the real TypeScript
module and runs `scripts/timekeeping_harness.mjs` in Node (future
claim cannot pin, sightings never refreshed, cap, corrupt and
failing storage). The envelope tests pin receipt ordering in
author listings across restarts, record removal on deletion and
re-stamping on return, load-time stamps for pre-existing
envelopes, and effective-time ordering on the publication page
and in both feeds (with claim-order fallback when no record is
passed and malformed entries ignored). The search tests
(`tests/test_search.py`, 34 tests) pin the same rule for
equal-score ties — plain and encrypted, future-dated loses with a
record and wins without one, missing/malformed entries fall back
to the claim, and the store/node search paths use the recorded
receipt — and `scripts/search_check.py` proves the TypeScript
reader flips the same tie the same way.
