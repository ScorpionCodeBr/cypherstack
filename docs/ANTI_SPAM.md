# Anti-spam: local admission policy

Identities are free and publishing is free, so spam is not a
hypothetical: one person with many fresh keys could fill every
volunteer's disk, and gossip would faithfully amplify the flood
(adversarial review finding C1). This document describes what a node
does about that today, and — just as important — what it does not do.

## What exists

All of this is **local policy**: each operator's node decides what it
stores. Nothing here is protocol consensus, and no node's refusal
removes a post from any other node. There is no global takedown.

Bounds that were already in place (internal adversarial review
2026-12-15, F1/F2/F3/F7):

- **Direct-ingress rate limit**: 120 posts/tips/envelopes per minute
  over HTTP, global across all authors (the node keeps no reader
  addresses to key on, by design).
- **Size caps**: per-post and per-envelope document limits, plus a
  2 MiB wire cap on each request/response body.
- **Sync caps**: at most 1000 items fetched per category per gossip
  round, 1000 posts per WebSocket session, bounded listings, bounded
  subscriber queues, at most 100 peers.

Added 2026-12-15, the per-author half (`cypherstack/antispam.py`):

- **Per-author quota**: one author key may newly store at most
  **20 posts per sliding hour** and **50 per sliding day** on this
  node. Plain posts and encrypted envelopes share the quota, so
  sealing spam in an envelope does not bypass it. Every ingress path
  counts the same way: direct HTTP publication, HTTP gossip pulls,
  WebSocket gossip (client and server side), and local `push_to`.
- **New-author budget**: at most **100 brand-new author keys** may
  start publishing on this node per sliding day. "New" means the node
  holds no post or envelope by that key and has not admitted them
  within the day window. This bounds how fast fresh Sybil identities
  can each claim a full per-author quota. Authors with stored content
  are re-seeded as known at startup, so a restart does not charge
  established authors against the budget. The windows themselves
  persist in `admission.json` in the data directory (receipt times
  and author keys only, never reader data), so a restart does not
  reset any count.
- **Exempt authors**: keys the operator trusts are always admitted
  and never counted. Authors pinned against pruning (`--pin-author`)
  are exempt automatically.

Quota is consumed only by a post or envelope that is actually newly
stored. An invalid item, an already-present item, and a post or
envelope this node refuses because the operator deleted or pruned
it consume nothing, and a refused new author does not consume new-author budget
(retrying after the window slides can still succeed).

Windows are keyed on **node-observed receipt time** — when this node
first stored the post — never on the author-asserted `created_at`.
Backdating or future-dating a post cannot evade the quota.

Refusals are silent at the door, like local deletion: `POST /post`
and `POST /encrypted-post` answer an over-quota submission with
exactly the stored response, and the WebSocket gossip acknowledgement
counts it as accepted, so nobody can probe whose quota is full node
by node. Local callers can distinguish (`publish_status` returns
`"quota"`), and `/info` reports the policy numbers plus an aggregate
`quota_refused` count — never which authors were refused.

The silent door cuts both ways: its response cannot tell the author
"you are published" either. So no first-party publish path trusts
the POST answer in either direction, for any kind — the frontend
reader (`publish`, `publishEncrypted`, `publishTips`,
`publishRevocation`, `publishRetract` in `frontend/src/lib/api.ts`)
and the Python helpers (`publish_post()`,
`publish_encrypted_post()`, `publish_tips()`,
`publish_revocation_statement()`, `publish_retract_statement()`
in `cypherstack/node.py`) all claim success only after reading
the exact signed document back from the node (verified, same
content ID and signature; for a retract, a verified tombstone
for the same CID signed by the same author). An over-quota,
operator-denied, pruned or superseded submission therefore
reports failure, and the author keeps their copy and can try
another node, instead of believing a post, envelope, tip profile
or tip retraction is live when the node silently dropped it.
The read-back runs whatever the POST answered, because the
opposite failure is just as real: a POST whose answer was lost
(timeout, connection drop after the node stored it) may still
have landed, and an older or stricter node may answer non-`200`
while already holding the exact document — an older node answers
an exact revocation replay `400` even though it holds and serves
that statement. Reporting "not published" then is a false
negative: for a tip-profile retraction it tells the author their
old, possibly compromised addresses are still served when the
node already serves the retraction, and for an encrypted post it
sends the author back to republish the draft into a fresh
envelope and key. The read-back is the whole verdict: a forged,
superseded or silently dropped document confirms nothing, and a
lying node answering `200` while holding nothing confirms
nothing either (the retract door makes that concrete: a node
holding a stranger's pre-tombstone for content it has never seen
answers the author's own tombstone `200`, "present", while
holding only the stranger's, which retracts nothing).
Confirmation proves only that this one node served the document
back at that moment, never that it reached any other node or
will keep serving it. Pinned by `tests/test_publish_helpers.py`
and, for the frontend paths, `scripts/publish_check.py` +
`scripts/publish_harness.mjs` (35 assertions against a fake
fetch, including the read-path forgery refusals).

### Restoring your own work is not ingress (desktop app only)

The silent quota door once ate restores: measured on the exact
0.2.1 pre-release artifact, sixty old posts by one author imported
through `POST /post` all answered "stored" while the embedded node
kept twenty (the per-author hour quota, keyed on receipt time), and
two hundred posts met the 120-a-minute ingress limit with eighty
429s. The rest lived only in the browser's bounded cache and never
synced — exactly the migration the work-file backup exists for.

The installed app therefore has a local restore door,
`POST /app/import-item`, on the same guarded control surface as its
network switch: loopback Host, own Origin, and the app header
required, strict JSON, per-document size cap. It calls the embedded
node in process with archive-restore semantics — every signature
verified item by item, the anti-spam quota and ingress limit neither
applied nor charged, pruned memory lifted, operator denials and the
author's own tombstone never lifted — and answers the truth the
public door must not: `{"status": "new" | "present" | "refused"}`,
400 for an invalid document, 413 for one too large. No route is
added to any node's public surface: a volunteer node is unchanged,
quota, anti-oracle answer, and ingress limit intact, and importing
into some other node still goes through its public door, where the
reader counts read-back confirmations and says plainly how many of
how many that node kept. Honest limits: restored items are not
pushed to peers live over WebSocket; they leave on later sync rounds,
at most 50 posts per round, and with the network off they stay on
this machine. Pinned by `tests/test_local_import.py`.

## What this does not solve

- **Sybil identities are bounded, not eliminated.** An attacker who
  stays under the new-author budget still receives a full per-author
  quota per key, every day: with the defaults, up to 100 new keys a
  day at up to 50 posts each. The budget slows a flood from
  "unbounded, instantly" to a rate a volunteer can see and react to;
  it does not make spam impossible.
- **The protocol floor is the v1 mechanism** (spec freeze,
  maintainer decision 2026-12-15): every node enforces at least
  20 posts/author/hour, 50/day and 100 new authors/day; operators
  may tighten, never loosen below the floor. Stronger mechanisms
  (proof-of-work, web-of-trust, stake) are post-v1 options
  (see `docs/SPEC.md` §9).
- **Other nodes may accept what this node refuses.** A quota-refused
  post still exists elsewhere, readers of other nodes still see it,
  and gossip will offer it to this node again next round. The
  re-download is bounded by the sync caps, not eliminated.
- **A corrupt state file resets the windows.** The ledger persists
  to `admission.json` in the data directory, rewritten atomically on
  every admission, so an ordinary restart keeps the per-author
  counts and the new-author budget — restarting in a loop buys no
  extra quota. If that file is corrupt or oversized the node starts
  with empty windows instead of refusing to start (forgetting quota
  is safe the way forgetting a receipt time is; forgetting a
  deletion would not be). The aggregate `quota_refused` count in
  `/info` is since-startup only and is not persisted.
- **Receipt time is this node's wall clock.** A wrong clock shifts
  the windows. Nothing here is trusted time, and `created_at` remains
  author-asserted everywhere else it is used.

## Operator tuning

Defaults are generous for a newsletter commons: a human publishing
20 posts an hour is already far outside newsletter behaviour, and
100 brand-new authors a day is a lot of growth for one volunteer
node. Tune with `scripts/run_node.py` flags:

```sh
python scripts/run_node.py \
    --max-posts-per-author-hour 20 \
    --max-posts-per-author-day 50 \
    --max-new-authors-per-day 100
```

For each flag, `-1` disables that cap entirely (your node accepts
whatever verifies, bounded only by the global ingress/sync caps) and
`0` admits nothing under that cap (for example,
`--max-new-authors-per-day 0` freezes the author set to keys already
known here, plus pinned authors). Values below `-1` are a startup
error.

Guidance:

- **Small community node**: lower the new-author budget (for example
  10/day) and pin the authors you actually serve with
  `--pin-author <hex>`; pinned authors are exempt from the quota and
  never pruned.
- **Archive node**: raise or disable the per-author caps (`-1`) if
  your disk budget allows it, and rely on pruning policy for the
  disk bound instead. Keep a new-author budget unless you mean to
  mirror the whole network.
- **Under an active flood**: drop `--max-new-authors-per-day` to `0`
  temporarily. Established and pinned authors keep publishing; fresh
  keys stop landing here until you raise it again.
- Whatever you choose, `/info` advertises the numbers, so authors
  and readers can see what this node will and will not store.
