# Local Deletion That Sticks

This document describes the local-deletion mechanism implemented after
the adversarial review of 2026-12-09 (finding C2: "deletion and
pruning are undone by gossip — a deleted post resurrects within one
round"). Before this change, an operator who deleted a post from
their disk — including under a legal order in their jurisdiction —
got it back on the next gossip round, and a pruning node
re-downloaded everything it had pruned. Both promises in
`docs/JURISDICTION.md` and `docs/STORAGE_PRUNING.md` were therefore
false on a connected node. They are true now, locally.

## The mechanism

Each node's data directory holds `denylist.json`
(`cypherstack-denylist/1`), a persistent local record with two sets
of post CIDs:

- **`denied`** — CIDs the operator deleted from this node, for any
  reason. The store refuses them at the door (`ContentStore.put`),
  HTTP gossip does not even download them, WebSocket gossip offers
  are refused on arrival, direct publication is refused, and the
  refusal survives restarts. Denying a CID the node does not hold
  yet is allowed: it pre-blocks a post the operator must not store.
- **`pruned`** — CIDs the pruning policy removed to bound disk use.
  Also refused at the door, so pruning bounds disk instead of
  oscillating. This memory is weaker than a denial by design: an
  explicit operator action lifts it (`forget_pruned`, or restoring
  a community archive — that is how an archive volunteer un-prunes).

The record is written atomically (temporary file + rename) and
*before* the post file is unlinked, so a crash in between cannot
resurrect anything: at startup the record loads first, and a
denied/pruned post file still on disk (crash, restored backup,
hand copy-back) is unlinked, not merely skipped — skipping would
leave the deleted body readable on disk forever. Restoring such a
post requires lifting the denial first (`--undelete-cid`), then
gossip or republication brings it back.

A `denylist.json` that exists but cannot be parsed **fails closed**:
the node refuses to start rather than silently forget deletions.
The operator fixes or removes the file by hand.

## Operator interface

Deletion is an operator action on the machine, never a network
command. There is deliberately **no HTTP delete endpoint** — an
unauthenticated one would let anyone delete from your node.

```bash
# Delete a post from this node and refuse it from now on
# (repeatable; applied before serving or gossiping):
.venv/bin/python scripts/run_node.py --data ./data \
    --delete-cid cs1-<64 hex>

# Lift a previous deletion; the next gossip round may fetch it again:
.venv/bin/python scripts/run_node.py --data ./data \
    --undelete-cid cs1-<64 hex>
```

In code: `VolunteerNode.delete_post(cid)` / `undelete_post(cid)`,
backed by `ContentStore.deny` / `undeny` / `forget_pruned`.

`/info` reports `denied_posts` and `pruned_posts` as **counts only**.
Which CIDs an operator deleted is their business — possibly a legal
matter — and is never advertised to peers or readers. The doors do
not leak it either: `POST /post` answers a valid-but-refused post
exactly like a stored one (accepted at the door, silently dropped),
and the WebSocket gossip acknowledgement counts valid posts
accepted, not only newly stored ones — otherwise anyone holding a
post could enumerate, node by node, who deleted it. Deletion also
holds under concurrency: a `deny` that lands while a large post is
still being verified wins, and the post is never stored or served.

## Honest limits

- **Local only.** Every other node keeps its copy. There is still no
  network-wide delete, and this mechanism does not create one.
- **The denylist is not gossiped.** Peers keep offering a deleted
  post over WebSocket gossip and are refused at the door each round;
  advertising the list would leak what the operator deleted, so the
  small bandwidth cost is accepted on purpose.
- **No author-signed retract yet.** The review also asks for an
  author-initiated delete/retract message type. That is a protocol
  change (what must nodes honour, what stops a stolen key from
  retracting everything?) and is not decided here; it belongs with
  key revocation/rotation before any protocol freeze.
- **Encrypted posts and tip profiles are not covered.** The record
  holds post CIDs (`cs1-…`); envelopes (`cs1-enc-…`) and tip
  profiles still have no local-deletion path. Recorded as a gap, not
  papered over.
- **A reader's offline cache is the reader's.** Deleting from a node
  does not reach copies readers already downloaded.

## Tests

`tests/test_deletion.py` (14 tests) pins the review's probe and its
variants: prune/delete then gossip (in-process, HTTP, and WebSocket)
does not resurrect; pre-emptive denial blocks a post never held;
deletion and pruned memory survive restart; a denied file copied
back by hand is not loaded; a corrupt record fails closed; archive
restore lifts pruned memory but never a denial; `/info` shows counts
without CIDs; the search index forgets deleted posts.
