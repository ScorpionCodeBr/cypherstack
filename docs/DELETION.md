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
of content IDs:

- **`denied`** — content IDs the operator deleted from this node,
  for any reason: post CIDs (`cs1-…`), encrypted-envelope CIDs
  (`cs1-enc-…`), and tip-profile TIDs (`cs1-tip-…`). The store
  refuses denied posts at the door (`ContentStore.put`), the node
  refuses denied envelopes and tip profiles at its own doors, HTTP
  gossip does not even download a denied post or envelope,
  WebSocket gossip offers are refused on arrival, direct
  publication is refused, and the refusal survives restarts.
  Denying an ID the node does not hold yet is allowed: it
  pre-blocks content the operator must not store. Deletion is per
  content ID: a different envelope or tip profile from the same
  author is different content and may still be stored — deleting
  one tip profile does not block the author's next one, and an
  older profile a peer still holds as current can return after
  the newer one is deleted here.
- **`pruned`** — CIDs the pruning policy removed to bound disk use:
  post CIDs and encrypted-envelope CIDs (one unified pruning
  budget, see `docs/STORAGE_PRUNING.md`); tip profiles are never
  pruned, so a TID here is corrupt and the record fails closed.
  Also refused at the door — HTTP gossip does not even download a
  pruned post or envelope, WebSocket offers and direct publication
  are refused — so pruning bounds disk instead of oscillating.
  This memory is weaker than a denial by design: an explicit
  operator action lifts it (`forget_pruned` for either kind, or
  restoring a community archive — that is how an
  archive volunteer un-prunes).

The record is written atomically (temporary file + rename) and
*before* any file is unlinked, so a crash in between cannot
resurrect anything: at startup the record loads first, and a
denied/pruned post or envelope file still on disk (crash, restored
backup, hand copy-back) is unlinked, not merely skipped — skipping
would leave the deleted body readable on disk forever. Restoring
such content requires lifting the denial first (`--undelete-cid`)
or the pruned memory (`forget_pruned`), then gossip or
republication brings it back.

A `denylist.json` that exists but cannot be parsed **fails closed**:
the node refuses to start rather than silently forget deletions.
The operator fixes or removes the file by hand.

## Operator interface

Deletion is an operator action on the machine, never a network
command. There is deliberately **no HTTP delete endpoint** — an
unauthenticated one would let anyone delete from your node.

```bash
# Delete content from this node and refuse it from now on
# (repeatable; applied before serving or gossiping). The ID may be
# a post CID, an encrypted-envelope CID, or a tip-profile TID:
.venv/bin/python scripts/run_node.py --data ./data \
    --delete-cid cs1-<64 hex> \
    --delete-cid cs1-enc-<64 hex> \
    --delete-cid cs1-tip-<64 hex>

# Lift a previous deletion; the next gossip round may fetch it again:
.venv/bin/python scripts/run_node.py --data ./data \
    --undelete-cid cs1-<64 hex>
```

In code: `VolunteerNode.delete_content(content_id)` /
`undelete_content(content_id)` (`delete_post` / `undelete_post`
remain as post-named aliases), backed by `ContentStore.deny` /
`undeny` / `forget_pruned`.

/info` reports `denied_posts`, `denied_encrypted`, `denied_tips`,
`pruned_posts`, and `pruned_encrypted` as **counts only**. Which IDs an operator
deleted is their business — possibly a legal matter — and is never
advertised to peers or readers. The doors do not leak it either:
`POST /post`, `POST /encrypted-post`, and `POST /tips` answer a
valid-but-refused submission exactly like a stored one (accepted
at the door, silently dropped), and the WebSocket gossip
acknowledgement counts valid posts accepted, not only newly
stored ones — otherwise anyone holding the content could
enumerate, node by node, who deleted it. Deletion also holds
under concurrency: a `deny` that lands while a large post or
envelope is still being verified wins, and it is never stored or
served.

## Honest limits

- **Local only.** Every other node keeps its copy. There is still no
  network-wide delete, and this mechanism does not create one.
- **The denylist is not gossiped.** Peers keep offering a deleted
  post over WebSocket gossip and are refused at the door each round;
  advertising the list would leak what the operator deleted, so the
  small bandwidth cost is accepted on purpose.
- **Author-signed retract exists** (spec v1 freeze, maintainer
  decision 2026-12-15): the author signs a tombstone for exactly
  one of their post CIDs (`cs1-ret-<sha256>`); a verifying node
  stops serving the post, refuses re-admission, and propagates the
  tombstone over gossip — HTTP (`GET /retracts`,
  `GET /retract/<cid>`, `POST /retract`) and, since 2026-12-15,
  WebSocket gossip (retracted-CID summaries in `hello`/`have`,
  each side sends the tombstones the peer lacks, a newly stored
  tombstone pushes live to subscribers, older peers without the
  summaries are sent none; see `docs/WEBSOCKET_GOSSIP.md`).
  Since 2026-12-16 (post-v1.0 hardening) the named CID may also be
  an encrypted-envelope CID (`cs1-enc-…`), closing the recorded
  "encrypted envelopes are not covered" limit: same version 1,
  same RID and signature construction, no other format change.
  A node that verifies an envelope tombstone removes the held
  envelope (memory and file), records the denial, refuses
  re-admission even after an operator undelete or a copy-back
  plus restart, and gossips the tombstone over the same HTTP and
  WebSocket paths. Tip-profile TIDs (`cs1-tip-…`) remain not
  retract-able by tombstone — a profile is replaced by a newer
  signed profile, and since 2026-12-16 an empty profile retracts
  every address at once (see `docs/TIPS.md`).
  A tombstone for a post or envelope this node never held is
  stored and gossiped anyway, so the content is refused if it
  arrives later — but only when the tombstone's author matches
  the content's author, so a stranger's pre-tombstone cannot
  block the real author's post or envelope.
  The local denylist does not suppress a tombstone: it is the
  author's signed public statement, not the deleted content,
  `GET /retracts` already lists every retracted CID, and
  accepting a tombstone for held content denies that CID here —
  suppressing denied CIDs would stop nearly every tombstone
  from propagating, while locally deleted content with no
  tombstone still advertises nothing, so no local deletion
  leaks. Limits: copies already downloaded are not
  erased, nodes may refuse tombstones, and whoever holds the
  author key can sign one. There is no retract-everything message.
  The envelope form is a backward-compatible extension, so an
  older node rejects an envelope tombstone as invalid and keeps
  serving the envelope — the retract only spreads as nodes
  upgrade. Retracting an envelope does not unshare a key already
  sold or shared: ciphertext copies held elsewhere remain
  decryptable by whoever holds the key. A node stores one
  tombstone per CID, so a stranger's pre-tombstone for unseen
  content occupies that slot until the node holds the content;
  the author's own tombstone then replaces it and removes the
  content, but gossip summaries name CIDs only, so the author's
  replacement does not automatically re-spread to nodes holding
  the stranger's version.
  The reader implements it too (`frontend/src/lib/retract.ts`,
  byte-identical to `cypherstack/retract.py`, proved by
  `scripts/retract_check.py`): your own posts and locked
  envelopes carry a two-step retract control that signs locally
  and publishes to the node, and on load content a node still
  serves is hidden — and purged from its offline cache — only
  when the fetched tombstone verifies and is signed by that
  content's own author key. The `GET /retracts` listing alone
  hides nothing, a stranger's tombstone hides nothing, and a
  failed listing is unknown coverage, not proof nothing was
  retracted. Since 2026-12-16
  (post-v1.0 hardening) the reader also remembers tombstones it
  has verified (`cypherstack.retracts.cache`, newest 1,000 /
  ~512 KiB, exact six-field shape) and re-verifies them against
  each post on later loads, so an unreachable node, a failed
  listing, or an older node still serving the post cannot
  resurrect it in this browser, and the offline fallback filters
  cached posts through them too; a forged or stranger-signed
  cached entry hides nothing, because the cache stores shape only
  and verification always runs against the post. The memory is
  per-browser and bounded — clearing site data forgets it, and an
  evicted tombstone can let its post reappear if a node still
  serves it and no listing answers (see
  `docs/MOBILE_AND_OFFLINE.md`). Remembered tombstones cover
  envelope CIDs too, and the offline fallback filters cached
  envelopes through them.
  A Python author publishes one to a remote node with
  `publish_retract_statement()` in `cypherstack/node.py` — the
  counterpart of the remote publish helpers for posts, encrypted
  envelopes, tip profiles and revocation statements, with the same
  transport rules (verified TLS for `https://`, a `.onion` node
  needs a Tor proxy or the publish fails closed). Like the other
  helpers it claims success only after reading the tombstone back
  (`GET /retract/<cid>`), and so does the reader's
  `publishRetract`: the door's `200` alone cannot be trusted,
  because a node holding a stranger's pre-tombstone for content
  it has never seen answers the author's own tombstone "present"
  while still holding only the stranger's — which retracts
  nothing, and the post can still arrive and be served there.
  The read-back is the whole verdict, whatever the POST answered:
  True only when the submitted statement verifies and the node
  serves a verified tombstone for the same CID signed by the
  same author (any author-signed tombstone for the CID confirms,
  not only the exact RID, since every attempt signs a fresh
  statement and an earlier attempt that landed before its answer
  was lost has already retracted the content there). A forged
  submission, a stranger's tombstone served back, a lying node
  answering `200` while holding nothing, and an unreachable node
  all report failure, and the reader remembers its own tombstone
  — and hides the post — only on that confirmation. Confirmation
  proves only that this node served an author-signed tombstone
  back then, never that the retract reached any other node; a
  node whose slot a stranger's pre-tombstone occupies still does
  not hold the author's tombstone until it holds the content, so
  the author should publish to another node (the one-per-CID
  limit above).
- **Revocation statements are deliberately not deletable.** The
  record refuses `cs1-rev-…` IDs: hiding a revocation would let a
  stolen key look active on this node. An operator who must not
  serve one at all should not run a node for that author key.
- **A reader's offline cache is the reader's.** Deleting from a node
  does not reach copies readers already downloaded.

## Tests

`tests/test_deletion.py` (18 tests) pins the review's probe and its
variants: prune/delete then gossip (in-process, HTTP, and WebSocket)
does not resurrect; pre-emptive denial blocks content never held;
deletion and pruned memory survive restart; a denied file copied
back by hand is unlinked, not loaded; a corrupt record fails
closed; archive restore lifts pruned memory but never a denial;
`/info` shows counts without IDs; the search index forgets deleted
posts; deleted envelopes and tip profiles do not resurrect via
gossip, direct publication, or restart, and their HTTP doors do
not leak the deletion. `tests/test_websocket_retract.py`
(7 tests) pins tombstone carriage over WebSocket gossip:
two-node sync in both directions (the receiver stops serving
and refuses re-admission), live push to a subscriber, replay
without re-push, malformed summaries dropped, forged and
stranger-signed tombstones refused at the door, an older peer
without summaries sent none, a tombstone for a locally deleted
post still replicating, and the summary-read and session-send
caps. `tests/test_retract.py` (5 tests) pins the reader half:
the TypeScript mirror agrees with Python (same RID and signature
for post and envelope tombstones, tampering and tip-profile TIDs
rejected, only the author retracts), the reader's HTTP flow
accepts the author's tombstone while refusing a stranger's, and
the Python remote publish helper stores and replays the author's
tombstone while reporting False for a stranger's, a forged one,
an unreachable node, and a `.onion` node without a Tor proxy.
`tests/test_publish_helpers.py` pins the read-back confirmation:
a stranger's pre-tombstone occupying the slot reports False (and
the post still arrives and is served) until the node holds the
content and the author's tombstone replaces it, a fresh-signed
retry confirms against the already-held author tombstone, and a
lying node (200 with nothing, a stranger's, or a tampered
tombstone served back) confirms nothing while a refused POST
with the author's tombstone served back confirms.
`tests/test_retract_envelope.py` (8 tests) pins the envelope
half on the node: create/verify and tip-TID rejection, held
envelope removed (memory, file, denial) with re-admission
refused after undelete, stranger tombstone refused for a held
envelope, unseen author tombstone refusing the envelope without
consuming quota, stranger pre-tombstone not blocking the author's
envelope (and being replaced once the author's tombstone lands
on a holder), copy-back plus restart not resurrecting it, and
propagation over HTTP and WebSocket gossip with no retract
oracle at the envelope door.
