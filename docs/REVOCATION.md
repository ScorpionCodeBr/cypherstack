# Key revocation and rotation

An author identity is an Ed25519 key. Before this feature, a stolen
key meant permanent impersonation: the thief could publish as the
author forever, and the author had no signed way to say "that key is
no longer me" (internal adversarial review, finding C3). Key
revocation and rotation close that hole as far as it can be closed
without a central authority — which is not all the way, and the
limits below say exactly where it stops.

A revocation statement is a separate signed document, not a post: the
post format does not change, v1 posts verify exactly as before, and a
reader who never looks at revocation sees nothing different.

## The two statements

While the key is still safe, the author generates a successor key
offline, backs it up, and publishes a **pre-commitment** — only the
SHA-256 hash of the successor public key, so the successor itself
stays secret until it is needed:

```json
{
  "version": 1,
  "author": "<author public key, hex>",
  "kind": "commit",
  "seq": 1,
  "created_at": 1700000000,
  "successor_commit": "<sha256 of the successor's raw 32 key bytes, hex>",
  "rid": "cs1-rev-<sha256 of the canonical statement>",
  "signature": "<Ed25519 signature over the RID, hex>"
}
```

When the key is retired — lost, stolen, or simply rotated as hygiene —
the author publishes a **revoke** statement, optionally naming the
successor key:

```json
{
  "version": 1,
  "author": "<author public key, hex>",
  "kind": "revoke",
  "seq": 2,
  "created_at": 1700000000,
  "successor": "<successor public key, hex, or null>",
  "rid": "cs1-rev-<sha256 of the canonical statement>",
  "signature": "<Ed25519 signature over the RID, hex>"
}
```

Both mirror the post/tip trust model (`docs/SPEC.md` §2.1): signed
with the author's Ed25519 key, content-addressed (`cs1-rev-<sha256>`
of the canonical form — sorted keys, no whitespace, UTF-8), signature
over the content ID, verified at the node's door. A forged or altered
statement is dropped, never stored, never served, never rendered.

## Committed vs uncommitted

- A revoke naming a successor that matches an **earlier** `commit`
  statement from the same author (lower `seq`, hash matches) is a
  **committed rotation**. The successor was chosen while the key was
  safe, before anything went wrong. This is the strong form.
- A revoke with no matching earlier commitment is **uncommitted**:
  recorded, shown to readers, and labelled as such. Anyone holding
  the key could have signed it — including a thief rotating readers
  to a key the thief controls. Verify an uncommitted successor
  out-of-band before trusting it.
- A revoke with `"successor": null` retires the key with no
  successor. It is always uncommitted in the sense above: there is
  no successor to have committed to.

Revocation never proves theft, and nothing in this protocol claims
it does. It proves a statement was signed by the key. Pre-commitment
is what separates "the author planned this successor" from "whoever
holds the key says so".

## Rules

- **Strict form.** Exactly the fields above for each kind, canonical
  lowercase hex keys, `version: 1`, unknown fields rejected, no type
  coercion. The successor must be a 32-byte Ed25519 public key in
  hex and must differ from the author key; a commitment must be
  64 lowercase hex chars and must not be a commitment to the author
  key itself.
- **Monotonic sequence.** `seq` is a per-author sequence number
  starting at 1. A node keeps at most two statements per author —
  the newest `commit` and the newest `revoke` — and each is replaced
  only by a strictly higher `seq`; a *different* statement at an
  equal or older `seq` never replaces the stored statement, so a
  replayed old statement cannot overwrite a newer one.
  Re-publishing the exact statement already held (same author/kind
  slot, same RID and signature) is idempotent instead: the node
  answers it as already present, with no state change and no
  re-push to subscribers, so retrying a publish whose answer was
  lost does not read as a refusal. (Keeping the newest of each
  kind, rather than only the newest overall, is what lets a node
  still check a rotation against the pre-commitment after the
  revoke arrives.)
- **A revoke is terminal.** A `commit` with a higher `seq` than the
  stored revoke is refused: it could only erase the pre-commitment
  evidence, never un-revoke the key. A `commit` with a lower `seq`
  is still accepted after the revoke, so a pre-commitment that
  gossips in late can upgrade an uncommitted rotation to committed.
- **A committed rotation is final on a node that has seen it.** Once
  the stored statements resolve to a committed rotation, no further
  *different* statement for that author is accepted there — a later
  uncommitted revoke is exactly what a thief holding the old key
  would sign. The exact commit and revoke already held are the one
  exception: re-publishing either is answered as already present,
  because it changes nothing and a retry must not be told the
  rotation was refused by the node serving it.
- **Sane timestamps.** `created_at` must not be negative or more
  than a day in the future, the same bound as posts and tip profiles
  (future-pinning, findings F7/F8). A far-future statement is refused
  for now; gossip offers it again and it verifies once real time
  catches up.
- **Not a takedown.** Posts from a revoked key are neither refused
  nor deleted, by any node, ever. There is no global takedown in
  CypherStack, and post timestamps are author-asserted, so "posts
  after the revocation" cannot be judged reliably anyway. Status is
  queryable and shown; what a reader does with it is their call.

## Node behaviour

- Storage under `<data_dir>/revocations/`, one file per slot
  (`<author>.commit.json`, `<author>.revoke.json`), reloaded and
  re-verified at startup; a damaged file is skipped, never trusted.
- Routes: `POST /revocation` submits a statement (200 when it
  verifies and either advances the author's state or is the exact
  statement already held; otherwise 400 — a forged statement, a
  different statement at an equal or lower `seq`, or a different
  statement after a committed rotation),
  `GET /author/<hex>/revocation` returns the resolved status plus
  the stored statements (404 when the node knows none for that key —
  which is not proof none exists elsewhere), and `GET /revocations`
  lists author keys with a statement on the node plus the public
  per-statement summaries (`author`, `kind`, `seq`, `rid` — the same
  shape WebSocket gossip exchanges, never a successor, commitment,
  or signature), which the status page counts copies from (see
  `docs/STATUS_PAGE.md`). `/info` reports
  `"revocations": true`.
- HTTP gossip replicates statements the same way it replicates tip
  profiles: list `/revocations`, fetch each author's statements,
  apply them oldest-`seq` first, keep only what verifies and
  advances state. **WebSocket gossip carries them too**
  (2026-12-15): the `hello`/`have` lists include per-statement
  summaries (`author`, `kind`, `seq`, `rid`), each side sends the
  statements the other lacks or holds an older `seq` of (a late
  commit still travels, so it can upgrade an uncommitted rotation),
  a newly stored statement is pushed live to subscribers, and one
  session is capped at 1,000 statements each way. A peer that
  advertises no summaries (older version) is sent none, so the
  exchange stays compatible both ways. Tip profiles and encrypted
  posts ride the same session the same way (see `docs/TIPS.md` and
  `docs/ENCRYPTED_POSTS.md`).
- The publication page (`GET /author/<hex>`) shows an escaped banner
  when the key is revoked or rotated: what happened, a link to the
  successor key's publication page when there is one, and whether
  the rotation is committed or uncommitted. A published
  pre-commitment (key not yet revoked) is noted too. The posts
  themselves remain listed. A revoked key with no posts still gets a
  page, so readers following the old key learn where the author
  went.

## Frontend

The React reader/writer handles revocation end to end
(`frontend/src/lib/revocation.ts` mirrors
`cypherstack/revocation.py` exactly — same canonical form, content
IDs, signatures, and validation; `scripts/revocation_check.py`
proves byte-identical statements and agreeing status resolution
against the Python library):

- **Reader.** When the feed loads, the reader fetches revocation
  statements for the distinct post/encrypted-post authors on screen
  (bounded, best-effort, never blocking the feed) and resolves each
  key's status in the browser from the verified statements — the
  node's own resolved `status` is deliberately not trusted; a node
  is a witness, not an authority. Statements that verify here are
  remembered in a bounded local cache
  (`cypherstack.revocations.cache`, most-recently-remembered 500
  statements / ~256 KiB, exact eight-field shape per kind,
  deduplicated by author+kind at the highest `seq` — an equal
  `seq` keeps the first-seen statement and a lower-seq replay
  never downgrades, mirroring node semantics; see
  `docs/MOBILE_AND_OFFLINE.md`). On a later load the remembered
  statements seed each on-screen author's status — re-verified
  before any banner shows, so a forged or stranger-signed entry
  planted in the cache shows nothing — including authors who
  appear only from the offline post/envelope caches, before or
  without any node answer. A live answer is resolved from the
  remembered+fresh merged set, so a failed or empty fetch erases
  nothing and a node that has not seen the newest statement
  cannot downgrade a remembered newer one; only statements that
  verify for that author are ever remembered, never unverified
  node-supplied junk. Posts (plain and locked) by a
  revoked or rotated key carry a banner: retired vs rotated,
  committed vs uncommitted with the honest wording above, the
  successor pseudonym and full key, and a button to follow the
  successor. Nothing is hidden and nobody is auto-followed:
  revocation is not a takedown, and following the successor is the
  reader's choice. A published pre-commitment (key not yet revoked)
  shows only a small note, mirroring the publication page.
- **Writer.** The Write tab has a revocation section: publish a
  pre-commitment for a successor public key, or revoke/rotate the
  current key (two-step confirm, since a revoke is terminal), with
  an explicit sequence number and warnings to back up the successor
  first and to paste only its public key. Publishing is confirmed
  by read-back, in the frontend and in the Python helper
  (`publish_revocation_statement`) alike: success is claimed only
  when the node afterwards serves the exact signed statement back
  (same author, kind, RID and signature, verified locally),
  whatever the POST answered — a node answering 200 may not hold
  it, and an older node answers an exact replay 400 even though it
  holds and serves that statement, which must not tell the author
  "no node accepted it" about a live revoke on a retry. Your own
  commitment or revoke is remembered in the local cache only
  through that read-back, never merely because it was signed
  locally. The successor identity itself is still generated and
  backed up by the author — the frontend does not generate or store it; after rotating, the
  author imports it in the Identity tab and publishes under it.

## Author workflow

1. Generate a successor identity offline and back it up like the
   current key. Do not publish under it yet.
2. Publish a `commit` statement for it now, while the current key is
   safe (`create_commit_statement(identity, successor_pubkey, seq)`
   in `cypherstack/revocation.py`). Re-commit with a higher `seq`
   if you ever change the planned successor; note that rotating to a
   successor whose commitment was superseded resolves as
   uncommitted — conservative by design.
3. If the key is lost, stolen, or due for rotation, publish a
   `revoke` naming the successor (`create_revoke_statement(...)`)
   with the next `seq`, then publish under the successor key.
4. If the key is stolen before any commitment exists, revoke anyway:
   an uncommitted rotation is weaker evidence, but it is still a
   signed, replicating warning that the old key is retired, and
   readers can verify the successor through any other channel they
   trust.

## Honest limits

- **A thief can revoke too.** Holding the key is holding the pen:
  a thief can revoke to silence the author, or rotate uncommitted
  to a key they control. Pre-commitment is the only thing that
  distinguishes the author's successor from the thief's, and only
  for readers/nodes that receive the commitment.
- **No trusted time, no transparency log.** `seq` and `created_at`
  are author-asserted; a thief can mint statements with any `seq`.
  A node that first sees a thief's high-`seq` uncommitted revoke may
  keep it over the author's later statement, and two nodes can
  honestly disagree about a key's status until gossip converges —
  or, in an equivocation race, disagree about which statement was
  "first" with no protocol way to settle it. Committed rotation
  narrows this; it does not eliminate it.
- **Revocation does not reach backwards.** Posts the thief already
  published under the key stay published and signature-valid; the
  banner warns readers, it does not rewrite history. Readers who
  never sync, and nodes that never receive the statement, keep
  trusting the old key.
- **The successor is a new identity.** Followers, tip profiles, and
  reputation do not transfer automatically; the successor must
  re-publish its own tip profile and readers must choose to follow
  the new key. The banner link helps them find it, nothing more.
- **Successor checks are syntactic.** A successor key is checked for
  canonical form and difference from the author key, not for proof
  that anyone holds its private key. Committing to a key whose
  backup is then lost rotates readers to a dead identity.
- **Frontend coverage is feed-bounded.** The reader checks the
  authors whose posts it has loaded (at most 50 distinct keys per
  load, plus your own key) against the one node it is talking to,
  seeded from the statements this browser verified on earlier
  loads. That memory is per-browser and bounded: a banner verified
  on your laptop is not remembered on your phone, clearing site
  data forgets it, and a statement evicted past the
  500-statement cap can lose its banner again if no node answers
  (or the answering node has not seen the statement). The cache
  is shape-only and every remembered statement is re-verified
  before display, so it can preserve a banner but never invent
  one. No banner therefore still means "no statement seen here",
  never "this key is active": a node that has not received the
  statement, an author outside the loaded feed, or a forgotten
  memory shows nothing.
- **Publish confirmation is one node, one moment.** The read-back
  proves only that the node asked served the exact statement back
  then — never that it reached any other node, or that the node
  will keep serving it. Publish to more than one node for a revoke
  that matters. The writer's sequence number is entered by hand
  (the current status on the node is shown as a hint when known);
  a different statement reusing a `seq`, or at a lower `seq`, is
  refused by the node rather than silently replacing a newer
  statement — only the exact held statement replays as present.
- **JavaScript sequence numbers.** The Python library accepts
  `seq` up to 2^63 - 1; a JavaScript number cannot represent
  integers above 2^53 - 1 exactly, so the frontend refuses a
  non-safe-integer `seq` instead of verifying a rounded number the
  author never signed. Not a practical limit on rotations, but a
  real divergence between the two implementations.
