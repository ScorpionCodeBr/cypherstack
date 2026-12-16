# CypherStack Protocol Specification (v0.1)

Status: **frozen at v1 (maintainer decision 2026-12-15),
implemented in the Python reference library and the TypeScript
frontend**. The title names the post format's protocol version
(`version: 1`, §2); later sections also specify the v0.2 node
protocol and the v0.4 tip/encrypted formats. This document is the
authority; where code and spec disagree, the spec wins and the
code is a bug. The freeze decisions are recorded in §9; changes
from here require a new major version.

## 0. Goals and non-goals

**Goals**

- Anyone can publish text without an account, an email, or a real name.
- A published post is verifiable by anyone, without trusting any server.
- Posts survive the disappearance of their author and of any single node.
- No single party can delete, edit, or block a post for all readers.
- Moderation is client-side: each reader chooses their own filters.

**Non-goals (v0.1)**

- Paid subscriptions or paywalls of any kind. Voluntary tips are
  implemented since v0.4 (see §8) — a signed list of the author's own
  payment addresses, no processor, no cut — but the protocol never
  touches money and never enforces payment.
- Private/direct messaging, comments, or likes.
- Hiding a post's *existence* from a node that stores it (see
  `docs/ANONYMITY.md` for the honest limits).
- Resistance against a global passive adversary — out of scope, stated
  plainly in `docs/ANONYMITY.md`.

## 1. Identities

- An identity is an **Ed25519 keypair**, generated locally by the author.
- The **public key** (32 bytes, hex-encoded) is the identity. It is the
  byline, the follow handle, and the subscription address.
- The **pseudonym** is `anon-<first 12 hex chars of the public key>`,
  e.g. `anon-e9e23c048349`. It is a display convenience only.
- The **private key** (32 bytes, hex-encoded) never leaves the author's
  device. There is no registration, no recovery, no password reset.
- A fingerprint for out-of-band comparison is the first 16 hex chars of
  `SHA-256(public key)`.

Key generation MUST use a cryptographic random source. Deriving a key
from a passphrase (`SHA-256(phrase)`) is provided only as a v0.1
convenience; a long random passphrase is required for any real use.

## 2. Posts

A post is a JSON document with exactly these fields:

| Field        | Type     | Description                                      |
| ------------ | -------- | ------------------------------------------------ |
| `version`    | integer  | Protocol version. `1` in v0.1.                   |
| `author`     | string   | Author public key, lowercase hex (64 chars).     |
| `title`      | string   | Non-empty, at most 300 characters.               |
| `body`       | string   | Non-empty Markdown, at most 256 KiB (UTF-8).     |
| `tags`       | string[] | At most 20 unique non-blank tags, each at most 64 characters. |
| `created_at` | integer  | Unix timestamp, seconds; not negative and not more than 1 day in the future at verification time. |
| `cid`        | string   | Content ID (`cs1-` + 64 lowercase hex), see §3.  |
| `signature`  | string   | Ed25519 signature, lowercase hex (128 chars), see §4. |

Exactly these fields: a missing field, an unknown field, a
`version` other than the integer `1`, a non-canonical (uppercase or
spaced) author/signature, a coerced type (float/string timestamp),
or a duplicate JSON key makes the document not a v1 post, and
verification MUST refuse it. The size and time bounds are part of
verification, not node policy: no node is asked to store, hash, or
gossip an unbounded document, and a far-future post cannot pin
itself to the top of every feed. A document dated more than a day
ahead is refused for now and verifies once real time catches up.
The same title/tag/time bounds apply to encrypted envelopes (§8)
and tip profiles.

### 2.1 Canonical form

The canonical form of a post body (all fields except `cid` and
`signature`) is JSON serialised with:

- object keys sorted lexicographically,
- no whitespace (`separators=(",", ":")` in Python),
- UTF-8 encoding, unescaped non-ASCII (`ensure_ascii=False`).

Both the Python and TypeScript implementations MUST produce
byte-identical canonical forms; a post created in one MUST verify in
the other. This is tested in both directions by
`scripts/interop_check.py` (fixtures in `tests/fixtures/`, see
`docs/INTEROP.md`); a failure means the implementations drifted.

## 3. Content addressing

The content ID (CID) is:

```
cid = "cs1-" + hex(SHA-256(canonical_bytes(post_body)))
```

The CID *is* the address of the post. Consequences:

- The same content always has the same CID; different content has a
  different CID (up to hash-collision resistance).
- A node or reader can verify integrity without trusting the source:
  recompute the hash and compare it to the CID.
- There is no separate registry or index to attack: the address is
  derived from the content itself.

## 4. Signatures

- The signature is **Ed25519** over the UTF-8 bytes of the CID,
  made with the author's private key.
- Verification: recompute the CID from the post body (§3), check it
  matches the stated `cid`, then verify the signature against the
  author's public key.
- A post fails verification if ANY of these hold: hash mismatch,
  signature mismatch, malformed keys, missing fields. A failing post
  MUST be rejected by nodes (never stored, never replicated) and by
  readers (never shown).

## 5. Publications and subscriptions

- A **publication** is the set of posts by one author public key.
  There is no publication object to register: publishing *is* the
  publication.
- A **subscription** is a local list of author public keys held by the
  reader. Following is invisible to the network: no server is told,
  no counter is incremented, no record exists anywhere but the
  reader's device.
- A **feed** is the reader's local view: posts from followed authors
  (or all known posts), newest first, after the reader's own filters.

## 6. Node protocol (HTTP(S), v0.2)

Volunteer nodes speak HTTP, and HTTPS when configured. No
authentication; the content is self-verifying either way — a
signature, not a transport, is what makes a post trustworthy. TLS
hides *who reads what* from observers on the path; it does not hide
a post's existence from the node that stores it. A node may also run
as a Tor onion service, hiding its own IP address from readers and
peers; see `docs/TOR.md`. See `docs/TLS.md`
for the guide: a reverse proxy (Caddy or nginx, public certificate)
for public nodes, or built-in TLS (`--tls-cert` / `--tls-key`) for
private nodes, plus `--tls-cafile` for gossiping with peers that use
self-signed certificates. A node bound to a public address without
TLS warns at startup; a node given only half a TLS configuration
refuses to start rather than silently serving plain HTTP. Gossip
with an untrusted `https://` peer fails closed (nothing syncs).

| Method | Path          | Description                                  |
| ------ | ------------- | -------------------------------------------- |
| GET    | `/info`       | Node metadata: name, post count, disk bytes, peers, TLS on/off, Tor on/off, WebSocket on/off and — when set — the node's onion address, and — when set — the node's pruning policy. |
| GET    | `/posts`      | `{"cids": [...]}` — every CID the node holds. |
| GET    | `/post/<cid>` | The signed post, or 404.                     |
| GET    | `/gossip`     | WebSocket gossip session (101 Switching Protocols); plain GET gets 426. See `docs/WEBSOCKET_GOSSIP.md`. |
| POST   | `/post`       | Submit a signed post. Stored only if it verifies; otherwise 400. |
| POST   | `/tips`       | Submit a signed tip profile (v0.4). Stored only if it verifies and is newer than the stored one; otherwise 400. See `docs/TIPS.md`. |
| GET    | `/author/<hex>/tips` | The author's signed tip profile, or 404. See `docs/TIPS.md`. |
| GET    | `/tips`       | `{"authors": [...], "profiles": [{author, updated_at, tid}, ...]}` — author keys with a tip profile on this node, plus the public per-profile summaries (the same shape WebSocket gossip exchanges; never a payment address, label, or signature). Older nodes return only `authors`. |
| POST   | `/encrypted-post` | Submit a signed encrypted envelope (v0.4). Stored only if it verifies; otherwise 400. See `docs/ENCRYPTED_POSTS.md`. |
| GET    | `/encrypted/<cid>` | The signed envelope, or 404. |
| GET    | `/encrypted`  | `{"cids": [...]}` — envelope CIDs on this node. |
| POST   | `/revocation` | Submit a signed key revocation/rotation statement. 200 if it verifies and advances the author's state, or is the exact statement already held (idempotent replay); otherwise 400. See `docs/REVOCATION.md`. |
| GET    | `/author/<hex>/revocation` | The author's resolved key status plus stored statements, or 404. See `docs/REVOCATION.md`. |
| GET    | `/revocations` | `{"authors": [...], "statements": [{author, kind, seq, rid}, ...]}` — author keys with a revocation statement on this node, plus the public per-statement summaries (the same shape WebSocket gossip exchanges; never a successor, commitment, or signature). Older nodes return only `authors`. |
| POST   | `/sync`       | Trigger a gossip round with known peers. Rate-limited (cooldown; 429 inside it). |

A node may run as a Tor onion service and gossip with `.onion` peers
through a local Tor daemon (SOCKS5 proxy); see `docs/TOR.md`. The
`.onion` name is sent to the proxy, never to a clearnet DNS resolver,
and a `.onion` peer with no proxy configured is unreachable by
design. Nodes also gossip over WebSocket (`GET /gossip`, `ws://` /
`wss://` peers): one connection carries the whole sync round in both
directions, and a peer may subscribe to receive new posts pushed live
the moment they are published; see `docs/WEBSOCKET_GOSSIP.md`. The
post format does not change.

## 7. Replication (gossip)

1. A node keeps a list of peer base URLs. Operators can add peers
   manually, or adopt them from a **signed peer directory** — a
   volunteer-published, expiring list any node may publish and any
   reader may choose; see `docs/PEER_DIRECTORY.md`. A directory is
   verified (signature, expiry, well-formed URLs) before any peer is
   adopted, and no maintainer is trusted by default.
2. Each round, it asks each peer for its CID list (`GET /posts`), or
   runs one WebSocket exchange (`GET /gossip`, `ws://` / `wss://`
   peers) that carries the whole round in both directions at once;
   see `docs/WEBSOCKET_GOSSIP.md`.
3. For every CID it lacks, it fetches the post and stores it — only
   after verification (§4). A forged post from a malicious peer is
   dropped at the door. Peer listings are untrusted input:
   identifiers are validated for canonical form, deduplicated, and
   capped before anything is fetched (a listing entry never becomes
   an arbitrary path), and every response body is read with a byte
   bound. Direct HTTP ingress is likewise size-capped and
   rate-limited; these are local node-policy bounds.
4. Rounds repeat on a timer (default 60 s). Convergence is fast:
   with content addressing, a round that finds nothing new is a no-op.

There is no leader, no election, no consensus. Posts spread like
rumour. A post published to any one reachable node reaches the whole
reachable network within a few rounds, and survives as long as any
single node keeps a copy.

Retention is a local decision, not a protocol one: an operator MAY
prune their own store under an explicit policy (age, count, or disk
budget) and SHOULD archive pruned posts to a community archive first.
Pruning removes a post from one node only and never deletes it from
the network; pinned posts and pinned authors are never pruned. See
`docs/STORAGE_PRUNING.md`.

Local deletion is likewise an operator decision, never a network
command: an operator MAY delete content from their own node — a
post, an encrypted envelope, or a tip profile, by content ID (for
any reason, including a legal order in their jurisdiction) — and
record the ID in a persistent local denylist, so gossip — HTTP or
WebSocket — and direct publication cannot bring it back, across
restarts. There is deliberately no HTTP delete endpoint, the
denylist is never gossiped or advertised (``/info`` reports counts
only, never which IDs), a corrupt denylist record fails closed
(the node refuses to start rather than forget deletions), and no
node's deletion removes content from any other node: there is no
network-wide delete and this mechanism does not create one.
Revocation statements are not deletable this way, so a stolen key
cannot be made to look active by hiding its revocation. An
author-signed retract tombstone is a separate, author-key
mechanism that does propagate (see §9). See `docs/DELETION.md`.

Discovery is local too: there is no global search index. A reader
searches the posts their own node holds, with an inverted index built
in memory from the local store (terms, quoted phrases, prefix terms;
tag hits outrank title hits, title hits outrank body hits). See
`docs/SEARCH.md`.

Tip profiles replicate over HTTP gossip the same way posts do (list
`/tips`, fetch each profile, keep it only if it verifies and is
newer), and over WebSocket gossip: `hello`/`have` carry per-profile
summaries (`author`, `updated_at`, `tid`), each side sends what the
other lacks or holds an older `updated_at` of, and a newly stored
profile is pushed live to subscribers. See `docs/TIPS.md`.

Encrypted envelopes replicate over HTTP gossip the same way (list
`/encrypted`, fetch each envelope, keep it only if it verifies),
and over WebSocket gossip: `hello`/`have` carry the envelope CIDs
each side holds, each side sends what the other lacks, and a newly
stored envelope is pushed live to subscribers — except an envelope
too large for one 1 MiB WebSocket message, which replicates over
HTTP only. Like the revocation carriage above, both are
backward-compatible extensions added after the v1 freeze: the
summaries are optional, a peer that advertises none is sent none of
that kind, and no v1 format changed. The decryption key is never
replicated — it is never on a node. See `docs/ENCRYPTED_POSTS.md`.

Key revocation/rotation statements replicate over HTTP gossip the
same way (list `/revocations`, fetch each author's statements, apply
oldest-`seq` first, keep only what verifies and advances state), and
over WebSocket gossip: `hello`/`have` carry per-statement summaries,
each side sends what the other lacks or holds an older `seq` of, and
a newly stored statement is pushed live to subscribers. This
carriage is a backward-compatible extension added after the v1
freeze: the summaries are optional, a peer that advertises none is
sent none, unknown fields and message types are ignored as the
WebSocket exchange already requires, and no v1 format changed. See `docs/REVOCATION.md`.

Author-signed retract tombstones replicate over HTTP gossip the
same way (list `/retracts`, fetch each tombstone, keep only what
verifies and names that CID — a plain post CID or an
encrypted-envelope CID), and over WebSocket gossip:
`hello`/`have` carry the retracted CIDs each side holds a
tombstone for, each side sends what the other lacks, and a newly
stored tombstone is pushed live to subscribers. Like the
carriages above, this is a backward-compatible extension added
after the v1 freeze: the summaries are optional, a peer that
advertises none is sent none, and no v1 format changed. The local
denylist does not suppress a tombstone — it is the author's
signed public statement, not the deleted content, and
`GET /retracts` already lists every retracted CID — while a
locally deleted post with no tombstone advertises nothing. See
`docs/DELETION.md` and `docs/WEBSOCKET_GOSSIP.md`.

## 8. Paid subscriptions (tips and encrypted posts implemented in v0.4; no paywall enforcement)

**Voluntary tips are implemented (v0.4).** A post is always
readable; readers may tip an author they value. The author publishes
a signed tip profile — a short list of their own payment addresses
(`bitcoin`, `ethereum`, `litecoin`, `monero`) — and the node serves
it at `GET /author/<hex>/tips` after verifying the signature. There
is no central payment processor, no platform, and no cut: the
protocol never touches money. See `docs/TIPS.md` for the format, the
rules (at most 8 addresses, at most 2 per network, syntactic checks
only; an empty address list is the signed retraction profile,
newer-wins like any other), and the honest limits — above all, that the signature proves
the *author key* published the addresses, not that the author
controls the payment address, and that a mistyped but well-formed
address is accepted, so readers must verify an address out-of-band
before sending anything.

**No paywall enforcement in the protocol.** A future author MAY
publish an encrypted post and sell the decryption key through their
own channel — implemented in v0.4 (see below) — but the protocol
does not build or bless a walled garden: the commons stays free to
read, and no payment is ever checked by a node.

**Optional encrypted posts are implemented (v0.4).** An author may
publish a signed envelope (`cs1-enc-<sha256>`) whose body is
encrypted with a fresh random 32-byte key (XSalsa20-Poly1305); the
title and tags stay plaintext, as a teaser. The author sells or
shares the key through their own channel — the protocol never sees
it, and a node never holds it. A reader with the key decrypts
locally, in the reader. See `docs/ENCRYPTED_POSTS.md` for the format,
the rules (1 MiB ciphertext cap, key shared as 64 hex chars or
base64), and the honest limits — above all, that the signature proves
the *author key* published the ciphertext, not that the body is worth
paying for; that the title and tags are public; and that a lost key
means an unreadable body forever.

## 9. Versioning and the v1 freeze

- `version: 1` is the only post version so far.
- Future versions MUST remain able to read and verify v1 posts.
- Breaking changes require a new major version and a migration note
  in this spec.
- **This spec is frozen at v1** by maintainer decision 2026-12-15,
  with the compatibility guarantee above applying to everything in
  it, not just posts. Freezing did not wait on an independent
  security review: by maintainer decision 2026-12-15, the internal
  adversarial review (done; its proven findings were fixed with
  regression tests) plus multi-node emulation substitute for it as
  the v1.0 gate. The internal review is **not** an independent
  third-party review — same organisation and model, possibly shared
  blind spots — and that limit is recorded, not hidden; an external
  review (`docs/EXTERNAL_REVIEW.md`) remains welcome but is not a
  gate.
- **Anti-spam is hybrid** (freeze decision): the protocol floor is
  a per-author quota (20 posts/hour, 50/day, plain posts and
  encrypted envelopes sharing the quota) plus a new-author budget
  (100/day), keyed on node-observed receipt time, that every node
  MUST enforce at least at that bound. Operator policy layers on
  top: a node MAY tighten the caps for its community, never loosen
  them below the floor. Sybil identities are bounded, not
  eliminated; stronger mechanisms (proof-of-work, web-of-trust,
  stake) are post-v1 options. See `docs/ANTI_SPAM.md`.
- **Author-signed retract exists** (freeze decision): the author
  signs a tombstone naming exactly one of their post CIDs
  (`cs1-ret-<sha256>`, `version: 1`). A node that verifies it stops
  serving that post, refuses re-admission, and propagates the
  tombstone to peers. A tombstone cannot erase copies already
  downloaded or held by nodes that refuse tombstones, and whoever
  holds the author key can sign one — the same trust model as
  publishing. There is no retract-everything message.
  Post-v1.0 hardening (2026-12-16): the named CID may also be an
  encrypted-envelope CID (`cs1-enc-…`) — same version 1, same RID
  and signature construction, a backward-compatible extension.
  Tip-profile TIDs remain not retract-able. An older node rejects
  an envelope tombstone as invalid and keeps serving the
  envelope, and retracting an envelope does not unshare a key
  already sold or shared: ciphertext copies elsewhere remain
  decryptable by key holders. Local
  operator deletion remains a separate, local-only mechanism: no
  HTTP delete endpoint, the denylist is never gossiped, a corrupt
  denylist fails closed, and there is no network-wide delete. See
  `docs/DELETION.md`.
- **Key revocation/rotation freezes as implemented**: a signed
  pre-commitment to a successor key (`commit`) and a signed
  revoke/rotate statement (`revoke`, `cs1-rev-<sha256>`), monotonic
  per-author `seq`, committed vs uncommitted rotation labelling,
  and no takedown of the revoked key's posts — see
  `docs/REVOCATION.md` for the format and the honest limits (above
  all: a thief holding the key can also revoke, revocation never
  proves theft, and there is no trusted time or transparency log
  to settle equivocation).
- **Reliable time is hybrid** (freeze decision): the v1 rule is
  local — a node records when it first stored a post (`first_seen`,
  node-observed, never refreshed by re-publication or gossip),
  orders by effective time `min(created_at, first_seen)` so a
  future-dated post cannot pin above earlier arrivals, and measures
  pruning age from `first_seen` alone. Signed time receipts are an
  optional reinforcement: a witness signs that a CID existed by an
  observed time (`cs1-time-<sha256>`, `version: 1`), and a node MAY
  tighten its bound with the median of distinct witnesses'
  receipts; receipts never replace the local bound and are never
  required. A transparency log remains a post-v1 option. See
  `docs/RELIABLE_TIME.md`.
- The tip-profile, encrypted-envelope (§8), revocation, retract
  and time-receipt formats already carry explicit `version` fields
  (only `1` verifies), so they freeze with the rest of this spec;
  no format in this spec is unversioned.

## 10. Security considerations

- Private keys are the crown jewels: loss means loss of the pseudonym;
  theft means impersonation until the author revokes/rotates
  (`docs/REVOCATION.md`) — and a thief holding the key can revoke
  too, which is why pre-committing to a successor while the key is
  safe matters. Clients MUST warn on export and MUST never transmit
  a private key.
- Nodes MUST verify every post before storing or serving it.
- Clients MUST verify every post before displaying it, even if it came
  from a "trusted" node — trust the signature, not the server.
- Timestamps are author-asserted and untrusted; they MUST NOT be
  treated as proof of ordering or freshness. A node orders what it
  stores by effective time `min(created_at, first_seen)` and ages
  posts for pruning from its own node-observed `first_seen` (§9,
  `docs/RELIABLE_TIME.md`); the reader-side feed still sorts by the
  claimed date, a recorded limit. Verification refuses negative or
  far-future (> 1 day) timestamps, and renderers must not crash on
  an out-of-range date.
- See `SECURITY.md` and `docs/ANONYMITY.md` for the full threat model.
