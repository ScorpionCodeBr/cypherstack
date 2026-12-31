# Voluntary tips for authors (v0.4)

An author may publish a signed **tip profile**: a short list of their
own payment addresses, so a reader who values their writing can tip
them directly. There is no central payment processor, no platform,
and no cut — the protocol never touches money, and nobody takes a
percentage, because there is nobody to take it *for*. A post is always
readable; tips are voluntary, and reading is never gated on paying.

## Policy: the platform never pays

- **The platform never pays authors.** CypherStack does not
  remunerate writers — no salary, no revenue share, no grants, no
  payout program, in any currency, through any channel.
- **Remuneration, when it happens, is voluntary and direct.** A
  reader who values a text may pay its author directly, reader to
  author. Inside the protocol, that is the signed tip profile
  described below. Outside the protocol, a reader and an author may
  agree between themselves on any other means — another existing
  cryptocurrency, or fiat money — and that arrangement is theirs
  alone.
- **The platform is neutral and touches nothing.** CypherStack does
  not process, intermediate, custody, or take a cut of any payment,
  inside or outside the protocol. A payment agreed outside the
  protocol is not a platform feature and creates no obligation for
  the platform or for any node operator.

## The profile

A tip profile is a separate signed document, not a post: the post
format does not change, v1 posts verify exactly as before, and a
reader who never looks at tips sees nothing different.

```json
{
  "version": 1,
  "author": "<author public key, hex>",
  "addresses": [
    {"network": "bitcoin", "address": "bc1q...", "label": "tips"},
    {"network": "ethereum", "address": "0x..."}
  ],
  "updated_at": 1700000000,
  "tid": "cs1-tip-<sha256 of the canonical profile>",
  "signature": "<Ed25519 signature over the TID, hex>"
}
```

It mirrors the post's trust model:

- **Signed with the author's Ed25519 key** — the same key that signs
  their posts. A reader checks that the addresses really came from
  that author key.
- **Content-addressed** — the TID is `cs1-tip-<SHA-256>` of the
  canonical form (sorted keys, no whitespace, UTF-8, same rules as
  `docs/SPEC.md` §2.1). Any alteration changes the address of the
  document, and the signature is over the TID, exactly like a post's
  signature is over its CID.
- **Verified at the node's door** — a node stores a profile only
  after full verification (addresses valid, hash matches the TID,
  signature matches the author key), exactly like a post. A forged
  profile is dropped, never stored, never served, never rendered.

## Rules

- **Networks** (allowlist, deliberately small): `bitcoin`,
  `ethereum`, `litecoin`, `monero`. An unknown network is rejected
  rather than accepted on faith. Adding a network means adding its
  validator, its tests, and a line in this document.
- **At most 8 addresses** per profile, **at most 2 per network**, no
  duplicate address strings.
- **Address checks are syntactic only** (right alphabet, length, and
  prefix for the network — see below). They catch a typo that breaks
  the format at publish time; they do not catch a typo that still
  looks well-formed.
- **Labels are plain text**: at most 64 characters, never a link
  (no `://`, no `www.`). A label that smuggles a URL is a phishing
  vector; an author who wants to point readers somewhere puts it in
  a post.
- **Newer wins**: a profile replaces the stored one for the same
  author only when its `updated_at` is strictly greater. An old
  profile replayed later never overwrites a newer one, and an equal
  timestamp never replaces the stored profile.
- **Retraction is an empty profile** (2026-12-16, closing the
  recorded no-empty-profile limit): `addresses: []` is a valid,
  signed profile — same version 1, same TID and signature
  construction — meaning "this author no longer publishes tip
  addresses". A newer empty profile replaces the stored one, the
  node keeps serving the empty profile (it is a statement, not an
  absence), replaying the pre-retraction profile cannot resurrect
  the addresses on a node that stored the retraction, and a
  still-newer non-empty profile publishes addresses again. The
  publication page and the reader say the addresses were retracted
  and warn against sending to previously published ones. Stripping
  the addresses off a signed non-empty profile is tampering, not a
  retraction, and fails verification like any other alteration.
  An older node rejects an empty profile as invalid and keeps
  serving the old addresses — the retraction spreads as nodes
  upgrade and sync, exactly like an envelope tombstone. `updated_at` must
  also be sane (not negative, not more than a day in the future):
  without that bound a profile dated in the year 2100 — from a
  stolen key, say — would pin its payment addresses forever and
  every honest later profile would be refused as older.

### Per-network checks

| Network | Accepted |
| ------- | -------- |
| `bitcoin` | Bech32 `bc1...` (lowercase, 14–90 chars) or legacy `1...` / `3...` (26–35 chars, Base58) |
| `ethereum` | `0x` + 40 hex characters (case ignored; EIP-55 checksums NOT enforced) |
| `litecoin` | Bech32 `ltc1...` (lowercase, 15–90 chars) or `L...` / `M...` (26–35 chars, Base58) |
| `monero` | `4...`, 95 chars (standard) or 106 chars (integrated), Base58 |

Base58 excludes `0`, `O`, `I`, `l` — the characters that are easy to
confuse by eye. No checksum is verified for any network: the node
does not check that an address is spendable, only that it *could* be
an address on that network.

## Node endpoints

| Method | Path | Description |
| ------ | ---- | ----------- |
| `POST` | `/tips` | Submit a signed tip profile. Stored only if it verifies and is newer than the stored one; otherwise 400. |
| `GET` | `/author/<hex>/tips` | The author's signed tip profile as JSON, or 404. |
| `GET` | `/tips` | `{"authors": [...], "profiles": [{author, updated_at, tid}, ...]}` — author keys with a profile on this node, plus the public per-profile summaries (the same shape WebSocket gossip exchanges; never a payment address, label, or signature) so the status page can count copies per profile. Older nodes return only `authors`. |

Profiles are stored on disk under `<data_dir>/tips/<author>.json`
and reloaded at startup (a damaged or unverified file is skipped,
never trusted). `/info` reports `"tips": true`.

The publication page (`GET /author/<hex>`) shows a "Support this
author" section when the author has a verified profile: the payment
addresses as plain escaped text — never links — with the warning to
verify an address out-of-band before sending anything. A verified
empty profile shows a "Tip addresses retracted" section instead.

## Replication

Tip profiles replicate over **HTTP gossip** like posts: a sync round
fetches the peer's `/tips` listing, then each profile, and keeps it
only if it verifies and is newer than the local one. `push_to` (the
in-process sync the demo uses) copies them the same way.

**WebSocket gossip carries them too** (2026-12-15): the `hello`/`have`
lists include per-profile summaries (`author`, `updated_at`, `tid`),
each side sends the profiles the other lacks or holds an older
`updated_at` of, a newly stored profile is pushed live to
subscribers, and one session is capped at 1,000 profiles each way
(summaries read are capped at 2,000, malformed entries dropped).
Newer-wins and the local denylist apply exactly as over HTTP, and
only a state-advancing profile pushes, so a replayed older profile
cannot re-flood subscribers. A peer that advertises no summaries
(an older version) is sent no profiles, so the exchange stays
compatible both ways. See `docs/WEBSOCKET_GOSSIP.md`.

## Reader and writer

- **Reader** (`frontend/src/App.tsx`, `frontend/src/lib/tips.ts`):
  every post carries a "tip author" button. It fetches the author's
  profile from the node, verifies the signature *in the browser*
  before showing anything, and lists the addresses with a copy
  button. The panel warns, in plain words, to verify the full
  address before sending: a payment sent to a wrong address cannot
  be reversed. A verified empty profile shows the retraction
  warning instead of a list. **Verified profiles are remembered**
  (2026-12-16, post-v1.0 hardening): a profile this browser has
  verified for its author persists in a bounded reader cache
  (`cypherstack.tips.cache`, most-recently-remembered 250
  profiles / ~256 KiB, exact six-field shape, deduplicated by
  author at the newest `updated_at` with an equal timestamp
  keeping the first-seen profile — the node's newer-wins rule),
  seeds the panel for authors on screen on load — including
  authors who appear only from the offline post/envelope caches,
  before or without any node answer — and merges with live
  answers, so a failed or empty fetch cannot take the panel away
  and a stale node still serving a pre-retraction profile cannot
  resurrect retracted addresses after this browser verified the
  newer retraction. The cache is shape-only: every remembered
  profile is re-verified for that author before any address
  shows, so a forged or stranger-signed entry planted there
  shows nothing, and only profiles verified for their author are
  remembered — your own only through the read-back after a node
  accepts it, never merely because it was signed locally. See
  `docs/MOBILE_AND_OFFLINE.md`.
- **Writer** (the Write tab): an author adds up to 8 addresses
  (network, address, optional label), each validated as typed, and
  publishes the signed profile with one click. Publishing replaces
  the previous profile, and "published" is claimed only after the
  exact signed profile is read back from the node (the door answers
  every valid profile alike). A two-step "Retract all tip
  addresses" control publishes the signed empty profile the same
  way, with the same read-back confirmation. The read-back runs
  whatever the POST answered: a retraction that landed before its
  answer was lost still confirms, instead of falsely reporting
  that the old addresses are still served. The Python helper
  `publish_tips()` follows the same rule, so a denied profile or a
  replayed pre-retraction profile reports `False` instead of a
  false success (see `docs/ANTI_SPAM.md`).

The TypeScript module mirrors `cypherstack/tips.py` exactly — same
canonical form, same content IDs, same signatures, same validation.
`scripts/tips_check.py` + `scripts/tips_harness.mjs` prove it: a
fixed identity produces the same TID and signature in both
implementations, tampered profiles fail on both sides, and the
validation verdicts agree case by case (see `tests/test_tips.py`).

## Honest limits

- **The signature proves the author key published these addresses.
  It does not prove the author controls the payment address.** An
  author key is a pseudonym; a payment address bound to it is only
  as trustworthy as that pseudonym. If you would not trust the key,
  do not trust the address.
- **Validation is syntactic, not economic.** The node does not check
  checksums, does not look anything up on-chain, and cannot tell a
  well-formed address that belongs to someone else from one that
  belongs to the author. A mistyped address that still looks
  well-formed is accepted. **Verify the full string out-of-band**
  — compare it with an address the author published somewhere you
  already trust — before sending anything. Funds sent to a wrong
  address are unrecoverable; nothing in this protocol can reverse a
  payment.
- **No revocation beyond a newer profile.** An author rotates
  addresses by publishing a newer profile, or retracts them all
  with a newer empty one. A node that never syncs keeps serving
  the profile it already has, an older node rejects the empty
  profile and keeps serving the old addresses, and there is no way
  to make every node forget an old profile — the same durability
  that protects posts applies to tip profiles. A reader holding an
  old copy of the addresses can still send to them; the retraction
  is a signed warning, not a freeze. Whoever holds the author key
  can sign a retraction (or undo one with a still-newer profile).
- **The reader's tip memory is per-browser and bounded.** A
  profile (or retraction) verified on your laptop is not
  remembered on your phone, clearing site data forgets it, and a
  profile evicted past the 250-profile cap can lose its panel —
  or let a stale node resurrect retracted addresses — again if
  no node answers with the newest profile. The memory only ever
  protects a browser that already verified the newer profile:
  an older node may keep serving the old addresses to everyone
  else, and a reader holding an old copy can still send to it.
  No panel content still never proves an author published no
  tip addresses anywhere.
- **Tips are not private.** A tip profile is public by design: the
  addresses, the author key, and the update time are visible to any
  node and any reader. A payment made to an address is a transaction
  on that payment network, with whatever privacy that network does
  or does not provide — the protocol adds none.
- **No dispute resolution.** There is no escrow, no refund, no
  support desk, and no one to appeal to. A tip is a gift, sent at
  the reader's own risk.

## Files

- `cypherstack/tips.py` — `TipProfile` / `TipAddress`, validators,
  content ID, signing, verification.
- `cypherstack/node.py` — storage (`publish_tips`, `get_tips`,
  `tip_authors`), HTTP routes, HTTP gossip replication, `/info`.
- `cypherstack/publication.py` — the "Support this author" section
  of the publication page.
- `frontend/src/lib/tips.ts` — the browser mirror (canonical form,
  content ID, signing, verification, validation).
- `frontend/src/lib/offline.ts` — the reader's bounded tip-profile
  cache (`cypherstack.tips.cache`): exact-shape validation,
  newer-wins merge, no-downgrade rule (shape only; verification
  stays in `lib/tips.ts` / `App.tsx`).
- `frontend/src/lib/api.ts` — `fetchTips` / `publishTips`.
- `frontend/src/App.tsx` — the "tip author" panel and the writer's
  tip-address form.
- `scripts/tips_check.py` + `scripts/tips_harness.mjs` — the
  Python↔TypeScript agreement check.
- `tests/test_tips.py` — 27 tests (validation, signing, tampering,
  node storage and HTTP, gossip, publication page, TS check).

## What is still missing

- Nothing in this document's scope: WebSocket gossip carries tip
  profiles, the empty retraction profile exists, and encrypted
  posts are implemented (see `docs/ENCRYPTED_POSTS.md`). The
  commons stays free to read; the protocol never enforces a
  paywall.
