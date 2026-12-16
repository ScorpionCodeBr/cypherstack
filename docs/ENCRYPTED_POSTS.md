# Optional encrypted posts (v0.4)

An author may publish a post whose *body* is encrypted. The title and
tags stay plaintext — a teaser, so readers can discover the post — but
only a reader who holds the decryption key can read the body. The
author sells or shares that key through **their own channel** (in
person, by a message, alongside a tip — the protocol does not care):
the commons stays free to read, and the protocol never enforces a
paywall, because the protocol never sees the key at all.

This is the second v0.4 item (after voluntary tips). It is not a
paywall feature: there is no payment inside CypherStack, no
entitlement check, no locked gate the protocol polices. It is a sealed
envelope with a label on it — the cryptography equivalent of handing
someone a sealed letter and selling the letter-opener separately.

## The envelope

A signed document, separate from a post — the post format does not
change, v1 posts verify exactly as before:

```json
{
  "version": 1,
  "author": "<author public key, hex>",
  "title": "The sealed chapter",
  "tags": ["sealed", "essay"],
  "algorithm": "xsalsa20-poly1305",
  "ciphertext": "<base64(nonce || box)>",
  "created_at": 1700000000,
  "cid": "cs1-enc-<sha256 of the canonical unsigned payload>",
  "signature": "<Ed25519 signature over the CID, hex>"
}
```

- The **content ID** is `cs1-enc-<sha256>` over the canonical unsigned
  payload (sorted keys, no whitespace, UTF-8 — the same canonical
  form as posts). Any alteration changes the address.
- The **signature** is the author's Ed25519 signature over the CID,
  the same trust model as posts and tip profiles.
- The **ciphertext** is base64 of a `SecretBox` output: a random
  24-byte nonce, then the XSalsa20-Poly1305 box (16-byte Poly1305
  MAC + ciphertext). The same body encrypts differently every time,
  because the nonce is fresh per call.
- The **key** is 32 random bytes, generated per post unless the author
  supplies one. It is returned by `EncryptedPost.create` alongside
  the envelope and is **never part of the envelope** — no field holds
  it, no endpoint serves it, no log records it.

Encryption is XSalsa20-Poly1305: PyNaCl `SecretBox` in Python,
tweetnacl `secretbox` in the browser — the same algorithm, the same
wire format, proved byte-identical by `scripts/encrypted_check.py`.

## Rules

- The title must not be empty and is at most 300 characters; the
  body must not be empty. Tags carry the post limits (at most 20
  unique non-blank tags, each at most 64 characters): the
  ciphertext cap alone once let a multi-megabyte envelope through
  on title and tags.
- `algorithm` must be exactly `xsalsa20-poly1305`. Any other value
  fails verification — a future algorithm needs a new envelope
  version, not a silent fallback.
- The decoded ciphertext must be longer than the 40-byte overhead
  (24-byte nonce + 16-byte MAC) and at most 1 MiB — the same 1 MiB
  bound as the WebSocket gossip message limit. An encrypted post is
  a post, not a file transfer.
- `created_at` is an integer in the sane window (not negative, not
  more than a day in the future), the author/signature/CID are
  canonical lowercase hex, and the envelope has exactly the spec
  fields — the same strict form as a post.
- The key is shared as 64 lowercase hex characters (canonical) or
  as base64 of the 32 bytes; `parse_key` accepts both, ignores
  surrounding whitespace, and rejects anything else.
- There is no "newer wins" rule and no replacement: each envelope is
  content-addressed, so a second encrypted post is a second CID. An
  author who wants to "update" a sealed body publishes a new
  envelope with a new key.

## Node endpoints

| Method | Path | Behaviour |
|---|---|---|
| POST | `/encrypted-post` | Submit a signed envelope. Stored only if it verifies; otherwise 400. |
| GET | `/encrypted/<cid>` | The envelope, or 404. |
| GET | `/encrypted` | `{"cids": [...]}` — envelope CIDs on this node. |
| GET | `/page/<cid>` | A locked notice for an encrypted CID — title, author, date, and where the key comes from. Never the ciphertext. |
| GET | `/author/<hex>` | The publication page, with encrypted posts listed as locked entries. |
| GET | `/author/<hex>/feed.xml`, `/atom.xml` | Feeds include encrypted posts as locked items (title + link + locked note). Never the ciphertext. |
| GET | `/info` | Reports `"encrypted_posts": true`. |

Envelopes are stored under `<data_dir>/encrypted/<cid>.json` and
reloaded at startup; a damaged or unverified file is skipped, never
trusted — the same rule as the post store.

## Replication

Encrypted envelopes replicate over HTTP gossip the same way tip
profiles do (list `/encrypted`, fetch each envelope, keep it only if
it verifies). **WebSocket gossip carries them too** (2026-12-15):
the `hello`/`have` lists include the envelope CIDs each side holds,
each side sends the envelopes the other lacks, a newly stored
envelope is pushed live to subscribers, and one session is capped
at 1,000 envelopes each way (summaries read are capped at 2,000,
malformed entries dropped). Verification, the local denylist and
the shared per-author anti-spam quota apply exactly as over HTTP,
so WebSocket ingress is no quota bypass, and only a newly stored
envelope pushes. A peer that advertises no envelope CIDs (an older
version) is sent none. One honest limit: an envelope near the
1 MiB ciphertext cap base64-expands past the 1 MiB WebSocket
message limit, so it is skipped over WebSocket and still replicates
over HTTP gossip. The key is never replicated, because the key is
never on a node to replicate. See `docs/WEBSOCKET_GOSSIP.md`.

## Reader and writer

- **Writer** (`Write` tab): an "Encrypt this post" checkbox. When on,
  the body is encrypted in the browser with a fresh random key before
  anything is sent, and the key is shown once, in a box the author
  must save — it is the only copy, it was never sent to the node, and
  it is not stored anywhere. The writer stays on the Write tab until
  the author hides the key.
- **Reader** (`Read` tab): locked posts are listed below the feed, as
  locked cards with the plaintext title, author, date, and tags. A
  key field unlocks the body **locally, in the browser** — the key is
  never sent to the node. The decrypted body lives only in component
  memory: locking the card again drops it, and it is never written
  to disk by the reader. The envelope itself — signed ciphertext
  plus the public teaser, exactly what a node serves — does join
  the reader's offline cache (its own key,
  `cypherstack.encrypted.cache`; see `docs/MOBILE_AND_OFFLINE.md`),
  so a reader holding the key can still unlock with no node
  reachable. An envelope object carrying an extra field (a `key`,
  a `body`, anything) is refused on load and dropped on save, so
  the cache cannot become the place a secret is stored; cached
  envelopes are signature-verified before display, like fresh
  ones, and a failed envelope listing keeps the cached ones —
  unknown coverage is not proof the node holds none.
- **Search** never touches a ciphertext: locked posts are matched on
  their plaintext title and tags only, with the same query language,
  weights, and ranking as open posts — a word that exists only inside
  the locked body matches nothing (see `docs/SEARCH.md`).
- **Publication pages and feeds** list locked entries with the title
  and a fixed locked note — never the ciphertext, never the
  plaintext. A node page must never be the place a body is unlocked,
  because the page is served by a volunteer the reader did not choose.

## Honest limits

- The signature proves the *author key* published this ciphertext.
  It does **not** prove the body is worth paying for, or that it is
  what the title promises — a reader buys the key on the author's
  reputation, like a sealed envelope with a label on it. The node
  cannot check the plaintext (it never sees it) and the protocol
  cannot refund a key.
- The title and tags are public. An author who needs the *existence*
  of a post hidden should not publish it at all — a locked entry on
  a publication page still announces that something was written, when,
  and by which key.
- The key is shown to the author once, at creation, and never stored
  anywhere by this library, by a node, or by the reader. Lose the key
  and the body is unreadable forever — there is no recovery, because
  there is nobody to recover it from. A node that loses the envelope
  loses nothing else; the ciphertext is useless without the key, and
  the key is useless without the ciphertext.
- A wrong key, or a single flipped bit in the ciphertext, fails
  decryption outright (Poly1305 authentication): `decrypt` raises
  `ValueError` and never returns a garbled body.
- Reusing a nonce with the same key leaks the XOR of the two
  plaintexts. The library generates a fresh random nonce per call;
  the optional `nonce` parameter on `create` / `encrypt_body` exists
  only so tests and the cross-implementation check can pin a
  deterministic envelope, and must not be used in production.
- The 1 MiB ciphertext cap means a sealed body is at most ~1 MiB of
  plaintext. Longer works are split across posts by the author, or
  stay open.
- Key sharing is out-of-band and unauthenticated by the protocol: if
  a reader buys a key from someone pretending to be the author, the
  protocol cannot tell. Buy keys only from a channel you already
  trust belongs to that author key — ideally one the author signed
  in a post.

## Files

- `cypherstack/encrypted.py` — envelope type, encryption, key parsing.
- `cypherstack/node.py` — storage under `<data_dir>/encrypted/`,
  `POST /encrypted-post`, `GET /encrypted[/<cid>]`, HTTP gossip,
  `publish_encrypted_post()`.
- `cypherstack/publication.py` — locked entries on publication pages,
  locked post pages, locked items in RSS/Atom.
- `frontend/src/lib/encrypted.ts` — browser mirror (tweetnacl
  secretbox, byte-identical envelopes).
- `frontend/src/lib/api.ts` — `listEncryptedCids`,
  `fetchEncrypted`, `fetchAllEncrypted`, `publishEncrypted`.
- `frontend/src/App.tsx` — writer encrypt toggle + one-time key box;
  reader locked cards with local unlock.
- `frontend/src/lib/offline.ts` — the envelope cache
  (`saveCachedEncryptedPosts`, `loadCachedEncryptedPosts`,
  `mergeEncryptedPosts`; ciphertext only, extra fields refused).
- `frontend/src/index.css` — locked-section and unlock-form styles.
- `scripts/encrypted_check.py` + `scripts/encrypted_harness.mjs` —
  Python↔TypeScript agreement (ciphertext, CID, signature,
  cross-decryption, tampering, wrong keys).
- `cypherstack/status.py` — the network-status page counts envelope
  CIDs from `GET /encrypted` (copies per encrypted post; CID only,
  never ciphertext, title, or key; unknown coverage is not zero).
- `tests/test_encrypted.py` — 30 tests.
- `scripts/demo.py` — step 9: encrypted post replicates, a reader
  without the key reads nothing, a reader with the key reads the body.

## What is still missing

- An envelope too large for one 1 MiB WebSocket message (near the
  ciphertext cap, after base64) replicates over HTTP gossip only.
- The offline envelope cache is bounded (100 envelopes, ~1 MiB,
  oldest dropped first): a large locked back-catalogue is not
  fully available offline, and an envelope larger than the whole
  cache budget is not cached at all. The key is still the
  reader's to keep — a cached envelope without its key unlocks
  nothing.
- No key-rotation or re-keying story: a compromised key cannot be
  revoked — the author publishes a new envelope with a new key, and
  old copies keep working for whoever already holds the old key.
- No forward secrecy or per-reader keys: one key opens the post for
  everyone who holds it. That is the design (a sold key is a sold
  key), not a bug — but it means a leaked key leaks the post.
- Author retract covers envelopes since 2026-12-16: the author
  signs a tombstone naming the envelope CID (`cs1-enc-…`, same
  statement kind as for a plain post; see `docs/DELETION.md`), and
  a verifying node stops serving the envelope, refuses
  re-admission, and gossips the tombstone; the reader hides it and
  purges its offline cache on a verified tombstone. Limits: an
  older node rejects an envelope tombstone as invalid and keeps
  serving the envelope, and retracting does not unshare a key
  already sold or shared — ciphertext copies held elsewhere stay
  decryptable by key holders.
