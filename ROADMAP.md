# CypherStack Roadmap

## v0.1 — The seed (done)

- [x] Manifesto, protocol spec, architecture, decentralized-DB,
  anonymity/threat-model, and jurisdiction docs.
- [x] Python reference library: Ed25519 identities, signed
  content-addressed posts, local store, volunteer node, gossip sync,
  reader feed with client-side filters.
- [x] React + TypeScript frontend: reader, writer, local identity,
  follow/block, verification badges, demo-post fallback.
- [x] Volunteer node runner (`scripts/run_node.py`) and end-to-end
  demo (`scripts/demo.py`) proving offline-origin survival.
- [x] 25 pytest tests, all passing; frontend production build passing.

## v0.2 — Harden the network

- [x] Tor onion-service support for nodes; `.onion` peer addresses.
  Implemented 2026-12-08: `cypherstack/tor.py` (stdlib SOCKS5
  client, RFC 1928 no-auth, `.onion` names sent to the proxy, never
  to clearnet DNS; fails closed without a proxy), node
  `tor_proxy` / `onion_address` options (`/info` reports `tor`,
  `onion_address`, `onion_url`), `publish_post(..., tor_proxy=...)`,
  `run_node.py` flags (`--tor-proxy`, `--onion-address`), signed
  directories already accepted `.onion` peers, 18 tests (incl. a
  fake in-process SOCKS5 proxy standing in for the Tor daemon),
  see `docs/TOR.md`.
- [x] Signed, volunteer-maintained peer directory (no central registry:
  a signed list any node may publish and any reader may choose).
  Implemented 2026-12-07: `cypherstack/directory.py`, node
  `load_directory()` / `load_directory_json()`, 13 tests, see
  `docs/PEER_DIRECTORY.md`. Hardened 2026-12-17 (post-v1.0
  maintenance): a node refuses itself as a peer under any spelling
  — copying its own address into `--peer` was caught only for the
  exact `http://127.0.0.1:<port>`, while `localhost`, `ws://`,
  `0.0.0.0`, `[::1]`, `https://` and its own `.onion` address were
  adopted, so gossip synced the node with itself and reported a
  healthy zero while no other node was ever contacted;
  `is_self_peer_url` now covers loopback aliases on the node's
  port under any scheme and its own onion address (also for
  directory adoption), and `run_node.py` refuses a self `--peer`
  at startup, pointing at the other node's port. Limits: a
  hostname that merely resolves to this machine is not caught (no
  DNS is consulted), and a node bound to one specific
  non-loopback address still accepts a loopback peer at the same
  port, which then genuinely names another local node.
  Hardened again 2026-12-17: an operator-chosen peer URL is
  validated before it is adopted — `GET /info` serves the peer
  list verbatim and the status page republishes it, yet `--peer`
  was taken exactly as typed, so credentials or a query token
  pasted into it were handed to anyone who asked `/info`, and a
  query, fragment, missing host or impossible port made a peer
  gossip could only ever fail against, silently, every round;
  `validate_peer_url` now refuses those (without echoing the
  secret) in `add_peer`, direct sync/subscribe, `run_node.py`
  and `status_page.py`, and normalizes the rest, so another
  spelling of an adopted peer is the same peer. Limits: loopback,
  LAN, `.onion` and reverse-proxy-subpath peers stay the
  operator's choice, a peer behind an authenticating proxy is not
  supported (the node API needs no credentials), and a well-formed
  address that simply never answers is still just a dead peer.
- [x] Node HTTP API over TLS by default (reverse-proxy guide + examples).
  Implemented 2026-12-08: `cypherstack/tls.py` (stdlib `ssl`, TLS 1.2+,
  self-signed cert generation via openssl), node `serve()` wraps its
  socket when given `--tls-cert`/`--tls-key`, verified HTTPS gossip
  (`--tls-cafile` for self-signed peers, fails closed when untrusted),
  `/info` reports `tls`, public bind without TLS warns at startup,
  `run_node.py` flags (`--host`, `--tls-cert`, `--tls-key`,
  `--tls-cafile`); guide `docs/TLS.md` + examples
  `docs/examples/Caddyfile` and `docs/examples/nginx.conf`, 11 tests,
  see `docs/TLS.md`.
- [x] Gossip over WebSocket for faster propagation.
  Implemented 2026-12-09: `cypherstack/websocket.py` (stdlib-only
  RFC 6455: text frames, fragmentation, ping/pong, close handshake,
  1 MiB message limit, client masking enforced both ways),
  `GET /gossip` (101 upgrade; plain GET gets 426), `sync_with_peer`
  dispatches on scheme (`ws://`/`wss://` → one bidirectional
  exchange: hello/have/posts/done, then a `stored` acknowledgement
  so a finished sync proves the peer stored what was sent),
  `subscribe_to_peer` for live push (a post published to a node
  reaches subscribers the moment it is published), `wss://` with the
  same certificate verification as `https://` gossip, `.onion` WS
  peers through the Tor proxy (fails closed without one), `/info`
  reports `websocket`, 24 tests (incl. socketpair framing tests and
  a live two-node sync + live-push test), see
  `docs/WEBSOCKET_GOSSIP.md`.
- [x] Storage pruning policy: community archives + opt-in expiry, so
  nodes can run forever without unbounded disk growth.
  Implemented 2026-12-08: `cypherstack/pruning.py` (PrunePolicy:
  max age / count / bytes, pinned posts and authors never pruned),
  archive/restore in JSON-lines, store `prune()` + `disk_usage_bytes()`,
  node `prune()` + `/info` reporting, `run_node.py` flags
  (`--max-posts`, `--max-age-days`, `--max-bytes-mb`, `--pin-cid`,
  `--pin-author`, `--archive-dir`), 18 tests, see
  `docs/STORAGE_PRUNING.md`. Extended 2026-12-16 to one unified
  budget over plain posts and encrypted envelopes (`max_posts` =
  total items, `max_bytes` = total JSON bytes, age from
  `first_seen` for both, pinned CIDs/authors protect both, pruned
  envelope CIDs remembered persistently and refused at every door,
  `/info` `pruned_encrypted` + envelope-inclusive `disk_bytes`).
  Community archives carry both kinds since 2026-12-16 (same
  JSON-lines format, CID prefix tells them apart, envelope lines
  are ciphertext only and older readers skip them;
  `VolunteerNode.restore_archive` re-imports both, lifting pruned
  memory but never an operator deletion). Hardened 2026-12-17
  (post-v1.0 maintenance): a pin is validated before it is believed
  — `--pin-cid`/`--pin-author` used to be adopted exactly as typed,
  so capitals, stray spaces, one character lost in a paste, a
  tip-profile ID or plain garbage were counted as pins in `/info`
  while matching nothing, and the item the operator meant to keep
  forever was pruned on schedule (an uppercase author pin was even
  normalized for the anti-spam exemption but not for pruning, so
  the author was trusted and deleted at the same time);
  `PrunePolicy` now normalizes harmless spellings and refuses a pin
  that can never match, even with no limit set, and `run_node.py`
  reports it as a clean startup error before serving or pruning.
  Limits: a well-formed pin for content not held yet stays legal
  (pinning ahead of arrival is the point), so a well-formed but
  wrong CID still protects nothing, and a 64-hex private seed
  pasted as an author key is indistinguishable from a public key
  by form alone. 30 tests in `tests/test_pruning.py`.
- [x] Cross-implementation interop test: a post created by the Python
  library verifies in the TypeScript frontend and vice versa, in CI.
  Implemented 2026-12-08: `scripts/interop_check.py` + Node harness
  `scripts/interop_harness.mjs`, committed fixtures in
  `tests/fixtures/` (both from the same fixed seed, non-ASCII bodies),
  5 tests in `tests/test_interop.py`, dedicated `interop` CI job, see
  `docs/INTEROP.md`. `createPost` gained an optional `createdAt`
  parameter (default behaviour unchanged) so the TypeScript fixture is
  reproducible.

## v0.3 — Make it usable daily

- [x] Full-text search over the local store (client-side index, no
  central search server).
  Implemented 2026-12-09: `cypherstack/search.py` (inverted index:
  accent- and case-insensitive tokens, AND terms, quoted phrases,
  `mesh*` prefix terms, tag 4 / title 3 / body 1 weights),
  `ContentStore.search()`, matching TypeScript implementation
  (`frontend/src/lib/search.ts`) with a search box in the Read tab,
  verified to agree with the Python side on a shared fixture,
  24 tests, see `docs/SEARCH.md`. Extended 2026-12-16
  (post-v1.0 hardening): encrypted envelopes are searchable by
  their plaintext title/tags with the same query language and
  ranking (`search_encrypted_posts`, `VolunteerNode.search_encrypted`,
  reader `searchEncryptedPosts` replacing the naive substring match,
  so `cafe` finds a locked `café` title and `mesh*` is a prefix, not
  a literal asterisk); the ciphertext is never searched — a word
  only inside the locked body matches nothing — and
  Python/TypeScript agreement is proved by
  `scripts/search_check.py`. Extended 2026-12-16 (post-v1.0
  hardening): equal-score ties break by effective time
  `min(created_at, first_seen)` — store, node, and reader pass
  their local receipt record, so a future-dated post or envelope
  cannot win a search tie over earlier arrivals (no record keeps
  the claim-order fallback); the parity check runs every query
  with and without the record. 34 tests in `tests/test_search.py`.
- [x] Publication pages: a stable, shareable page per author key.
  Implemented 2026-12-09: `cypherstack/publication.py`
  (`render_publication_page()`, `render_post_page()`, escaped HTML,
  no JavaScript, no external resources), node routes
  `GET /author/<hex>` and `GET /page/<cid>`, 22 tests, see
  `docs/PUBLICATIONS.md`.
- [x] RSS/Atom bridge per author, so existing readers can subscribe
  with tools they already use.
  Implemented 2026-12-09: `cypherstack/publication.py`
  (`render_rss()` RSS 2.0, `render_atom()` Atom 1.0; GUIDs are the
  post CIDs, links point at the stable post pages, 50-item cap),
  node routes `GET /author/<hex>/feed.xml` and `/atom.xml`, valid
  empty feeds for keys with no posts yet, 22 tests, see
  `docs/PUBLICATIONS.md`.
- [x] Mobile-friendly reader; offline reading of already-fetched posts.
  Implemented 2026-12-09: `frontend/src/lib/offline.ts` (localStorage
  cache of fetched posts: 200 posts / ~1 MiB, newest first, versioned,
  corrupt entries deleted, failing storage never breaks the reader;
  cached posts are still signature-verified, status line shows the
  cache age when offline; your own posts join the cache on publish),
  feed starts from the cache on load, mobile media query at 640px in
  `frontend/src/index.css` (44px touch targets, full-width publish
  button, 16px inputs so iOS Safari does not auto-zoom, toolbar
  stacks), 1 test in `tests/test_offline.py` driving
  `scripts/offline_check.py` + `scripts/offline_harness.mjs`,
  see `docs/MOBILE_AND_OFFLINE.md`. Extended 2026-12-16
  (post-v1.0 hardening) to locked posts: envelopes cache under
  their own key (`cypherstack.encrypted.cache`, 100 envelopes /
  ~1 MiB, same merge/corrupt/failing-storage rules, ordered by
  reader effective time), so a key-holder can unlock offline;
  ciphertext and teaser only — an envelope carrying a `key` or
  `body` field is refused on load and dropped on save, and the
  decrypted body still lives only in memory; a failed envelope
  listing keeps the cached envelopes (unknown coverage, not
  zero), and your own envelope joins the cache on publish.
  Extended again 2026-12-16 (post-v1.0 hardening): verified
  retract tombstones persist in the reader cache
  (`cypherstack.retracts.cache`, newest 1,000 / ~512 KiB, exact
  six-field shape, deduplicated by RID and post+author), are
  re-verified against each post before hiding anything (a forged
  or stranger-signed cached entry hides nothing), and are
  consulted on load, in the offline fallback, and in a mount
  purge of the initial cache render — so an unreachable node, a
  failed retract listing, or an older node still serving the post
  no longer resurrects a retraction this browser already
  verified; only tombstones verified against held content are
  remembered, and your own only once a node accepts it. Limits:
  per-browser, bounded (an evicted tombstone can resurrect if a
  node still serves the content and no listing answers), clearing
  site data forgets it. Envelope tombstones joined this memory
  2026-12-16 (see the deletion item below): remembered envelope
  tombstones hide and purge cached envelopes on load, in the
  mount purge, and in the offline fallback. Extended again
  2026-12-16 (post-v1.0 hardening): verified key-revocation
  statements persist in the reader cache
  (`cypherstack.revocations.cache`, most-recently-remembered 500 /
  ~256 KiB, exact eight-field shape per kind, deduplicated by
  author+kind at the highest `seq` with equal-seq first-seen and
  no lower-seq downgrade), seed on-screen authors' key status on
  load — including offline-cache-only authors, before or without
  a node answer — and merge with live answers so a failed/empty
  fetch or a node that has not seen the newest statement cannot
  take a verified banner away; shape-only and re-verified before
  display, only statements verified for their author are
  remembered, and your own only through the read-back after a
  node accepts it. Limits: per-browser, bounded (an evicted or
  cleared memory can lose the banner again if no node answers),
  no banner never proves a key is active. Extended again
  2026-12-16 (post-v1.0 hardening): verified tip profiles persist
  in the reader cache (`cypherstack.tips.cache`,
  most-recently-remembered 250 / ~256 KiB, exact six-field shape,
  deduplicated by author at the newest `updated_at` with
  equal-timestamp first-seen and no older-replay downgrade),
  seed on-screen authors' tip panel on load — including
  offline-cache-only authors, before or without a node answer —
  and merge with live answers so a failed/empty fetch or a stale
  node serving a pre-retraction profile cannot take the panel
  away or resurrect retracted addresses after this browser
  verified the newer retraction; shape-only and re-verified for
  that author before display, only profiles verified for their
  author are remembered, and your own only through the read-back
  after a node accepts it. Limits: per-browser, bounded (an
  evicted or cleared memory can lose the panel, or let a stale
  node resurrect retracted addresses, again if no node answers
  with the newest profile), an older node may keep serving the
  old addresses to others, and a reader holding an old copy can
  still send to it. The offline harness now runs 190
  assertions (including cache-only plain posts surviving an
  empty node's listing in the reader union, like envelopes).
  Writer draft autosave joined 2026-12-16 (post-v1.0 hardening):
  the unpublished title/body/tags and the encrypt toggle autosave
  to localStorage (`frontend/src/lib/draft.ts`), bound to the
  author's public key, so a reload or a killed mobile tab no
  longer erases a long draft — or silently resets a
  locked-intended draft to publish in the clear; switching
  identity shows that author's draft (or empty fields) and never
  clears another author's stored draft, a confirmed publish or
  hand-emptied fields forget it, exact-shape refusal, ~1.25 MiB
  cap, failing storage never breaks the writer. Limits:
  plaintext in this browser's localStorage (same place as the
  identity key, never sent anywhere), one draft slot, clearing
  site data forgets it; 20 assertions in
  `scripts/draft_check.py`, see `docs/MOBILE_AND_OFFLINE.md`.
  Followed/blocked author sets joined 2026-12-16 (post-v1.0
  hardening): they were the last reader state loaded with a bare
  cast and saved with an unguarded `setItem` inside the toggle, so
  a planted or corrupt entry loaded as-is and was re-saved forever,
  and a full storage made blocking an author throw instead of
  applying for the session. `frontend/src/lib/authorSets.ts` keeps
  the same keys and plain-array format (existing follows/blocks
  keep working), loads only well-formed author keys deduplicated
  and capped at 2,000, deletes non-array entries, rewrites cleaned
  ones, refuses an over-cap save without clobbering, and never
  throws — a failing save still applies in memory. Limits:
  per-browser, a toggle that could not persist may not survive a
  reload, clearing site data forgets both sets; 26 assertions in
  `scripts/author_sets_check.py`, see `docs/MOBILE_AND_OFFLINE.md`.
  Identity backup/persistence fixed 2026-12-16 (post-v1.0
  hardening): the reader showed a 128-hex tweetnacl secret key as
  the backup while its import box asked for — and the Python
  library exports — a 64-hex seed, and the restore path rejected
  the 64-hex form, so a Python backup could not be restored in
  the browser and a reader backup could not be restored in
  Python; now the backup shown and stored is the 64-hex seed
  (pinned to the Python derivation by a fixed test vector),
  legacy 128-hex backups and stored entries still restore, a
  legacy key whose public half does not match its seed is refused
  (it would sign under a different key than it displays), a
  corrupt stored entry is deleted on load, and save/forget never
  throw — full or blocked storage keeps the identity for the
  session with a back-up-now warning instead of losing a freshly
  generated key or misreporting a valid import as invalid, and a
  failed forget is reported instead of claimed. Limits: a
  session-only identity is gone on reload without its backup, and
  the key is still plaintext in this browser's localStorage;
  16 assertions in `scripts/identity_check.py`.
  Chosen node address persisted 2026-12-17 (post-v1.0
  hardening): the toolbar node address lived only in component
  state, so every reload silently reset a reader pointed at a
  volunteer node back to the local default while identity,
  follows/blocks, draft and caches all persisted — the address
  had to be retyped after every reload or killed mobile tab,
  and a publish before noticing went where no node answers.
  `frontend/src/lib/nodeUrl.ts` persists it
  (`cypherstack.nodeUrl`) with the same discipline: only a
  well-formed base address (absolute http(s) URL or same-origin
  absolute path) loads or saves, normalized trimmed with no
  trailing slash (the client strips one too, so paths never
  double to `//posts`), credentials/query/fragment refused and
  never persisted, corrupt/invalid entries deleted with the
  default applying, an invalid edit never clobbers the stored
  address, failing storage never breaks the reader. Limits:
  per-browser, clearing site data forgets it, and the stored
  node is trusted as a typed one is — availability and lookup
  metadata, never content; 37 assertions in
  `scripts/node_url_check.py`, see `docs/MOBILE_AND_OFFLINE.md`.
- [ ] Independent security review of the crypto and the threat model.
  No longer the next milestone: by maintainer decision
  2026-12-15 the internal adversarial review + multi-node emulation
  (see v1.0 below) substitute for it as the v1.0 gate, with the
  not-independent limit recorded. An external review is still
  welcome whenever a reviewer appears. The reviewer package is
  ready: `docs/EXTERNAL_REVIEW.md` (scope, threat model, reading
  list, code map, run commands, what to review first — anti-spam,
  deletion that sticks, key revocation, reliable time — a copy-paste
  adversarial prompt for a human reviewer or another AI, the valid-
  finding criterion of a reproducible proof, possible reviewer
  channels/types, prior self-review findings C1–C4/M1–M8 to verify,
  and the open questions blocking v1.0). What remains is engaging a
  reviewer — the review must be independent, so it cannot be done by
  the builder. Nobody has been contacted yet; the channel list in
  the package is suggestions only.

## v0.4 — Voluntary support for authors

- [x] Author-published payment addresses (e.g. cryptocurrency) for
  voluntary tips — no central payment processor, no platform cut.
  Implemented 2026-12-09: `cypherstack/tips.py` (signed tip profile:
  `cs1-tip-<sha256>` content ID, Ed25519 signature over the TID, same
  trust model as posts; networks bitcoin/ethereum/litecoin/monero,
  syntactic checks only, at most 8 addresses, at most 2 per network,
  labels are plain text and never links; newer profile wins, equal or
  older never replaces), node storage under `<data_dir>/tips/` with
  reload at startup, HTTP routes `POST /tips`,
  `GET /author/<hex>/tips`, `GET /tips`, HTTP gossip replication
  (WebSocket gossip carries tips too since 2026-12-15), "Support
  this author" section on the publication page (addresses as plain escaped text,
  never links), matching TypeScript mirror
  (`frontend/src/lib/tips.ts`, `scripts/tips_check.py` +
  `scripts/tips_harness.mjs` proving byte-identical content IDs and
  signatures with Python), "tip author" panel and writer's
  tip-address form in `frontend/src/App.tsx`, demo step 8, 27 tests,
  see `docs/TIPS.md`. Extended 2026-12-16 (post-v1.0 hardening),
  closing the recorded no-empty-profile limit: an empty address
  list is the signed retraction profile (same version 1, TID and
  signature; byte-identical empty profile proved by
  `scripts/tips_check.py`), so an author can retract every tip
  address at once instead of only replacing the last one — a newer
  empty profile replaces the stored one on the node and over HTTP
  and WebSocket gossip, replaying the pre-retraction profile
  cannot resurrect the addresses, a still-newer non-empty profile
  publishes again, the publication page and reader show the
  retraction warning, and the writer's two-step retract control
  (like publish) claims success only after reading the exact
  signed profile back from the node. Limits: an older node
  rejects an empty profile and keeps serving the old addresses,
  and a reader holding an old copy can still send to it. Honest limits stated in the doc: the signature
  proves the author key published the addresses, not that the author
  controls them; a mistyped but well-formed address is accepted, so
  readers must verify out-of-band before sending anything.
- [x] Optional encrypted posts: author sells the decryption key through
  their own channel. The commons stays free to read; the protocol
  never enforces a paywall.
  Implemented 2026-12-09: `cypherstack/encrypted.py` (signed envelope
  `cs1-enc-<sha256>`, Ed25519 signature over the CID, same trust model
  as posts; XSalsa20-Poly1305 via PyNaCl SecretBox, fresh random
  32-byte key per post, base64 nonce-prefixed ciphertext, 1 MiB cap;
  title and tags stay plaintext as a teaser, key never in the
  envelope and never sent to a node), node storage under
  `<data_dir>/encrypted/` with reload at startup, HTTP routes
  `POST /encrypted-post`, `GET /encrypted`, `GET /encrypted/<cid>`,
  HTTP gossip replication (WebSocket gossip carries encrypted posts
  too since 2026-12-15, except an envelope too large for one 1 MiB
  WebSocket message), locked entries on publication pages, locked
  post pages, and locked items in RSS/Atom (never the ciphertext), matching
  TypeScript mirror (`frontend/src/lib/encrypted.ts`, tweetnacl
  secretbox, byte-identical envelopes proved by
  `scripts/encrypted_check.py` + `scripts/encrypted_harness.mjs`),
  writer encrypt toggle with a one-time key box in
  `frontend/src/App.tsx`, reader locked cards with local unlock
  (decrypted body lives only in memory, never cached; the
  envelope itself joined the reader's offline cache 2026-12-16 —
  see the mobile/offline entry above), demo step 9,
  30 tests, see `docs/ENCRYPTED_POSTS.md`. Honest limits stated in
  the doc: the signature proves the author key published the
  ciphertext, not that the body is worth paying for; title and tags
  are public; a lost key means an unreadable body forever; a wrong
  key or a flipped bit fails decryption outright.

## v1.0 — The commons, stable

- [x] Internal adversarial review + multi-node emulation (the v1.0
  substitute, by maintainer decision 2026-12-15, for an external
  review and a hardware field test, neither of which will happen
  before v1.0). The internal review was done by a separate agent
  that did not write the code under review; its proven findings were
  fixed with regression tests. It is **not** an independent
  third-party review — same organisation and model, possibly shared
  blind spots — and that limit is recorded, not hidden; an external
  review remains welcome (package: `docs/EXTERNAL_REVIEW.md`) but is
  not a v1.0 gate. Emulation implemented 2026-12-15:
  `cypherstack/emulation.py` (real nodes gossiping posts and
  encrypted envelopes through a modelled network: seeded loss,
  delay, reordering, duplication, partitions that heal, offline
  nodes, in-flight tampering; every delivery through the real
  publish door), `scripts/emulate.py`, see
  `docs/EMULATION.md` for exactly what it proves
  (convergence, propagation, partition behaviour under modelled
  conditions) and does not prove (real networks, hardware,
  adversaries, scale, adoption). Extended 2026-12-16: the three
  signed statement kinds gossip through the same modelled network
  under their real gossip rules — tip profiles (newer-wins, a
  locally denied TID never advertised), key-revocation statements
  (per-slot seq, so a late commit still upgrades an uncommitted
  rotation after a partition heals), and author retract tombstones
  (the denylist does not suppress them; the retracted post
  disappears everywhere and is refused when re-offered) — landing
  through the real `publish_tips_status` /
  `publish_revocation_status` / `publish_retract_status` doors,
  with in-flight tampering injection for each kind and
  statement-aware convergence accounting (`held_statement_ids`);
  25 tests in `tests/test_emulation.py`. Still in-process
  emulation, not a wire test and not an independent review.
- [x] Protocol spec frozen at v1 with a compatibility guarantee for v1
  posts. Frozen 2026-12-15 by maintainer decision (SPEC §9): hybrid
  anti-spam protocol floor, author-signed retract tombstones, hybrid
  reliable time with optional signed receipts, revocation as
  implemented; future versions must still read and verify v1 posts,
  breaking changes need a new major version. The internal adversarial
  review + emulation substitute for an external review as the v1.0
  gate (not an independent third-party review — recorded limit).
- [ ] 100+ volunteer nodes across 20+ countries (measured by the
  signed peer directory, not by any central count).
- [x] Reproducible builds and signed releases for the node and frontend.
  Implemented 2026-12-09: `cypherstack/release.py` (SHA-256 manifest
  over the node, built frontend, docs and tests; Ed25519 signature
  over the canonical manifest bytes), `scripts/make_release.py`
  (builds the frontend, assembles `release/<version>/`, signs with
  the maintainer's key; `--init-key` creates the keypair) and
  `scripts/verify_release.py` (hash, missing/extra-file and signature
  checks; fails on a signature from any other key), 17 tests in
  `tests/test_releases.py` (incl. a double frontend build proving
  byte-identical output), see `docs/RELEASES.md`. Remaining step
  before the first signed release: the maintainer runs `--init-key`
  once and publishes `RELEASE_KEY.pub` — the tooling is ready, no
  key exists yet. The ceremony is the maintainer's own step, to run
  whenever he chooses; nobody generates the release private key on
  his behalf, and its absence does not block the independent review
  (reviewers use throwaway test keys). Step-by-step guide, including backup, verification,
  and lost/compromised-key procedures: `docs/INIT_KEY_CEREMONY.md`.
  Hardened 2026-12-15: the credential content scan's pattern search
  is gated per alternative (gate literals and run restrictions
  derived from the pattern itself, exact by construction, full
  pattern as fallback), cutting the scan of the largest shipped
  files several-fold without weakening detection — the naive
  search tried dozens of lookbehind-led alternatives at every
  byte and made whole-tree verification take minutes.
- [x] A public, volunteer-run status page showing network health
  (copies per post, node count) — computed from public gossip, never
  from tracking readers.
  Implemented 2026-12-15: `cypherstack/status.py` polls each
  operator-configured peer's public `GET /posts` gossip listing
  (bounded: 100 peers, 1 MiB listing cap, 10,000 CIDs per peer with
  truncation reported, duplicates counted once, malformed listings
  counted unreachable), node routes `GET /status` (static HTML, no
  JavaScript, nothing external) and `GET /status.json`, cached 60 s
  so requests cannot amplify into polling storms, plus
  `scripts/status_page.py` for a volunteer to regenerate and host a
  static page anywhere; 8 tests in `tests/test_status.py`, see
  `docs/STATUS_PAGE.md`. Extended 2026-12-16 (post-v1.0 hardening):
  the page also polls each peer's public `GET /encrypted` listing
  best-effort and counts copies per encrypted envelope (CID only —
  never ciphertext, title, or key), least-copied first, so a fragile
  single-copy envelope is no longer invisible; a failed or absent
  encrypted listing is reported as unknown coverage, never as zero,
  and never marks the node unreachable for posts. Extended again
  2026-12-16 (post-v1.0 hardening): the page also polls each peer's
  public `GET /retracts` listing best-effort and counts copies per
  author retract tombstone (by the retracted post or envelope CID
  it names), least-copied first, so a tombstone held by a single
  sampled node — as fragile as a single-copy post, since the
  retracted content can
  resurrect from peers that never saw it — is no longer invisible; a
  failed or absent retract listing is unknown coverage, never zero,
  and never marks the node unreachable for posts. Extended again
  2026-12-16 (post-v1.0 hardening): the page also polls each peer's
  public `GET /revocations` listing best-effort — now carrying the
  same per-statement summaries (author, kind, seq, RID) WebSocket
  gossip exchanges, beside the original author list — and counts
  copies per key revocation/rotation statement, least-copied first,
  so a statement held by a single sampled node — as fragile as a
  single-copy post, since a stolen or rotated key looks active again
  to everyone who never saw it if that node disappears — is no
  longer invisible; a failed listing, or an older peer whose listing
  carries no summaries, is unknown coverage, never zero, and never
  marks the node unreachable for posts. Extended again
  2026-12-16 (post-v1.0 hardening): the page also polls each peer's
  public `GET /tips` listing best-effort — now carrying the same
  per-profile summaries (author, `updated_at`, TID) WebSocket
  gossip exchanges, beside the original author list — and counts
  copies per author tip profile, least-copied first, so a profile
  held by a single sampled node — as fragile as a single-copy
  post, since the author's published support addresses vanish
  from the sampled network if that node disappears — is no longer
  invisible; counted by the public summary only, never a payment
  address, label, or signature; a failed listing, or an older
  peer whose listing carries no summaries, is unknown coverage,
  never zero, and never marks the node unreachable for posts; 27
  tests in `tests/test_status.py`. Honest limits stated on the
  page itself:
  a sample of configured peers, not a network census; listings are
  self-reported, so a lying or Sybil peer can inflate copy counts;
  unreachable nodes are counted, not hidden; no reader data exists
  anywhere in the path.
- [x] Deletion that sticks, local half (adversarial review
  2026-12-09, finding C2 — one of the four blockers before v1.0 is
  credible). Implemented 2026-12-12, local only: persistent
  `denylist.json` in the data directory (operator-deleted CIDs +
  pruned CIDs), refused at the store door, not re-fetched by HTTP
  gossip, refused on WebSocket gossip and direct publication,
  surviving restarts, fail-closed on a corrupt record, counts-only
  in `/info`, operator CLI `--delete-cid`/`--undelete-cid` (no HTTP
  delete endpoint, by design), see `docs/DELETION.md`. Extended
  2026-12-15 to encrypted envelopes and tip profiles: the denylist
  holds any content ID (`cs1-…`, `cs1-enc-…`, `cs1-tip-…`),
  `delete_content`/`undelete_content` and `--delete-cid` accept all
  three, denied envelopes are not even downloaded by HTTP gossip,
  copied-back files are unlinked at startup, the `/encrypted-post`
  and `/tips` doors answer refused-but-valid submissions exactly
  like stored ones (no deletion oracle), `/info` counts each kind;
  revocation statements are deliberately not deletable (hiding one
  would let a stolen key look active), and deletion stays per
  content ID — a different profile from the same author may still
  be stored. 18 tests in `tests/test_deletion.py`. The
  author-signed retract tombstone froze into spec v1 2026-12-15
  (see `docs/DELETION.md`); WebSocket gossip carries tombstones
  too since 2026-12-15 (retracted-CID summaries in hello/have,
  each side sends what the peer lacks, live push to subscribers,
  1,000-tombstone session cap, older peers without summaries sent
  none; the local denylist does not suppress a tombstone, which
  is the author's public statement, not the deleted content),
  7 tests in `tests/test_websocket_retract.py`. The reader caught
  up 2026-12-16: `frontend/src/lib/retract.ts` mirrors
  `cypherstack/retract.py` byte for byte (proved by
  `scripts/retract_check.py`), your own posts carry a two-step
  retract control, and the reader hides a still-served post only
  on a verified tombstone signed by that post's own author key —
  never on the node's listing alone — purging it from the offline
  cache; 3 tests in `tests/test_retract.py`. The Python author
  caught up 2026-12-16 (post-v1.0 hardening): retract was the one
  signed kind with no remote publish helper, so
  `publish_retract_statement()` now joins `publish_post()`,
  `publish_encrypted_post()`, `publish_tips()` and
  `publish_revocation_statement()` in `cypherstack/node.py`, with
  the same transport rules (verified TLS, `.onion` fails closed
  without a Tor proxy) instead of hand-rolled HTTP; True when the
  node holds the tombstone afterwards (newly stored or already
  known, so retries do not error), False for a forged or
  stranger-signed tombstone or an unreachable node; 2 more tests
  in `tests/test_retract.py` (5 total). Extended 2026-12-16
  (post-v1.0 hardening) to encrypted envelopes, closing the
  recorded "encrypted envelopes are not covered" limit: a
  tombstone's CID may be `cs1-enc-…` (same version 1, same
  RID/signature, tip-profile TIDs still not retract-able); a
  verifying node removes the held envelope, denies the CID,
  refuses re-admission after undelete or copy-back plus restart,
  and gossips the tombstone over HTTP and WebSocket; a stranger's
  pre-tombstone does not block the author's envelope and is
  replaced once the author's tombstone lands on a holder; the
  reader's own locked posts carry the two-step retract control
  and verified envelope tombstones hide/purge cached envelopes,
  remembered only after a node accepts your own. Limits: an older
  node rejects an envelope tombstone as invalid and keeps serving
  the envelope, downloaded copies and already-shared keys are
  unaffected, and one tombstone per CID means a stranger's
  pre-tombstone occupies the slot until the content is held;
  8 tests in `tests/test_retract_envelope.py`, byte-identical
  envelope tombstone proved by `scripts/retract_check.py`. Retract
  publish confirmed by read-back 2026-12-16 (post-v1.0 hardening),
  closing the false-retracted gap: both publish paths trusted the
  door's 200 alone, but a node holding a stranger's pre-tombstone
  for unseen content answers the author's own tombstone
  "present" while holding only the stranger's — which retracts
  nothing, and the post can still arrive and be served there —
  so the author was told "retracted" (and the reader hid the
  post and remembered the tombstone) for a retract no node held.
  `publish_retract_statement()` and the frontend `publishRetract`
  now claim success only after reading back a verified tombstone
  for the same CID signed by the same author, whatever the POST
  answered; any author-signed tombstone for the CID confirms
  (every attempt signs fresh, and an earlier landed attempt has
  already retracted it there), a forged submission, a stranger's
  or tampered tombstone served back, and a lying node confirm
  nothing, and the reader remembers/hides only on confirmation.
  Limit: confirmation proves only that this node served an
  author-signed tombstone back then, and a stranger-occupied slot
  still does not hold the author's tombstone until the node
  holds the content — publish to another node; tests in
  `tests/test_publish_helpers.py`. Of the other
  three blockers, key revocation/rotation is implemented below
  (2026-12-15), and anti-spam/reliable time froze hybrid into
  spec v1 the same day (protocol floor + local policy; local rule
  + optional signed receipts).
- [x] Key revocation/rotation (adversarial review finding C3 — a
  stolen key meant permanent impersonation). Implemented
  2026-12-15:
  `cypherstack/revocation.py` (signed statements, `cs1-rev-<sha256>`
  content ID, Ed25519 signature over the RID, same canonical-JSON
  trust model as posts/tips; `commit` pre-commitment to a successor
  key's SHA-256 hash published while the key is safe, `revoke`
  retiring the key with an optional successor; a rotation matching
  an earlier commitment is *committed*, any other revoke is recorded
  but labelled *uncommitted*; monotonic per-author `seq`, equal/older
  never replaces; far-future statements refused, F7/F8), node storage
  under `<data_dir>/revocations/` (newest commit + newest revoke per
  author, reload at startup), HTTP routes `POST /revocation`,
  `GET /author/<hex>/revocation`, `GET /revocations`, HTTP gossip
  replication, and — since 2026-12-15 — WebSocket gossip carriage
  (summaries in hello/have, each side sends what the other lacks or
  holds an older `seq` of, live push to subscribers, 1,000-statement
  session cap, older peers without summaries sent none), escaped
  revoked/rotated banner with successor link and
  committed/uncommitted label on the publication page, and — since
  2026-12-15 — frontend handling: `frontend/src/lib/revocation.ts`
  mirrors the Python module exactly (byte-identical statements and
  agreeing status resolution proven by
  `scripts/revocation_check.py`), the reader resolves each feed
  author's status in the browser from the verified statements
  (never trusting the node's own resolved status) and banners
  posts by revoked/rotated keys with the committed/uncommitted
  label, the successor key, and a reader-chosen follow-successor
  button (no hiding, no auto-follow), and the writer can publish a
  pre-commitment or revoke/rotate with a two-step confirm. 29 tests
  in `tests/test_revocation.py`, see `docs/REVOCATION.md`. Posts
  from a revoked key are not refused or deleted — revocation is a
  queryable status, never a takedown. Honest limits stated in the
  doc: a thief holding the key can also revoke/rotate (that is why
  pre-commitment exists), revocation never proves theft,
  `seq`/timestamps are author-asserted with no trusted time or
  transparency log, the reader's check is bounded to the loaded
  feed's authors against one node, seeded from the bounded
  per-browser memory of statements verified on earlier loads (no
  banner is not proof a key is active; an evicted or cleared
  memory can lose the banner again if no node answers — see the
  offline item above), and the frontend refuses
  non-safe-integer `seq` values Python would accept. Extended
  2026-12-16 (post-v1.0 hardening): revocation publish is
  idempotent and confirmed by read-back — re-publishing the exact
  statement a node already holds (same author/kind slot, same RID
  and signature) answers "present" / HTTP 200 with no state change
  and no WebSocket re-push, checked before the committed-final
  and `seq` rules, where before the door answered 400 and both
  publish paths told the author "no node accepted it" on a retry
  after a timeout even though the node held and served that very
  revoke; a different statement at an equal/lower `seq` stays
  "not_newer", a different later statement after a committed
  rotation stays "refused", a forgery stays "invalid". The Python
  helper `publish_revocation_statement` and the frontend
  `publishRevocation` now claim success only after reading the
  exact verified statement back from
  `GET /author/<hex>/revocation`, whatever the POST answered — so
  a retry also succeeds against an older node that 400s the replay
  but holds it, and a lying node answering 200 without holding it
  confirms nothing. Confirmation proves only that this node
  served it back then, never network-wide reach.
- [x] Anti-spam, local half (adversarial review finding C1 — free
  identities plus gossip amplification meant one spammer could fill
  every volunteer's disk). Implemented 2026-12-15, local policy
  only: `cypherstack/antispam.py` (per-author quota of 20 newly
  stored posts per sliding hour / 50 per sliding day, plain posts
  and encrypted envelopes sharing the quota; a new-author budget of
  100 brand-new author keys per sliding day bounding how fast fresh
  Sybil keys can each claim a full quota; pinned authors exempt;
  windows keyed on node-observed receipt time, never the
  author-asserted `created_at`, so backdating cannot evade them;
  quota consumed only by posts actually newly stored — invalid,
  already-present and denylist-refused posts consume nothing),
  enforced on every ingress path (direct HTTP, HTTP gossip pulls,
  WebSocket gossip both ways), silent at the door like local
  deletion (over-quota submissions get exactly the stored response,
  no quota oracle), policy + aggregate refusal count in `/info`,
  `run_node.py` flags (`--max-posts-per-author-hour`,
  `--max-posts-per-author-day`, `--max-new-authors-per-day`; values looser than the
  spec v1 protocol floor are clamped to the floor), 23 tests in `tests/test_antispam.py`, see
  `docs/ANTI_SPAM.md`. Still open from C1: the protocol-wide
  mechanism beyond the v1 protocol floor (proof-of-work /
  web-of-trust / stake) is a post-v1 option, not an undecided
  maintainer decision — Sybil identities are bounded, not
  eliminated, other nodes may accept what this node refuses, and
  there is no global takedown. Windows persist across restarts
  since 2026-12-16 (`admission.json` in the data directory,
  rewritten atomically on every admission; a corrupt state file
  resets the windows instead of bricking the node). Extended
  2026-12-16 (post-v1.0 hardening): the Python remote publish
  helpers caught up with the frontend's read-back rule —
  `publish_post`, `publish_encrypted_post` and `publish_tips`
  claimed success on the door's HTTP 200 alone, but those doors
  answer `{"stored": true}` for a valid document local policy
  silently drops (quota, denylist, pruning, or a tip profile at
  least as new already stored, including a replayed
  pre-retraction profile), so a Python author was told "published"
  for content the node never held; the helpers now return True
  only after reading the exact signed document back (verified,
  same content ID and signature, same TLS/Tor transport rules),
  (the revocation helper joined the read-back rule later the
  same day, for the opposite failure — see the key revocation
  item above — and the retract helpers joined it too, because a
  stranger's pre-tombstone makes its door answer 200 without
  holding the author's tombstone — see the deletion item above).
  Extended again 2026-12-16 (post-v1.0 hardening) to the
  opposite failure for posts, envelopes and tip profiles: both
  publish paths read back only after a `200`, so a document that
  landed before its POST answer was lost — or that an
  older/stricter node answered non-`200` while already holding
  it — was falsely reported "not published", for a tip-profile
  retraction a safety-relevant false negative and for an
  encrypted post an invitation to republish into a fresh
  envelope and key. The read-back is now the whole verdict for
  every kind in both paths (the frontend `publishTips` owns its
  confirmation in `lib/api.ts` like `publishRevocation` /
  `publishRetract`, returning the exact verified profile served
  back, which is also the only profile the reader remembers);
  a forged, superseded or silently dropped document still
  confirms nothing. Confirmation proves only that this node
  served it back then, never network-wide reach; tests in
  `tests/test_publish_helpers.py`, frontend paths pinned by
  `scripts/publish_check.py` (35 assertions, which also pin the read-path trust boundary: a lying node's same-CID forgery is dropped in the client and never displaces the genuine cached post or envelope).

- [x] Reliable time, local half (adversarial-review open question 4
  — the author-asserted `created_at` controlled feed order and
  pruning eligibility, so future-dating pinned a post above
  earlier arrivals, backdating got it age-pruned on arrival, and
  future-dating evaded age pruning). Implemented 2026-12-15, local
  policy only: `cypherstack/timekeeping.py` plus a persisted
  node-observed `first_seen` receipt record (`first_seen.json`
  beside `denylist.json`, recorded on first successful store,
  never refreshed by re-put/gossip, removed on deny/prune;
  pre-existing posts stamped at load time, a corrupt record
  resetting conservatively instead of bricking the node — unlike
  the fail-closed denylist, forgetting a receipt time only delays
  pruning). Ordering uses effective time
  `min(created_at, first_seen)`, so a future-dated post cannot pin
  above earlier arrivals while an honest old post keeps its claimed
  date; pruning age is measured from `first_seen` alone, so
  backdating cannot trigger instant age-pruning and future-dating
  cannot evade it past receipt + `max_age`; policy + tracked count
  (never per-post times) in `/info`, 16 tests in
  `tests/test_reliable_time.py`, see `docs/RELIABLE_TIME.md`. Still
  open from open question 4: protocol-wide trustworthy time
  (transparency log) is a post-v1 option, not an undecided
  maintainer decision — different nodes order differently, the
  claimed date is still displayed, encrypted envelopes/tip
  profiles are not covered (by design — newer-wins is signed
  protocol semantics), and there is no consensus time. Encrypted
  envelopes joined the rule 2026-12-16: same first-seen record,
  author listings and the publication page/RSS/Atom order by
  effective time (the renderer previously re-sorted by the claim),
  4 more tests in `tests/test_reliable_time.py` (23 total).
  Reader side closed 2026-12-16: the Python `Feed` and the
  TypeScript frontend keep their own local first-seen record and
  order by effective time (frontend record in localStorage, capped
  at 1,000 sightings; offline-cache eviction uses it too), 3 more
  tests in `tests/test_reliable_time.py` (19 total), see
  `docs/RELIABLE_TIME.md`. Search closed 2026-12-16: equal-score
  search ties (plain and encrypted, node and reader) break by
  effective time from the same record — the last claim-ordered
  surface — with claim-order fallback when no record is passed,
  5 more tests in `tests/test_search.py` (34 total).

## After v1.0 — the site its own nodes sustain (design + proof of concept)

A reader who installs nothing should be able to read CypherStack in a
plain browser with no central server anywhere: volunteer mirrors of
the signed posts, then a small identical shell that verifies hashes
and signatures in the reader's own browser, a local cache, and only
much later — optionally — a chain-registered name pointing at a
hash. Somebody serves each visit; nobody is the center. The signed
static mirror runs today (`cypherstack/mirror.py`,
`scripts/mirror_demo.py`, 20 tests); the verifying shell, cache, and
any name wait for a real volunteer network, and are labelled unbuilt
until then. Full design and honest limits:
[`docs/NODE_SUSTAINED_SITE.md`](docs/NODE_SUSTAINED_SITE.md).

0.2.1 (2026-12-18) ships the fixes accumulated since 0.2.0 plus a
hostile-input and response-speed round: nested or giant JSON
refused cleanly at every boundary, bounded reads for a node's and
the app's own files, the receipt record journaled (ingest no
longer quadratic), phrase search bounded, and mirror pages
verified byte for byte against the signed posts. The mirror stays
a proof of concept with no live network behind it.

## Principles that do not change

- No central server, no accounts, no logs, no global takedown.
- No tracking of readers or authors, ever.
- Moderation stays client-side: readers filter their own feeds.
- Paid features never gate reading. The commons stays free.
