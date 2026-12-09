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
  `docs/PEER_DIRECTORY.md`.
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
  `docs/STORAGE_PRUNING.md`.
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
  24 tests, see `docs/SEARCH.md`.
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
- [ ] Mobile-friendly reader; offline reading of already-fetched posts.
- [ ] Independent security review of the crypto and the threat model.

## v0.4 — Voluntary support for authors (design only today)

- [ ] Author-published payment addresses (e.g. cryptocurrency) for
  voluntary tips — no central payment processor, no platform cut.
- [ ] Optional encrypted posts: author sells the decryption key through
  their own channel. The commons stays free to read; the protocol
  never enforces a paywall.

## v1.0 — The commons, stable

- [ ] Protocol spec frozen at v1 with a compatibility guarantee for v1
  posts.
- [ ] 100+ volunteer nodes across 20+ countries (measured by the
  signed peer directory, not by any central count).
- [ ] Reproducible builds and signed releases for the node and frontend.
- [ ] A public, volunteer-run status page showing network health
  (copies per post, node count) — computed from public gossip, never
  from tracking readers.

## Principles that do not change

- No central server, no accounts, no logs, no global takedown.
- No tracking of readers or authors, ever.
- Moderation stays client-side: readers filter their own feeds.
- Paid features never gate reading. The commons stays free.
