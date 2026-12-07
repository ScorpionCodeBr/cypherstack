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

- [ ] Tor onion-service support for nodes; `.onion` peer addresses.
- [ ] Signed, volunteer-maintained peer directory (no central registry:
  a signed list any node may publish and any reader may choose).
- [ ] Node HTTP API over TLS by default (reverse-proxy guide + examples).
- [ ] Gossip over WebSocket for faster propagation.
- [ ] Storage pruning policy: community archives + opt-in expiry, so
  nodes can run forever without unbounded disk growth.
- [ ] Cross-implementation interop test: a post created by the Python
  library verifies in the TypeScript frontend and vice versa, in CI.

## v0.3 — Make it usable daily

- [ ] Full-text search over the local store (client-side index, no
  central search server).
- [ ] Publication pages: a stable, shareable page per author key.
- [ ] RSS/Atom bridge per author, so existing readers can subscribe
  with tools they already use.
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
