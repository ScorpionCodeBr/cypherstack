# CypherStack frontend

React + TypeScript + Vite. The reader/writer for the CypherStack
protocol. Keys stay in the browser; posts are signed locally and
published to volunteer nodes.

## Run

```bash
npm install
npm run dev      # http://localhost:5173
npm run build    # type-check + production build
npm run preview  # serve the production build
```

## How it connects to a node

In dev mode, Vite proxies `/node` to a local volunteer node on
`http://127.0.0.1:8777`. Start one first:

```bash
# from the repo root
.venv/bin/python scripts/run_node.py --name my-node --port 8777
```

Served over http(s), the reader's node is its own origin: the
installed app's embedded node serves the reader and the node API
from the same place, so nobody types an address to read or write.
Pointing the reader at another node lives in Identity → Advanced,
and an explicitly chosen address persists (`src/lib/nodeUrl.ts`).
When the same origin also answers `GET /app/network` (the embedded
app backend), a Network page appears: off by default, a plain
warning about the IP address connecting reveals before it is turned
on, peer addresses pasted person to person, sync state, and errors
in plain words. Where no such backend answers, the page simply does
not exist. If no node
answers, the reader shows the posts it already fetched, from a local
cache labelled with its age — and, with no cache either, labelled demo
posts (generated at runtime with real signatures) so the UI works
standalone. See [`docs/MOBILE_AND_OFFLINE.md`](../docs/MOBILE_AND_OFFLINE.md).

## What lives where

- `src/lib/crypto.ts` — Ed25519 identity, CID computation, signing and
  verification (browser mirror of the Python reference library).
- `src/lib/api.ts` — volunteer-node HTTP client.
- `src/lib/tips.ts` — voluntary author tips (signed tip profiles,
  same content IDs, signatures, and validation as the Python
  library) — see `docs/TIPS.md`.
- `src/lib/encrypted.ts` — optional encrypted posts (signed envelopes,
  XSalsa20-Poly1305 via tweetnacl secretbox, byte-identical to the
  Python library) — see `docs/ENCRYPTED_POSTS.md`.
- `src/lib/revocation.ts` — key revocation and rotation (signed
  pre-commitment/revoke statements, status resolved in the browser
  from the verified statements, byte-identical to the Python
  library) — see `docs/REVOCATION.md`.
- `src/lib/retract.ts` — author-signed retract tombstones (signed
  locally for your own posts, verified in the browser before a
  post is hidden, byte-identical to the Python library) — see
  `docs/DELETION.md`.
- `src/lib/offline.ts` — offline cache of already-fetched posts
  (localStorage, 200 posts / ~1 MiB, newest first).
- `src/lib/demoPosts.ts` — runtime-generated example posts for offline
  use, in the reader's language, claiming only what is true today.
- `src/lib/i18n.ts` — every word the interface shows. Brazilian
  Portuguese by default, English second; plain words in the common
  path, technical names in Advanced. No UI string lives elsewhere.
- `src/lib/network.ts` — the embedded app's `/app/network` panel
  client (fixed contract; hidden where no backend answers).
- `src/lib/markdown.ts` — tiny dependency-free Markdown renderer.
- `src/App.tsx` — guided first opening, reading, following, local
  search, writer, network panel, identity and Advanced.
- `src/index.css` — deep near-black brand rail, clean white page,
  serif reading type; the logo's pink and cyan only as a thread.
