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

In the app, the node URL is editable in the toolbar. If no node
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
- `src/lib/demoPosts.ts` — runtime-generated demo posts for offline use.
- `src/lib/markdown.ts` — tiny dependency-free Markdown renderer.
- `src/App.tsx` — reader feed, writer, identity panel, follow/block.
- `src/index.css` — dark, neon, terminal-inspired styling.
