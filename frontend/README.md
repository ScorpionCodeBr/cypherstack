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
answers, the reader shows labelled demo posts (generated at runtime
with real signatures) so the UI works standalone.

## What lives where

- `src/lib/crypto.ts` — Ed25519 identity, CID computation, signing and
  verification (browser mirror of the Python reference library).
- `src/lib/api.ts` — volunteer-node HTTP client.
- `src/lib/demoPosts.ts` — runtime-generated demo posts for offline use.
- `src/lib/markdown.ts` — tiny dependency-free Markdown renderer.
- `src/App.tsx` — reader feed, writer, identity panel, follow/block.
- `src/index.css` — dark, neon, terminal-inspired styling.
