# CypherStack Architecture (v0.1)

## 1. The one picture that matters

```
  ┌─────────────┐   sign locally    ┌──────────────────┐
  │   AUTHOR    │ ────────────────► │  VOLUNTEER NODE  │
  │ (browser /  │  POST /post       │  store + HTTP    │
  │  Python CLI)│                   │  no logs, no     │
  └─────────────┘                   │  accounts        │
        ▲                         └──────┬───────────┘
        │ no account,                    │ gossip: GET /posts,
        │ no server                      │ GET /post/<cid>
        │ knows you                      ▼
  ┌─────────────┐              ┌──────────────────┐
  │   READER    │ ◄────────────│  VOLUNTEER NODE  │
  │ (browser)   │  GET /post   │  (another        │
  │ local feed, │              │   country)       │
  │ local filters│             └──────────────────┘
  └─────────────┘
        │
        │ the same post, verified by signature,
        │ served by ANY node that holds it
        ▼
  ┌─────────────┐
  │  VOLUNTEER  │  ...as many as the commons can sustain.
  │  NODE n     │  No node is special. No node is required.
  └─────────────┘
```

There is no box in this diagram labelled "CypherStack HQ", because
there is none. The project ships code, not a service.

## 2. Components

### 2.1 Frontend — `frontend/` (React + TypeScript + Vite)

The reader/writer. Runs entirely in the browser:

- **Identity** (`src/lib/crypto.ts`): Ed25519 keypair via `tweetnacl`,
  generated and stored only in `localStorage`. Private key never
  leaves the device. Import/export by hex backup string.
- **Signing** (`src/lib/crypto.ts`): canonical JSON → SHA-256 (WebCrypto)
  → CID → Ed25519 signature over the CID. Byte-compatible with the
  Python reference library.
- **Node client** (`src/lib/api.ts`): plain `fetch` against a volunteer
  node (`GET /posts`, `GET /post/<cid>`, `POST /post`). In dev mode the
  Vite server proxies `/node` to a local node on port 8777.
- **Feed & filters** (`src/App.tsx`): follows and blocks stored locally;
  client-side keyword/author filtering; verification badge per post
  (signature re-checked in the browser before display).
- **Tips** (`src/lib/tips.ts`, `src/App.tsx`): an author's signed tip
  profile is fetched from the node and verified in the browser before
  any address is shown ("tip author" on every post); the writer
  publishes their own addresses from the Write tab. See
  `docs/TIPS.md`.
- **Encrypted posts** (`src/lib/encrypted.ts`, `src/App.tsx`): a locked
  post's body is encrypted in the browser with a fresh random key
  before publishing (the key is shown once to the author, never sent
  to the node); a reader who holds the key decrypts locally, in
  memory — the key is never sent anywhere and the decrypted body is
  never cached. See `docs/ENCRYPTED_POSTS.md`.
- **Retract** (`src/lib/retract.ts`, `src/App.tsx`): your own
  posts carry a two-step retract control that signs a tombstone
  locally and publishes it (`POST /retract`); on load, a post the
  node still serves is hidden — and purged from the offline cache
  — only when a fetched or remembered tombstone verifies and is
  signed by that post's own author key, never on the node's
  listing alone; verified tombstones persist in the reader cache
  (`cypherstack.retracts.cache`, re-verified on every use), so a
  later unreachable node or failed listing cannot resurrect the
  post here. See `docs/DELETION.md`.
- **Offline fallback**: if no node answers, the reader shows the
  posts it already fetched, from a local cache labelled with its age
  (`offline — showing N cached post(s) from <date>`); with no cache
  either, it shows labelled demo posts, generated at runtime with
  real signatures, so the UI works standalone. See
  `docs/MOBILE_AND_OFFLINE.md`.

### 2.2 Core library — `cypherstack/` (Python reference implementation)

The protocol in its cleanest form, and the authority the frontend
mirrors:

| Module        | Responsibility                                          |
| ------------- | ------------------------------------------------------- |
| `identity.py` | Ed25519 identity: generate, restore, sign, verify.      |
| `post.py`     | Signed post, canonical form, CID, verification.         |
| `store.py`    | Directory-backed content-addressed store (verify at the door). |
| `node.py`     | Volunteer node: store + HTTP/WebSocket API + gossip client. |
| `websocket.py` | Stdlib-only RFC 6455 framing for WebSocket gossip (`GET /gossip`). |
| `sync.py`     | Gossip replication: pair sync, network-wide sync.       |
| `feed.py`     | Reader feed: follows, chronological order, local filters. |
| `tips.py`     | Voluntary author tips: signed tip profiles, address validation. |
| `encrypted.py` | Optional encrypted posts: signed XSalsa20-Poly1305 envelopes, key parsing. |

### 2.3 Volunteer node — `scripts/run_node.py`

One command, one node:

```
python scripts/run_node.py --name node-berlin --port 8777 --peer http://<other-node>:8777
```

- Stores verified posts on disk (`./data` by default).
- Serves the HTTP API from `node.py` (`/info`, `/posts`, `/post/<cid>`,
  `POST /post`, `POST /sync`) plus WebSocket gossip (`GET /gossip`).
- Gossips with peers every 60 s (configurable) — over HTTP, or over
  one WebSocket connection per `ws://` / `wss://` peer, with live push
  to subscribed peers (see `docs/WEBSOCKET_GOSSIP.md`).
- **Logs nothing by default**: the HTTP handler overrides
  `log_message` to a no-op. No IPs, no user agents, no access log.

### 2.4 No central database — by design

There is no database server in this architecture. The "database" is
the union of all volunteer nodes' content-addressed stores, described
in `docs/DECENTRALIZED_DB.md`. Each post is a file named by its hash;
replication is gossip; durability is redundancy.

## 3. Data flow

### Publishing

1. Author writes Markdown in the browser (or builds a `Post` in Python).
2. The client computes the CID and signs it with the local private key.
3. The signed post is `POST`ed to any one volunteer node.
4. The node verifies (hash + signature) and stores it, or rejects it.
5. Gossip spreads it to peers within a few rounds.

### Reading

1. The reader's client asks a node for its CID list, fetches the posts.
2. Every post is re-verified in the browser before display.
3. The local feed applies the reader's follows and blocks.
4. If the node disappears, the reader points the client at another
   node — the posts are the same, because the CIDs are the same.

## 4. Trust model (short version)

| What you trust | Why you can |
| -------------- | ----------- |
| The author's public key | It is the byline; the signature proves authorship. |
| The hash (CID) | Recomputing it proves the content is unchanged. |
| Your own device | It holds your private key; nothing else does. |
| Nobody else | Nodes can be malicious, lazy, or seized — a bad node can withhold a post, but it cannot forge one, and another node can serve it instead. |

Full threat model: `docs/ANONYMITY.md`.

## 5. Failure modes

- **A node goes down.** Readers use another node. Posts are replicated.
- **All known nodes go down.** Posts survive on disk and return when
  any node restarts; authors can re-publish from their own copies.
- **A node is seized.** It holds public posts and no reader data — there
  are no accounts, no logs, no IP history to seize.
- **A node serves a forged post.** Verification rejects it everywhere.
- **An author loses their key.** The pseudonym is unrecoverable; old
  posts remain readable and verifiable forever.
- **The network partitions.** Each side keeps its posts; gossip heals
  the split when connectivity returns.

## 6. What v0.1 deliberately does not have

- No search index (readers browse followed authors and the local feed).
- No comments, likes, or private messages.
- No payments enforced by the protocol (see `docs/SPEC.md` §8).
  Voluntary tips are implemented since v0.4: authors publish signed
  payment addresses, readers tip them directly, no processor, no cut
  (see `docs/TIPS.md`). Optional encrypted posts are implemented since
  v0.4 too: an author locks a post's body behind a key they sell or
  share through their own channel, while the title stays public (see
  `docs/ENCRYPTED_POSTS.md`) — but the protocol never checks a
  payment and never polices the key.
- No Tor onion-service support yet (nodes are Tor-friendly by design:
  plain HTTP, no cookies, no fingerprinting headers — see Roadmap).
- No automated node discovery (peers are configured manually; a
  signed, volunteer-maintained peer directory is a Roadmap item).

## 7. Running it all

```bash
# 1. Python core + demo
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest tests/ -v
.venv/bin/python scripts/demo.py

# 2. A volunteer node
.venv/bin/python scripts/run_node.py --name my-node --port 8777

# 3. The frontend (talks to the node above via the dev proxy)
cd frontend && npm install && npm run dev   # http://localhost:5173
```
