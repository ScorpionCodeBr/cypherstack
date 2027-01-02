![CypherStack logo](assets/logo.png)

# CypherStack — The Uncensorable Substack

[![License: MIT](https://img.shields.io/github/license/ScorpionCodeBr/cypherstack)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/ScorpionCodeBr/cypherstack)](https://github.com/ScorpionCodeBr/cypherstack/stargazers)
[![CI](https://github.com/ScorpionCodeBr/cypherstack/actions/workflows/ci.yml/badge.svg)](https://github.com/ScorpionCodeBr/cypherstack/actions/workflows/ci.yml)

**A Substack no one can shut down.** Writers publish under a cryptographic
key, not a name. Readers follow authors by public key, not by account.
Volunteer nodes around the world store and replicate every post, so a
post survives its author, its origin node, and any attempt to delete it.

> **Ideas are not crimes. Anonymity is a shield, not a mask.**
> **No one should be attacked for an idea itself.**

No company. No central server. No accounts. No logs. No global takedown
switch. Just keys, hashes, and volunteers.

- 📜 **[Read the Manifesto](docs/MANIFESTO.md)** — why this exists.
- 📐 **[Protocol Spec](docs/SPEC.md)** · **[Architecture](docs/ARCHITECTURE.md)** · **[Decentralized DB](docs/DECENTRALIZED_DB.md)**
- 🕶️ **[Anonymity & Threat Model](docs/ANONYMITY.md)** — honest limits included.
- 🔒 **[TLS for nodes](docs/TLS.md)** — HTTPS via reverse proxy or built-in, with copy-paste configs.
- ⚖️ **[Jurisdiction Model](docs/JURISDICTION.md)** — no centre to seize.
- 🗺️ **[Roadmap](ROADMAP.md)** — what v0.2, v0.3, and v1.0 add.
- 📰 **[Publication pages & RSS/Atom](docs/PUBLICATIONS.md)** — a stable
  page and a standard feed per author key, for any feed reader.
- 📱 **[Mobile reader & offline reading](docs/MOBILE_AND_OFFLINE.md)** —
  responsive layout with thumb-sized targets, and already-fetched
  posts cached locally so the reader works with no connection.
- 💸 **[Voluntary tips for authors](docs/TIPS.md)** — authors publish
  signed payment addresses and readers tip them directly, or pay by
  any means the two sides agree on outside the protocol, fiat
  included. The platform never pays authors, processes nothing, and
  takes no cut.
- 🔐 **[Optional encrypted posts](docs/ENCRYPTED_POSTS.md)** — an author
  locks a post's body behind a key they sell or share through their own
  channel; the title stays public, the node never sees the key.
- 🌐 **[A site for plain browsers, sustained by its own nodes](docs/NODE_SUSTAINED_SITE.md)**
  — how a reader who installs nothing reads this with no central
  server: somebody serves each visit, nobody is the center. Design,
  honest limits, and a signed-mirror proof of concept that runs today.

## Download — the installed app (0.2.1)

**[scorpioncodebr.github.io/cypherstack](https://scorpioncodebr.github.io/cypherstack/)**
— a Portuguese-first Windows 11 installer, nothing to pre-install,
no account, no terminal: the reader and your own local node in one
program window, network **off by default**. The site carries the
installer's size and SHA-256, and explains the SmartScreen warning
(the installer is unsigned for now) before you meet it. A single-file
`cypherstack.pyz` is there too, for people who already have Python
with PyNaCl.

Honest shape of it: the installed app listens only on your own
computer, so it is a client of the network, not a public node. Two
apps on different machines meet through a reachable volunteer node
both add by address; there is no automatic discovery, no bundled
bootstrap, and no live volunteer network yet. Running a public node
remains the technical path below.

## How it works — in 3 steps

1. **Create an identity.** One click generates an Ed25519 keypair in your
   browser. Your public key is your pseudonym (`anon-e9e23c048349`). No
   name, no email, no account — the private key never leaves your device.
2. **Write and sign.** Your post is signed locally and published to a
   volunteer node as a content-addressed document (`cs1-<sha256>`). The
   node can verify it; it cannot edit it.
3. **The network remembers.** Volunteer nodes gossip the post to each
   other. Even if you go offline — even if the first node disappears —
   readers still read your post from any other node.

```text
author (key only) ──sign──► volunteer node ──gossip──► volunteer nodes worldwide
                                                              │
reader ◄── verified post ─────────────────────────────────────┘
```

## Try it (under 5 minutes)

Requires Python 3.10+ (and Node.js 20+ only if you want the frontend).

```bash
git clone https://github.com/ScorpionCodeBr/cypherstack.git
cd cypherstack

# 1. Run the tests and the end-to-end demo
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest tests/ -v
.venv/bin/python scripts/demo.py

# 2. Run a volunteer node
.venv/bin/python scripts/run_node.py --name my-node --port 8777

# 3. Run the frontend (in another terminal)
cd frontend && npm install && npm run dev   # http://localhost:5173
```

The demo proves the core promise in one run:

```text
1. Anonymous author creates an identity (locally, in seconds)
2. Author publishes a signed post to one volunteer node
3. Post replicates across 3 volunteer nodes (gossip sync)
4. Author and origin node go offline
5. Reader still reads the post from a surviving node
6. A new node joins late — it never saw the author, yet serves the post
7. Tamper check: a forged copy is rejected by every node

DEMO PASSED
The idea outlived its author, its origin node, and a forgery attempt.
```

## Run a volunteer node

You are the infrastructure. One command, no account, no logs:

```bash
.venv/bin/python scripts/run_node.py --name node-berlin --port 8777 \
    --peer http://<another-node>:8777
```

See the [operator guide](docs/DECENTRALIZED_DB.md#6-volunteer-node-operator-guide).
For a public node, serve HTTPS — [TLS guide](docs/TLS.md) with a
copy-paste Caddyfile/nginx config, or `--tls-cert`/`--tls-key` for
built-in TLS. A node is tiny — a spare laptop, a VPS, a Raspberry Pi
is enough. The network needs *many* small nodes more than a few big
ones.

## What v0.1 is — and is not

| v0.1 has | v0.1 does NOT have |
| -------- | ------------------ |
| Anonymous Ed25519 identities, local key storage | Paid subscriptions (design only — see `docs/SPEC.md` §8) |
| Signed, content-addressed posts (SHA-256 CID) | Comments, likes, private messages |
| Volunteer nodes with gossip replication | Global search index |
| Reader feed with follow / block, client-side filters | Tor onion-service support (done in v0.2 — see [`docs/TOR.md`](docs/TOR.md)) |
| React frontend + Python reference library, both tested | Any central server, account, or log |

**Status:** v0.2 done, and v0.3 is nearly done: full-text search over
the local store is done (client-side index, no central search server
— see [`docs/SEARCH.md`](docs/SEARCH.md)); publication pages and the
RSS/Atom bridge per author are done too (stable page per author key,
`GET /author/<hex>/feed.xml` and `/atom.xml` — see
[`docs/PUBLICATIONS.md`](docs/PUBLICATIONS.md)); the mobile reader
and offline reading are done too (responsive layout with 44px touch
targets, and already-fetched posts cached locally so the reader keeps
working with no connection — see
[`docs/MOBILE_AND_OFFLINE.md`](docs/MOBILE_AND_OFFLINE.md)). Only the
independent security review is left in v0.3. The first v0.4 item is
done as well: voluntary tips for authors (signed payment addresses,
no processor, no cut — see [`docs/TIPS.md`](docs/TIPS.md)); the second
is done too: optional encrypted posts (signed envelope, body locked
behind a key the author sells or shares through their own channel,
title public, node never sees the key — see
[`docs/ENCRYPTED_POSTS.md`](docs/ENCRYPTED_POSTS.md)).
Local deletion that sticks is implemented too: an operator-deleted
post, encrypted envelope, or tip profile (and any pruned post or envelope) is
remembered persistently and gossip cannot resurrect it
(see [`docs/DELETION.md`](docs/DELETION.md)).
Author retract is implemented in the reader too: your own posts
and locked envelopes carry a retract control that signs a
tombstone locally and publishes it to the node, and the reader
hides content only when a fetched or remembered tombstone
verifies and is signed by that content's own author key — a
stranger's tombstone hides nothing, and a verified retraction is
remembered locally so a later node still serving the content
cannot resurrect it in this browser. Envelope tombstones are a
backward-compatible extension: an older node rejects one as
invalid and keeps serving the envelope, and retracting an
envelope does not unshare a key already sold or shared (see
[`docs/DELETION.md`](docs/DELETION.md)).
Key revocation and rotation are implemented end to end too: an
author can pre-commit to a successor key while safe and later
revoke or rotate, readers see a verified committed/uncommitted
banner on posts from a retired key, and revocation is a warning,
never a takedown (see [`docs/REVOCATION.md`](docs/REVOCATION.md)).
Statements the reader has verified are remembered in a bounded
local cache, so the banner survives a reload with no node
reachable; the memory is per-browser, and no banner never proves
a key is active. Verified tip profiles are remembered the same
way, so the tip panel — including a signed empty retraction
profile — survives offline, and a stale node still serving
older addresses cannot resurrect retracted ones in this
browser.
A public network-status page is implemented too: any node serves
`GET /status` (copies per post, per encrypted envelope — envelope
CIDs only — per author retract tombstone, per key
revocation/rotation statement — public author/kind/seq/RID summary
only — and per author tip profile — public author/updated_at/TID
summary only, never a payment address — unknown coverage shown as
unknown, never zero, and sampled
node count, computed from public gossip listings, never from
tracking readers), and any
volunteer can regenerate a static copy with `scripts/status_page.py`
— see [`docs/STATUS_PAGE.md`](docs/STATUS_PAGE.md).
860 Python tests passing; the frontend production build passes. The
protocol is implemented in Python and in TypeScript. It has had an
internal adversarial review (by a separate agent that did not write
the code under review — not an independent third-party review, a
recorded limit) and a multi-node emulation on one machine (posts,
encrypted envelopes, and signed statements — tip profiles,
revocations, retract tombstones — through loss, delay, reordering,
and partitions that heal; see
[`docs/EMULATION.md`](docs/EMULATION.md) for what that proves and
what it does not). It has not had an independent security review
yet — see [`ROADMAP.md`](ROADMAP.md).

**Honest limits:** CypherStack does not protect against endpoint
compromise, writing-style fingerprinting, or a global passive
adversary — and node traffic without TLS is observable, so use TLS
([`docs/TLS.md`](docs/TLS.md)) or Tor when that matters. Read
[`docs/ANONYMITY.md`](docs/ANONYMITY.md) before relying on it for
anything high-stakes.

## Contribute — in 3 steps

1. **Run it.** Follow "Try it" above and run the demo. If anything
   fails or confuses you, that is already a useful issue.
2. **Pick a starter task.** See [`GOOD_FIRST_ISSUES.md`](GOOD_FIRST_ISSUES.md)
   — small, well-scoped tasks with acceptance criteria and exact file
   pointers. No permission needed; no account required.
3. **Open a pull request.** One change per PR, tests included, English
   only. Full rules: [`CONTRIBUTING.md`](CONTRIBUTING.md).

You can also help without code: run a node, write a post, review the
protocol, break it and tell us how. See
[`CONTRIBUTING.md`](CONTRIBUTING.md) for all the ways in.

## Security

Found a flaw? See [`SECURITY.md`](SECURITY.md) for how to report it
responsibly. Do not open a public issue for a vulnerability.

Independent reviewers: [`docs/EXTERNAL_REVIEW.md`](docs/EXTERNAL_REVIEW.md)
is the review package — scope, threat model, reading list, code map,
exact commands to run everything, what to review first (anti-spam,
deletion that sticks, key revocation, reliable time), a copy-paste
adversarial prompt for a human reviewer or another AI, the criterion
for a valid finding (a reproducible proof), possible reviewer
channels, and the prior self-review's findings to verify. The
independent review is the project's next milestone; no independent
review has been done yet.

## Releases

The release tooling is reproducible and signing-ready: every release
directory ships a `manifest.json` with the SHA-256 of every file,
signed with the maintainer's Ed25519 release key. No signed release
exists yet — the maintainer still has to run the one-time
[`--init-key` ceremony](docs/INIT_KEY_CEREMONY.md) and publish
`RELEASE_KEY.pub`. Once a signed release exists, verify it with
`python scripts/verify_release.py release/0.1.0 --pubkey-file RELEASE_KEY.pub`
— it fails on any changed, missing, or extra file, and on a signature
from any other key. Full details: [`docs/RELEASES.md`](docs/RELEASES.md).

## License

MIT — see [`LICENSE`](LICENSE).
