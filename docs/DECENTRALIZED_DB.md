# The Decentralized Database

CypherStack has no database server. This document explains what replaces
it, how a post survives, and how to run a node that keeps the commons
alive.

## 1. The database is the network

In a centralized platform, the database is one thing in one place,
owned by one company. In CypherStack, the database is a *property of
the network*: the union of every volunteer node's store. No node holds
a privileged copy; no node is the "master". A post exists if at least
one node holds it, and it is *durable* if many nodes hold it.

```
centralized:   posts ──► [ ONE database ] ──► readers
               (seize it, and everything is gone)

cypherstack:   posts ──► [ node ] [ node ] [ node ] [ node ] ...
                        ▲ gossip ▲ gossip ▲ gossip
               (seize one, and nothing is gone)
```

## 2. Content addressing

Every post is stored under its content ID:

```
cs1-<sha256 of the canonical post body>
```

- The filename *is* the address. `cs1-398e…f504.json` contains exactly
  the post whose hash is `398e…f504`.
- Two nodes holding the same CID hold the same post — byte for byte,
  or verification fails. There is nothing to reconcile, no merge
  conflict, no "which version is right".
- A reader asking for a CID either gets the post or gets nothing.
  A node cannot silently serve an edited post: the hash would not
  match, and the reader's client rejects it.

This is the same idea behind Git objects, IPFS CIDs, and BitTorrent
info-hashes — applied to publishing.

## 3. Replication: gossip

Replication is deliberately boring:

1. Each node keeps a list of peer URLs (configured by the operator).
2. Every round (default 60 s), a node asks each peer: "what CIDs do
   you have?" (`GET /posts`). A `ws://` / `wss://` peer instead runs
   one WebSocket exchange (`GET /gossip`) that carries the whole
   round in both directions at once — and a peer may subscribe to
   receive new posts pushed live the moment they are published; see
   `docs/WEBSOCKET_GOSSIP.md`.
3. For each CID it lacks, it fetches the post (`GET /post/<cid>`) and
   stores it — **only after verifying the signature and the hash**.
   A malicious or buggy peer cannot inject a forgery; it is dropped
   at the door.
4. The next round, this node offers the new post to *its* peers.

Properties:

- **No leader, no election, no consensus.** Posts spread like rumour.
- **Eventual consistency, fast in practice.** A post published to one
  reachable node reaches the whole reachable network within a few
  rounds.
- **Cheap convergence.** Once every node holds every post, rounds are
  no-ops (a CID list comparison).
- **Partition-tolerant.** A split network heals by gossip when the
  link returns; no data is lost on either side.

## 4. Pinning and redundancy

- **Pinning is automatic**: every post a node receives is stored on
  disk until the operator deletes it. By default there is no expiry
  and no garbage collection — but an operator MAY set an explicit
  pruning policy (age, item count, or disk budget — plain posts
  and encrypted envelopes under one budget) to keep a small
  node running forever; pruned plain posts are archived first
  (envelopes have no archive format) and pruned items never
  leave the network, only this node's disk. See
  `docs/STORAGE_PRUNING.md`.
- **Redundancy is the durability strategy.** A post with 1 copy is
  fragile; with 10 copies across 10 countries it is effectively
  permanent. The health of the network is measured in copies, not
  in uptime of any one node.
- **Operators may curate their own disk** (delete a post locally),
  but that affects only their node. The network does not forget
  because one volunteer did.

## 5. How a post survives its author going offline

1. Author publishes to node A. Author's laptop closes. Author vanishes.
2. Node A gossips the post to nodes B and C.
3. Node A is shut down — or seized, or bombed, or bankrupt.
4. A reader asks node B for the post. Node B serves it, verified,
   byte-identical. The reader never knew node A existed.

The demo (`scripts/demo.py`) proves this end to end: publish → replicate
across 3 nodes → wipe the origin → read from a survivor → a fourth node
that never saw the author still serves the post.

## 6. Volunteer node operator guide

### Run a node

```bash
git clone https://github.com/ScorpionCodeBr/cypherstack-uncensorable-substack.git
cd cypherstack-uncensorable-substack
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/run_node.py --name my-node --port 8777 \
    --peer http://<another-node>:8777
```

Options: `--data` (storage directory, default `./data`),
`--sync-every` (gossip interval in seconds, default 60),
`--peer` (repeatable), and the pruning flags `--max-posts`,
`--max-age-days`, `--max-bytes-mb`, `--pin-cid`, `--pin-author`,
`--archive-dir` (see `docs/STORAGE_PRUNING.md`).

### What you are (and are not) responsible for

- **You are** a librarian: you store public, signed posts and serve
  them to whoever asks. You keep the commons alive.
- **You are not** a moderator of the network: you cannot delete a post
  from anywhere but your own disk, and you cannot stop readers from
  getting it elsewhere.
- **You keep no logs** by default. Do not enable access logging unless
  you have a reason — and if you do, say so publicly, so readers can
  choose another node.
- **You hold no user data.** There are no accounts, no emails, no IPs
  on file. A subpoena for "everything you know about user X" has a
  truthful answer: nothing.

### Hardening (recommended)

- Put TLS in front (reverse proxy) or serve HTTPS directly — see
  `docs/TLS.md` for the full guide, with a copy-paste Caddyfile and
  nginx config. A node bound to a public address without TLS warns at
  startup; the traffic is readable by anyone on the path.
- Run behind Tor as an onion service if your jurisdiction makes that
  safer for you — the protocol is plain HTTP with no cookies, so it
  works unchanged.
- Keep the data directory backed up; restoring a node is copying a
  folder back.
- Keep the node updated: `git pull` and restart.

### Costs

A node serving text posts is tiny: a few MB of disk per thousand posts,
negligible CPU, modest bandwidth. A spare laptop, a VPS, a Raspberry Pi
— all are enough. The network needs *many* small nodes more than it
needs a few big ones.

## 7. Limits (honest)

- A post is only as durable as its number of copies. A post nobody
  replicated is a post one disk failure away from gone. Replication
  needs volunteers — run a node.
- Nodes see which CIDs are requested. Over plain HTTP that is visible
  to anyone on the path; over TLS it is visible only to the node
  itself (see `docs/TLS.md` and `docs/ANONYMITY.md`). Readers who
  need stronger privacy should use Tor (see `docs/ANONYMITY.md`).
- There is no global search index; discovery is by author public
  key, by browsing a node's feed, and by full-text search over the
  posts held locally (see `docs/SEARCH.md`).
- Storage grows forever unless the operator opts into pruning.
  A pruning/archival policy (community archives, opt-in expiry,
  pins) is implemented in v0.2 — see `docs/STORAGE_PRUNING.md`.
  A network where every node expires posts and nobody archives has
  only as much memory as its shortest expiry; run an archive node.
