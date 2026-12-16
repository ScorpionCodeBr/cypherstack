# WebSocket gossip

HTTP gossip works, but it is chatty: one sync round costs a request
for the CID list plus one request *per missing post*, and a new post
only reaches a peer on the next polling round (default 60 s). A
WebSocket connection carries the whole round in both directions at
once — and it can stay open afterwards, so a node can *push* a fresh
post to a subscriber the moment it is published.

No new dependency: the framing is a small, deliberate subset of
RFC 6455 in `cypherstack/websocket.py` (stdlib only) — text frames
(fragmented or not), ping/pong, and the close handshake. It is not a
general-purpose WebSocket library and does not try to be one.

## Using it

The WebSocket endpoint rides on the same port as the HTTP API — there
is nothing extra to configure or open:

```
GET /gossip        → 101 Switching Protocols (WebSocket gossip session)
GET /gossip        → 426 Upgrade Required (plain GET, no Upgrade header)
```

Add a WebSocket peer exactly like an HTTP one — `sync_with_peer`
and `gossip()` dispatch on the URL scheme:

```bash
python scripts/run_node.py --name my-node --port 8777 \
    --peer ws://203.0.113.10:8777 \
    --peer wss://node.example.org:8777
```

`wss://` verifies the peer's certificate exactly like `https://`
gossip (system trust store, or `--tls-cafile` for a self-signed
peer); an untrusted `wss://` peer syncs nothing. A `.onion` peer
(`ws://<address>.onion:8777`) goes through the node's Tor proxy
(`--tor-proxy`); without one it is unreachable by design — see
`docs/TOR.md`.

`/info` reports `"websocket": true` on every node.

## The protocol

JSON text messages, one per frame. Either side may send `post`
messages; every received post is verified at the store door, exactly
like one received over HTTP — a forged post is dropped, no matter who
served it.

```
client → server   {"type": "hello", "cids": ["cs1-…", …],
                   "revocations": [{author, kind, seq, rid}, …],
                   "tips": [{author, updated_at, tid}, …],
                   "encrypted": ["cs1-enc-…", …],
                   "retracts": ["cs1-…", …]}
server → client   {"type": "have", "cids": ["cs1-…", …],
                   "revocations": [{author, kind, seq, rid}, …],
                   "tips": [{author, updated_at, tid}, …],
                   "encrypted": ["cs1-enc-…", …],
                   "retracts": ["cs1-…", …]}
server → client   {"type": "post", "post": {…}}             # each post I lack
server → client   {"type": "revocation", "statement": {…}}  # each statement I lack
server → client   {"type": "tip_profile", "profile": {…}}   # each profile I lack / hold older
server → client   {"type": "encrypted_post", "envelope": {…}} # each envelope I lack
server → client   {"type": "retract", "statement": {…}}    # each tombstone I lack
server → client   {"type": "done"}
client → server   {"type": "post", "post": {…}}             # each post it lacks
client → server   {"type": "revocation", "statement": {…}}  # each statement it lacks
client → server   {"type": "tip_profile", "profile": {…}}   # each profile it lacks / holds older
client → server   {"type": "encrypted_post", "envelope": {…}} # each envelope it lacks
client → server   {"type": "retract", "statement": {…}}    # each tombstone it lacks
client → server   {"type": "bye"}
server → client   {"type": "stored", "new": N}              # posts it stored from me
```

Key revocation/rotation statements ride the same session
(2026-12-15): the summaries say which statements each side holds,
each side sends what the other lacks or holds an older `seq` of,
every statement is verified at the door like a post, and a newly
stored statement is pushed live to subscribers — a stolen-key
revocation does not wait for the next polling round. One session
carries at most 1,000 statements each way; the `stored` count still
counts posts only. A peer that advertises no `revocations` summaries
(an older version) is sent no statements, and a client that receives
none sends none, so old and new versions gossip as before.

Tip profiles and encrypted envelopes ride the same session the same
way (2026-12-15): `hello`/`have` carry tip summaries (`author`,
`updated_at`, `tid`) and envelope CIDs, each side sends the profiles
the other lacks or holds an older `updated_at` of and the envelopes
whose CIDs the other did not list, and a newly stored profile or
envelope is pushed live to subscribers — only a state-advancing
item pushes, so a replayed older profile or a duplicate envelope
cannot re-flood subscribers. Summaries are validated (canonical
author key, well-formed content ID, sane timestamp; malformed
entries dropped, at most 2,000 read per kind) and are only hints:
every profile and envelope is verified at the store door exactly as
over HTTP, newer-wins and the local denylist apply, and envelopes
count against the same per-author anti-spam quota, so WebSocket
ingress is no quota bypass. One session carries at most 1,000
profiles and 1,000 envelopes each way. A peer that advertises no
`tips`/`encrypted` summaries (an older version) is sent none of
that kind. One honest limit: an envelope near the 1 MiB ciphertext
cap base64-expands past the 1 MiB WebSocket message limit, so it is
skipped over WebSocket and still replicates over HTTP gossip, whose
body bound is larger.

Author-signed retract tombstones ride the same session the same
way (2026-12-15): `hello`/`have` carry the retracted CIDs — plain
post CIDs and, since 2026-12-16, encrypted-envelope CIDs —
each side holds a tombstone for, each side sends the tombstones
the other did not list, every tombstone is verified at the same
door as over HTTP (`publish_retract` — only the author key may
retract a post or envelope the node holds), and a newly stored
tombstone is pushed live to subscribers, so a retract does not
wait for the next polling round; a replayed, already-known
tombstone does not re-push. Summaries are validated (well-formed
post or envelope CIDs only; malformed entries dropped, at most
2,000 read) and are only
hints. One session carries at most 1,000 tombstones each way. A
peer that advertises no `retracts` summaries (an older version)
is sent none, and an older peer rejects an envelope tombstone as
invalid and keeps serving the envelope. A tombstone for content
the node never held is stored and gossiped anyway, exactly as
over HTTP, so the content is refused if it arrives later. The
local denylist does not suppress a tombstone: it is the author's signed public
statement, not the deleted content, HTTP gossip already lists
every retracted CID (`GET /retracts`), and accepting a tombstone
for held content denies that CID locally — suppressing denied
CIDs would stop nearly every tombstone from propagating. A
locally deleted content with no tombstone still advertises nothing,
so no local deletion leaks; denied *content* is never advertised
or sent. See `docs/DELETION.md`.

The `stored` acknowledgement is what makes a finished sync mean
something: without it, "sync returned" would not prove the peer
stored what was sent. A peer running an older version that closes
without the acknowledgement is fine too — the client treats a close
as the end of the round.

Unknown message types are ignored on both sides, so a future version
can add fields without breaking gossip with this one.

## Live push: subscribe

After the sync exchange, a client may send `{"type": "subscribe"}`
instead of `bye`. The session then stays open, and every post
published to that node afterwards is pushed to the subscriber as a
`{"type": "post", …}` message (and every newly stored revocation
statement, tip profile, encrypted envelope and retract tombstone
as `{"type": "revocation", …}`, `{"type": "tip_profile", …}`,
`{"type": "encrypted_post", …}` and `{"type": "retract", …}`),
the moment it is stored — no
waiting for the next round. The subscriber keeps the connection
alive; a quiet peer that never subscribes is dropped after 30 s so
its thread is not held forever.

In Python:

```python
from cypherstack.node import VolunteerNode

node = VolunteerNode("reader", "./data", port=8778)
stop = threading.Event()
node.subscribe_to_peer("ws://127.0.0.1:8777",
                       on_post=lambda post: print("new:", post.cid),
                       stop_event=stop)
```

`subscribe_to_peer` first runs one sync round (so the subscriber
starts with everything the peer holds), then calls `on_post` for
each pushed post. Only verified posts reach the callback; pushed
revocation statements, tip profiles, encrypted envelopes and
retract tombstones are stored through the same door without a
callback. It blocks
until `stop_event` is set or the connection drops.

## Limits, stated plainly

| Limit | Value | Why |
| ----- | ----- | --- |
| Max single message | 1 MiB | Counted across all fragments of the message, not per frame; refused with close code 1009, not buffered. |
| Posts per session | 1000 | One gossip session does bounded work in each direction; the next round continues. |
| Revocations / tip profiles / envelopes / retract tombstones per session | 1000 each | Same bounded-work rule per kind; summaries read per kind are capped at 2000, malformed entries dropped. |
| Subscriber queue | 100 messages | A subscriber that never reads is dropped when its queue fills, instead of accumulating in RAM. Only newly stored, state-advancing items are pushed; re-publishing a known item does not re-push it. |
| Binary frames | rejected (1002) | Gossip speaks JSON text only. |
| Unmasked client frames | rejected (1002) | The RFC requires clients to mask; an unmasked frame is a protocol error. |
| Idle, unsubscribed peer | dropped after 30 s | A quiet socket must not hold a server thread forever. |
| `.onion` without Tor proxy | unreachable | A `.onion` name is never handed to a clearnet resolver. |

WebSocket gossip changes nothing about trust: the transport proves
nothing about a post. TLS hides *who reads what* from observers on
the path; the signature is what makes a post trustworthy. A node
that serves plain `ws://` on a public address warns at startup
exactly like a plain-HTTP node — see `docs/TLS.md`.
