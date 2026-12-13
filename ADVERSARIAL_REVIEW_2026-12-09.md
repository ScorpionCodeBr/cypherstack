# Adversarial Review — CypherStack (2026-12-09)

Reviewer role: independent adversarial reviewer. Method: read the full
codebase (`cypherstack/*.py`, `frontend/src/*`, `scripts/*`, all of
`docs/`), ran the test suite (161 passed, 43.5 s), and ran targeted
attack probes against live code (in-process nodes and a real HTTP node)
to confirm or refute each finding empirically. Findings marked
**[confirmed]** were reproduced; findings marked **[code]** were
established by reading the code path; findings marked **[design]** are
structural consequences of the design as documented.

Scope: v0.3 as it stands on 2026-12-09 (161 tests passing, demo and
interop OK). No independent security review has been done before this
one — this review is the first.

## Verdict

The cryptography is fine. The system around it is not. Ed25519
signatures, SHA-256 content addressing, canonical JSON, and the
verify-at-the-door store are all implemented correctly, and the
obvious forgery attacks fail. But CypherStack's actual promises —
uncensorable, anonymous, durable, and moderatable-by-readers — do not
survive contact with an adversary who can publish. There is **no cost
to publish, no size limit, no rate limit, and no per-author quota**,
so one attacker can flood every volunteer node with garbage that
gossip then amplifies to the whole network. **Local deletion and
pruning do not work**: the next gossip round re-downloads whatever
was deleted, so an operator under a court order cannot comply, and a
node cannot bound its own disk while connected. There is **no key
revocation or rotation**, so a stolen key means permanent
impersonation, served forever by design. And the author-asserted
timestamp — which the spec itself calls untrusted — controls feed
order, search ranking, publication pages, *and* pruning eligibility,
so a future-dated post sits at the top of every feed forever and can
never be pruned. The honest summary: CypherStack currently proves
that a post is *authentic*; it does not prove that the network is
*usable, durable, or safe* under attack. The crypto core can stay.
Almost everything around it needs to change before v1.0 is credible.

## Critical findings

### C1. Spam / storage-exhaustion: publishing is free, unlimited, and gossip-amplified [confirmed]

**Evidence.** There is no rate limit, no post-size limit, no
per-author quota, and no cost (proof-of-work, fee, stake, web of
trust) anywhere in `cypherstack/node.py`, `cypherstack/post.py`,
`scripts/run_node.py`, or the spec. Probes against live code:

- 200 posts published and stored in **0.1 s** (in-process node).
- A **5 MB single post** verifies and stores without complaint.
- `POST /post` (`node.py`, `do_POST`) reads `Content-Length` bytes
  with no cap and no timeout.
- `ContentStore._load_all` (`store.py`) loads every post into RAM at
  startup; `GET /posts` returns the entire CID list unbounded;
  the frontend's `fetchAllPosts` (`frontend/src/lib/api.ts`) issues
  **one HTTP request per post** on every page load — no pagination
  anywhere.

**Attack.** One attacker generates unlimited identities (free,
`Identity.generate()`) and publishes millions of posts. Each post is
replicated by gossip to *every* node, so the attacker's cost is
~1× while the network's cost is ~N× (N = node count). The smallest
nodes die first — the Raspberry Pi / spare-laptop nodes the project
says it needs most (`README.md`, `docs/DECENTRALIZED_DB.md` §6).
Readers' page loads degrade to thousands of sequential requests.
This is not a hypothetical scaling concern: it is a one-script,
zero-cost denial of service against the whole commons, and it
directly contradicts the durability promise — a flooded network
loses volunteer nodes, and posts with few copies die with them.

**What must change:** per-node ingress limits (max post bytes,
max posts per author per day, max posts per sync round), a
globally-agreed anti-spam mechanism (proof-of-work per post is the
cheapest honest option for a no-accounts system; a web-of-trust or
stake model is the alternative), pagination of `/posts` and the
reader fetch path, and a store that does not hold everything in RAM.

### C2. Deletion and pruning are undone by gossip — a deleted post resurrects within one round [confirmed]

**Evidence.** `run_node.py` runs `gossip()` then `prune()` in a loop
every 60 s. `sync_with_peer` (`node.py`) pulls *every* CID the peer
has that this node lacks, with no denylist and no memory of what was
deleted. Probe (two live nodes):

```
n2 has post: True
after prune n2 has post: False
after next gossip n2 has post again: True
```

**Consequences.**

1. **The jurisdiction story is false.** `docs/JURISDICTION.md` §3
   promises an operator can delete a post from their own disk "for
   any reason, including a court order", and §5 tells operators to
   "delete from *your* disk if required". That deletion lasts at
   most 60 seconds. The only way to keep a post deleted is to stop
   gossiping — i.e. stop being a node. An operator who must comply
   with a removal order and a network that must keep gossiping
   cannot both be satisfied.
2. **Pruning cannot bound disk.** `docs/STORAGE_PRUNING.md` and
   `pruning.py` promise nodes can "run forever without unbounded
   disk growth". On a connected node, pruned posts are re-downloaded
   on the next round; disk usage oscillates, it does not fall. The
   archive feature faithfully archives posts that then come back.
3. **There is no delete API at all.** No HTTP endpoint, no CLI flag,
   no author-initiated delete. The only deletion is manual file
   removal — which gossip then reverses.

**What must change:** a persistent local denylist (blocked CIDs that
gossip will never re-fetch, and that survive restarts), an
author-signed delete/retract message type, and a pruning model that
actually holds (pruned CIDs must be remembered as pruned, not
forgotten). This is a protocol change, not a bug fix.

### C3. No key revocation, rotation, or recovery — a stolen key is permanent impersonation [design]

**Evidence.** `SPEC.md` §1 and `docs/ANONYMITY.md` §3 admit there is
no recovery. What they do not say is that there is also no
*revocation*: no message type, no key-rotation protocol, no
"this key is compromised" signal, no expiry. A post is verified
purely by "signature valid under this key", forever.

**Attack.** Steal one author's key (phishing, malware, seized
device, the passphrase attack in M3) and publish as them forever.
Every node will store and serve the attacker's posts as the author's,
with valid signatures and green verification badges. The real author
cannot retract, cannot rotate, cannot warn readers through the
protocol, and cannot delete the attacker's posts (see C2 — even a
node operator who deletes them gets them back). Combined with "posts
survive forever", the compromise is permanent and self-replicating.
For a publishing platform whose entire trust model is "the key IS
the author", having no answer to "what if the key is stolen" is a
critical gap, not a documented limitation.

**What must change:** a revocation/rotation mechanism (e.g. a
signed rotation statement chaining old key → new key, and a signed
revocation that nodes honour by refusing new posts under the revoked
key), plus key-expiry or at least a documented incident procedure.
This is the single hardest protocol change on this list; it is also
the most necessary.

### C4. Anonymity by default is thin: the first node learns (IP, key, time), and readers' read patterns are exposed [code/design]

**Evidence.**

- Publishing is a plain-HTTP `POST /post` by default
  (`defaultNodeUrl()` returns `http://127.0.0.1:8777`; TLS is
  opt-in, Tor is node-side only). The first node an author contacts
  learns their IP, their author key, and the exact time — a complete
  de-anonymizing triple. There is no cover traffic, no mixing, no
  batching, no delay.
- Gossip timing leaks the origin: a post appears on node A at time
  T and propagates outward, so an observer watching several nodes
  can identify the origin node and narrow the author.
- Readers are equally exposed: `GET /post/<cid>` tells the node
  exactly which posts a reader reads, and over plain HTTP it tells
  anyone on the path. There is no private information retrieval, no
  batching, no padding.
- The "no logs" claim does not survive the recommended deployment:
  the TLS guide recommends a Caddy/nginx reverse proxy, which logs
  IPs by default. The Python node itself logs nothing
  (`log_message` is a no-op), but the deployment the docs recommend
  logs everything the node does not.
- The frontend has no Tor integration: a browser cannot speak SOCKS.
  An author must independently run Tor Browser against an onion
  node — a workflow the docs never describe end-to-end.
- `/info` exposes the node's peer list, post count, and disk usage
  to anyone: free network-topology mapping for an adversary
  planning seizures or blocks.

`docs/ANONYMITY.md` honestly lists endpoint compromise, stylometry,
and a global passive adversary as out of scope. It does not list the
first-node triple or read-pattern exposure as the *default*
experience — they are presented as edge cases mitigated by "use
Tor", while the default path provides neither.

**What must change:** make the anonymity story honest in the
default path (or change the default path): document that publishing
without Tor identifies you to the first node; add client-side Tor
guidance for the browser frontend; consider batching/delaying
publishes; stop exposing peer lists in `/info` to unauthenticated
callers; warn that a reverse proxy logs unless configured not to.

## Major findings

### M1. Author-asserted `created_at` controls ordering, ranking, and pruning — future-dating attack [confirmed]

**Evidence.** `SPEC.md` §10 says "timestamps are author-asserted
and untrusted; feeds sort by them but MUST NOT treat them as proof
of ordering". The code trusts them for everything that matters:

- `ContentStore.all()`, `Feed.entries()`, publication pages, RSS/Atom
  (`publication.py`), and both search implementations rank/sort by
  `created_at`.
- `select_for_prune` (`pruning.py`) exempts posts by age using
  `created_at`.

Probe: a post with `created_at` 10 years in the future verifies
fine, and age-pruning does **not** select it. An attacker dates a
post 2036 and it sits at the top of every feed, every search
result, and every publication page until 2036 — and no age policy
can ever remove it. Conversely, backdating lets an attacker bury
their own spam under the fold, or (with a flood) push legitimate
posts out of the newest-first window. There is no bound, no skew
check, and no node-receipt time anywhere in the protocol.

**What must change:** reject posts with `created_at` more than a
small skew (e.g. 1 hour) in the future; order and prune by
node-observed receipt time (or by a receipt-time field the node
adds), not by the author's claim.

### M2. The frontend displays posts before verifying them [code]

**Evidence.** `frontend/src/App.tsx`: feed cards render title and
body excerpt immediately; verification runs in an async `useEffect`
afterwards, and the badge shows "… verifying" meanwhile. The full
post view renders the body via `dangerouslySetInnerHTML` regardless
of the badge state — an invalid post is displayed, only badged
"✗ signature INVALID". `handlePublish` marks the author's own post
`verified: true` without verifying it. This directly violates
`SPEC.md` §10: "Clients MUST verify every post before displaying
it, even if it came from a 'trusted' node".

**What must change:** gate rendering on verification (verify first,
render after); never display an unverified body, even as an excerpt.

### M3. Passphrase-derived keys use raw SHA-256 — no KDF, no salt, no minimum length [confirmed/code]

**Evidence.** `Identity.from_mnemonic_seed` (`identity.py`) is
`SHA-256(phrase)`. No salt, no iteration, no length check. A weak
phrase is brute-forceable offline by anyone who knows the scheme —
and the scheme is public. The spec calls this "a v0.1 convenience"
but the API carries no warning at call time and no minimum-length
enforcement.

Worse, the demo proves the pattern is live: `frontend/src/lib/demoPosts.ts`
derives the demo authors' keys as `SHA-256` of two public English
sentences shipped in the frontend bundle. **Anyone can compute the
demo authors' private keys** and publish posts as them, with valid
signatures, on any node — posts that appear in real feeds
indistinguishable from any other author. The demo authors carry no
reputation, so the blast radius is small; the pattern is the problem.

**What must change:** replace with a real KDF (e.g. Argon2id or
scrypt with a salt and work factor), enforce a minimum passphrase
strength, and remove or rotate the demo seeds — never derive a
shipped identity from a public string.

### M4. The `version` field is ignored by verification, in both implementations [confirmed]

**Evidence.** Probe: a post with `version: 99` verifies `True` in
Python (`Post.verify` rebuilds the payload with the constant
`VERSION = 1` and never compares the stated version). TypeScript
does the same: `verifyPost` (`crypto.ts`) destructures `version`
and discards it (`void version`). The spec says "version: 1 is the
only version in v0.1". A future breaking change cannot be
distinguished from a v1 post, and a malicious or confused client can
ship posts claiming any version that will be accepted as v1.

**What must change:** verify that `version` is a known, supported
version and reject unknown ones.

### M5. Peer-directory expiry is the only revocation, and validity is unbounded [confirmed]

**Evidence.** `PeerDirectory.verify` (`directory.py`) checks
`valid_until > created_at` and not-expired — but imposes no maximum
validity. Probe: a directory with `valid_days=36500` (100 years)
verifies. A compromised maintainer key therefore yields a
century-long eclipse vector. There is also no check that
`created_at` is not in the future, and no mechanism to revoke a
maintainer key at all — expiry is the only death, and the maintainer
chooses the lifespan.

The trust story is also incomplete: operators are told to trust
"a key they already follow, a fingerprint compared out-of-band, or
a list bundled with the software they installed"
(`docs/PEER_DIRECTORY.md`). The last option — a key shipped in the
software — is a centralized trust anchor by distribution, and it is
the option most operators will actually use. The docs never say
which keys, if any, ship with the software, or how a user would know
if that list changed.

**What must change:** cap validity (e.g. 90 days), reject
future-dated `created_at`, document the maintainer-key distribution
story explicitly, and add a revocation path.

### M6. No pagination anywhere — unbounded responses and O(n) reader fetches [code]

**Evidence.** `GET /posts` returns every CID the node holds in one
JSON array. `fetchAllPosts` then fetches each post individually,
sequentially. `ContentStore` holds every post in memory.
`GET /author/<hex>` caps rendering at 50 items
(`publication.py`, `MAX_ITEMS = 50`) but the API itself has no
cap. At 10k posts a page load is 10k sequential HTTP requests; at
1M posts the node process holds ~1M post objects in RAM. This
turns C1's flood into a reader-side denial of service even before
disks fill.

**What must change:** paginate `/posts` (cursor/limit), fetch in
parallel with a cap, and stop holding the whole store in memory.

### M7. Illegal/harmful content: undetectable, undeletable, and force-downloaded to readers [design]

**Evidence.** By design there is no network-wide removal (C2 shows
even local removal fails). Client-side blocking only hides display.
But the reader's client *downloads and stores* everything first:
`fetchAllPosts` fetches every post on the node, and the offline
cache (`frontend/src/lib/offline.ts`) writes up to 200 of them to
the reader's `localStorage`. A reader who opens the app therefore
receives and stores content they never asked for — including content
that is illegal in their jurisdiction — before any filter runs.
The "moderation is client-side" framing answers *display*; it does
not answer distribution, storage, or legal exposure, for readers or
for operators. `docs/JURISDICTION.md` §4 calls the protocol "neutral
infrastructure, like the printing press" — a printing press does not
force every reader's house to store a copy of everything printed.

**What must change:** at minimum, fetch per-author / per-subscription
instead of everything (so a reader only downloads what they asked
for), and be explicit in the docs that opening the app downloads
arbitrary third-party content to the reader's disk.

### M8. Censorship by omission is undetectable; discovery is centralized in practice [design]

**Evidence.**

- A malicious node can silently withhold specific authors while
  serving everything else. The reader sees "connected — N posts"
  with no way to know the feed is incomplete: there is no feed
  manifest, no signed author-post count, no completeness proof.
  The docs admit a node "can refuse to serve a post" but never
  address detection.
- Discovery has no story: a new reader finds authors only
  out-of-band. The code's only distribution channel is the single
  GitHub repository, with no signed releases (a v1.0 roadmap item,
  not done). "No single point of control" is false at the
  distribution layer today: block the repo, block the bootstrap.
- Peer discovery depends on manual config or maintainer keys
  "bundled with the software" (M5) — the same centralization by
  distribution.

**What must change:** a verifiable completeness signal (e.g. a
signed per-author post count or a gossip checksum readers can
compare across nodes), signed releases, and an honest statement
that bootstrap is currently centralized.

## Minor findings

### m1. Unhandled `TypeError` in `POST /post` kills the handler connection [confirmed]

Probe against a live HTTP node: `POST /post` with
`"created_at": null` or `"created_at": [1]` closes the connection
with no response (the `int()` call in `Post.from_dict` raises
`TypeError`, which `do_POST` does not catch — it catches
`ValueError`, `KeyError`, `JSONDecodeError` only). The server
survives, but the client gets no error, and the traceback goes to
stderr. Also, `POST /sync` is unauthenticated: anyone can trigger a
gossip round and make a node hammer its peers — a free amplification
primitive for the C1 attacker.

### m2. Pseudonym is 12 hex chars (48 bits) [design]

Two authors can share a displayed pseudonym by birthday collision
(50% at ~16M authors; non-negligible confusion well before that),
and the feed shows only the truncated form. Preimage against a
specific author needs 2^48 work (infeasible), so this is confusion,
not impersonation — but the identity panel's `shortKey` (first 8 +
last 6) makes it worse, not better.

### m3. The "logging opt-in" does not exist [code]

`node.py`'s module docstring says an operator who wants logs "must
opt in explicitly". There is no opt-in mechanism: `log_message` is
unconditionally a no-op. Privacy is stronger than documented, but
the documented mechanism is fictional.

### m4. Extra unknown fields are ignored by verification [confirmed]

A post with extra fields (e.g. `"admin": true`) verifies fine —
`SPEC.md` §2 says a post has "exactly these fields", but the code
never enforces it. Forward-compatible by accident, not by design;
it also means a node can attach arbitrary metadata that survives
verification and replication.

### m5. No request timeouts or connection limits on the node HTTP server [code]

`ThreadingHTTPServer` with HTTP/1.1 keep-alive, no per-connection
timeout, no thread cap, and `POST /post` blocks reading
`Content-Length` bytes. Slowloris-style resource exhaustion is
available to any unauthenticated client.

### m6. Tor is node-side only, and onion TLS is a usability trap [design]

The browser frontend cannot speak SOCKS, and no doc describes the
Tor Browser workflow end-to-end. For onion peers with self-signed
certificates, operators must exchange certificates out-of-band via
`--tls-cafile`; the friction pushes operators toward plain HTTP,
which is exactly the configuration the threat model warns against.

### m7. Documentation drift [code]

`docs/ARCHITECTURE.md` §6 still says "No search index", "No Tor
support yet", "No automated node discovery" — all implemented in
v0.2/v0.3. `ROADMAP.md` leaves the mobile/offline checkbox
unchecked while its text says "Implemented 2026-12-09". Stale docs
in a security-critical project are themselves a finding: a reader
cannot tell what the system actually does.

## False or overstated claims

| Claim (where) | Verdict |
|---|---|
| "A Substack no one can shut down" (`README.md`) | Half-true. Content persistence holds; discovery, bootstrap, and any single node's readers do not. |
| "No logs" (`README.md`, `docs/ANONYMITY.md`) | True for the Python node process; false for the recommended reverse-proxy deployment and irrelevant to the frontend host. |
| "Posts survive … any attempt to delete it" (`README.md`) | True — and it cuts both ways: posts also survive their author's wish and operators' legal duty to delete them (C2). |
| "Moderation is client-side" as the answer to moderation (`README.md`, `docs/JURISDICTION.md`) | Answers display only. Distribution, storage, and legal exposure are unaddressed (M7). |
| "No single point of control" (`README.md`, `docs/JURISDICTION.md`) | False at the distribution layer (single repo, unsigned releases) and at peer discovery (M8). |
| "Anonymous" (`README.md`, `docs/ANONYMITY.md`) | Pseudonymous with IP-visible publish/read by default; anonymity requires Tor plus operational discipline the frontend does not provide (C4). |
| "No central takedown switch" | True, and it is the project's core strength — but it is also the reason C2/C3/M7 have no remedy. The docs present it only as a strength. |
| "161 tests passing" (`README.md`) | True — verified by running the suite (161 passed). But the suite is happy-path only: no flood test, no future-date test, no deletion-resurrection test, no malformed-input fuzzing. Passing says little about security. |

## Attacks that succeed (all reproduced or established above)

1. **Spam flood / storage exhaustion** (C1) — free, unlimited, gossip-amplified.
2. **Deletion resurrection** (C2) — prune/delete, wait ≤60 s, the post is back.
3. **Permanent impersonation via stolen key** (C3) — no revocation exists to stop it.
4. **Future-dating feed takeover** (M1) — a 2036-dated post tops every feed and cannot be age-pruned.
5. **Version bypass** (M4) — `version: 99` verifies in both implementations.
6. **Century-long directory** (M5) — 100-year validity accepted.
7. **Demo-author impersonation** (M3) — demo keys are SHA-256 of public strings in the shipped bundle.
8. **Unauthenticated gossip trigger + handler crash** (m1) — `POST /sync` by anyone; malformed `created_at` kills the handler connection.

## Attacks that fail (and why)

1. **Forging a post as someone else** — Ed25519 + CID binding verified by 161 tests and by probe: tampered content fails verification at the store door and in the browser. The crypto core is sound.
2. **Altering a stored post undetected** — the hash is recomputed on load (`ContentStore._load_all`) and on every verification; a changed byte changes the CID.
3. **Tampering with a peer directory** — signature + hash + canonical-order checks reject it whole.
4. **WebSocket cache-poisoning / oversize frames** — masking is enforced both ways and messages over 1 MiB are refused (`websocket.py`, `MAX_MESSAGE_BYTES`).
5. **Markdown XSS via a post body** — `frontend/src/lib/markdown.ts` escapes HTML before formatting, and link URLs are restricted to `http(s)://`. No injection found on review. (Structural caveat: the private key lives in `localStorage` on the same origin, so *any* future XSS — in this renderer or elsewhere on the page — is total identity compromise. The renderer being safe today does not remove that blast radius.)
6. **Tor DNS leak for `.onion` peers** — the name is sent to the SOCKS proxy, never to a clearnet resolver, and fails closed without a proxy (`tor.py`).
7. **TLS downgrade / unverified peer** — HTTPS gossip fails closed on untrusted certificates, hostname verification is on, TLS 1.2+ floor (`tls.py`).
8. **Non-string post fields smuggled through verification** — checked and refuted: changing a field changes the CID, so verification fails and the renderers filter the post out. This attack does not work.

## What must change before the thesis is credible

In priority order — the first four are blocking for any claim of
"uncensorable" at scale:

1. **Anti-spam with teeth** (C1, M6): post size caps, per-author rate
   limits, and either proof-of-work per post or a web-of-trust/stake
   model; paginate every unbounded endpoint; stop holding the whole
   store in RAM.
2. **Deletion that sticks** (C2): persistent denylist + author-signed
   retract/revoke message types; pruning must remember what it
   pruned.
3. **Key revocation and rotation** (C3): a rotation chain and a
   revocation signal nodes honour; an incident procedure in the docs.
4. **Trustworthy time** (M1): reject far-future `created_at`; order
   and prune by node receipt time.
5. **Verify before display** (M2) and **real key derivation** (M3,
   including removing the public demo seeds).
6. **Directory hardening** (M5): cap validity, reject future dates,
   document maintainer-key distribution, add revocation.
7. **Version enforcement** (M4), **request limits and error
   handling** (m1, m5), **signed releases and a completeness signal**
   (M8), and **honest docs** (C4, M7, m7): the anonymity and
   moderation claims must describe the default path, not the
   Tor-and-discipline path.

None of this requires replacing the crypto. The signature, hash, and
content-addressing layer is the one part of the system that survived
this review intact. Everything that needs fixing is the system built
around it — which is also where every real deployment lives or dies.

## Test results

- Python suite: **161 passed in 43.5 s**
  (`.venv/bin/python -m pytest tests/ -q`), 0 failed.
- Attack probes (live code, `/tmp/probe.py`, `/tmp/http_probe.py`):
  version bypass, future-dating + pruning immunity, deletion
  resurrection, 5 MB post acceptance, 200-post flood in 0.1 s,
  100-year directory, extra-field acceptance, SHA-256 passphrase
  derivation, unauthenticated `/sync`, and the `POST /post`
  `TypeError` handler crash — all reproduced as described above.
  Non-string-field smuggling was tested and **refuted** (fails
  closed).

---

## Resumo em português

O núcleo criptográfico está correto: assinaturas Ed25519, hash
SHA-256 e endereçamento por conteúdo funcionam, e falsificar um post
sem a chave é impossível nos testes. Mas o sistema ao redor não
sobrevive a um adversário. Publicar é grátis, ilimitado e sem limite
de tamanho — um atacante inunda todos os nós e o gossip multiplica o
ataque. Apagar ou podar um post não funciona: no próximo ciclo de
gossip ele volta. Não existe revogação de chave: chave roubada é
personificação permanente. A data do post é declarada pelo autor e
controla ordem do feed, busca e poda — um post datado de 2036 fica no
topo para sempre e nunca é podado. O navegador mostra o post antes de
verificá-lo, as chaves de demonstração são deriváveis por qualquer um
(SHA-256 de frases públicas no código), e o `version` é ignorado na
verificação. O projeto prova autenticidade; não prova que a rede é
utilizável, durável ou segura sob ataque. Antes do v1.0, precisa de
limite anti-spam, exclusão que funcione, revogação de chave e tempo
confiável — nessa ordem.
