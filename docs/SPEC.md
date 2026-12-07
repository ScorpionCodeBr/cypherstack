# CypherStack Protocol Specification (v0.1)

Status: **draft, implemented in the Python reference library and the
TypeScript frontend**. This document is the authority; where code and
spec disagree, the spec wins and the code is a bug.

## 0. Goals and non-goals

**Goals**

- Anyone can publish text without an account, an email, or a real name.
- A published post is verifiable by anyone, without trusting any server.
- Posts survive the disappearance of their author and of any single node.
- No single party can delete, edit, or block a post for all readers.
- Moderation is client-side: each reader chooses their own filters.

**Non-goals (v0.1)**

- Paid subscriptions or payments of any kind (design only — see §8).
- Private/direct messaging, comments, or likes.
- Hiding a post's *existence* from a node that stores it (see
  `docs/ANONYMITY.md` for the honest limits).
- Resistance against a global passive adversary — out of scope, stated
  plainly in `docs/ANONYMITY.md`.

## 1. Identities

- An identity is an **Ed25519 keypair**, generated locally by the author.
- The **public key** (32 bytes, hex-encoded) is the identity. It is the
  byline, the follow handle, and the subscription address.
- The **pseudonym** is `anon-<first 12 hex chars of the public key>`,
  e.g. `anon-e9e23c048349`. It is a display convenience only.
- The **private key** (32 bytes, hex-encoded) never leaves the author's
  device. There is no registration, no recovery, no password reset.
- A fingerprint for out-of-band comparison is the first 16 hex chars of
  `SHA-256(public key)`.

Key generation MUST use a cryptographic random source. Deriving a key
from a passphrase (`SHA-256(phrase)`) is provided only as a v0.1
convenience; a long random passphrase is required for any real use.

## 2. Posts

A post is a JSON document with exactly these fields:

| Field        | Type     | Description                                      |
| ------------ | -------- | ------------------------------------------------ |
| `version`    | integer  | Protocol version. `1` in v0.1.                   |
| `author`     | string   | Author public key, lowercase hex (64 chars).     |
| `title`      | string   | Non-empty.                                       |
| `body`       | string   | Non-empty Markdown.                              |
| `tags`       | string[] | Optional tags, lowercase recommended.            |
| `created_at` | integer  | Unix timestamp, seconds.                         |
| `cid`        | string   | Content ID, see §3.                              |
| `signature`  | string   | Ed25519 signature, hex (128 chars), see §4.      |

### 2.1 Canonical form

The canonical form of a post body (all fields except `cid` and
`signature`) is JSON serialised with:

- object keys sorted lexicographically,
- no whitespace (`separators=(",", ":")` in Python),
- UTF-8 encoding, unescaped non-ASCII (`ensure_ascii=False`).

Both the Python and TypeScript implementations MUST produce
byte-identical canonical forms; a post created in one MUST verify in
the other.

## 3. Content addressing

The content ID (CID) is:

```
cid = "cs1-" + hex(SHA-256(canonical_bytes(post_body)))
```

The CID *is* the address of the post. Consequences:

- The same content always has the same CID; different content has a
  different CID (up to hash-collision resistance).
- A node or reader can verify integrity without trusting the source:
  recompute the hash and compare it to the CID.
- There is no separate registry or index to attack: the address is
  derived from the content itself.

## 4. Signatures

- The signature is **Ed25519** over the UTF-8 bytes of the CID,
  made with the author's private key.
- Verification: recompute the CID from the post body (§3), check it
  matches the stated `cid`, then verify the signature against the
  author's public key.
- A post fails verification if ANY of these hold: hash mismatch,
  signature mismatch, malformed keys, missing fields. A failing post
  MUST be rejected by nodes (never stored, never replicated) and by
  readers (never shown).

## 5. Publications and subscriptions

- A **publication** is the set of posts by one author public key.
  There is no publication object to register: publishing *is* the
  publication.
- A **subscription** is a local list of author public keys held by the
  reader. Following is invisible to the network: no server is told,
  no counter is incremented, no record exists anywhere but the
  reader's device.
- A **feed** is the reader's local view: posts from followed authors
  (or all known posts), newest first, after the reader's own filters.

## 6. Node protocol (HTTP, v0.1)

Volunteer nodes speak plain HTTP. No authentication, no TLS requirement
in v0.1 (operators SHOULD put TLS in front in production; the content
is self-verifying either way).

| Method | Path          | Description                                  |
| ------ | ------------- | -------------------------------------------- |
| GET    | `/info`       | Node metadata: name, post count, peers.      |
| GET    | `/posts`      | `{"cids": [...]}` — every CID the node holds. |
| GET    | `/post/<cid>` | The signed post, or 404.                     |
| POST   | `/post`       | Submit a signed post. Stored only if it verifies; otherwise 400. |
| POST   | `/sync`       | Trigger a gossip round with known peers.     |

Future versions may add WebSocket gossip and Tor onion-service
operation; the post format does not change.

## 7. Replication (gossip)

1. A node keeps a list of peer base URLs.
2. Each round, it asks each peer for its CID list (`GET /posts`).
3. For every CID it lacks, it fetches the post and stores it — only
   after verification (§4). A forged post from a malicious peer is
   dropped at the door.
4. Rounds repeat on a timer (default 60 s). Convergence is fast:
   with content addressing, a round that finds nothing new is a no-op.

There is no leader, no election, no consensus. Posts spread like
rumour. A post published to any one reachable node reaches the whole
reachable network within a few rounds, and survives as long as any
single node keeps a copy.

## 8. Paid subscriptions (design only — NOT in v0.1)

Paid subscriptions are deliberately out of scope for v0.1. The design
direction, for a future version, is:

- **Voluntary tips, not paywalls.** A post is always readable; readers
  may tip an author they value.
- **No central payment processor.** Tips use the author's own public
  payment address (e.g. a cryptocurrency address published alongside
  the author's public key, or a link the author chooses). The protocol
  never touches money and never takes a cut — there is no one to take
  a cut *for*.
- **No paywall enforcement in the protocol.** A future author MAY
  publish an encrypted post and sell the decryption key through their
  own channel, but the protocol will not build or bless a walled
  garden: the commons stays free to read.

## 9. Versioning

- `version: 1` is the only version in v0.1.
- Future versions MUST remain able to read and verify v1 posts.
- Breaking changes require a new major version and a migration note
  in this spec.

## 10. Security considerations

- Private keys are the crown jewels: loss means loss of the pseudonym;
  theft means impersonation. Clients MUST warn on export and MUST
  never transmit a private key.
- Nodes MUST verify every post before storing or serving it.
- Clients MUST verify every post before displaying it, even if it came
  from a "trusted" node — trust the signature, not the server.
- Timestamps are author-asserted and untrusted; feeds sort by them but
  MUST NOT treat them as proof of ordering or freshness.
- See `SECURITY.md` and `docs/ANONYMITY.md` for the full threat model.
