# Signed peer directory (v0.2)

A node needs peers to gossip with. There is no central registry to ask —
a registry would be a single point of failure and a single point of
control, the two things CypherStack exists to avoid. Instead, any
volunteer may publish a **peer directory**: a signed list of peer base
URLs. This document describes the format and the trust model. The
implementation is `cypherstack/directory.py`.

## Format

A directory is a JSON document:

```json
{
  "version": 1,
  "maintainer": "<maintainer public key, hex>",
  "peers": [
    "http://node-a.example:8777",
    "http://abcdefghijklmnop1234567890abcdefghijklmnop1234567890abcd.onion:8777"
  ],
  "created_at": 1765150000,
  "valid_until": 1767742000,
  "directory_id": "csd1-<sha256 of the canonical directory body>",
  "signature": "<Ed25519 signature over the directory ID, hex>"
}
```

- `directory_id` is `csd1-` + hex(SHA-256 of the canonical body): the
  fields above except `directory_id` and `signature`, serialised with
  sorted keys, no whitespace, UTF-8 — the same canonical form as posts
  (`docs/SPEC.md` §2.1).
- The signature is Ed25519 over the UTF-8 bytes of the `directory_id`,
  made with the maintainer's private key.
- Peer URLs are base URLs only: `http://` or `https://`, a host, no
  path, query, or fragment. A trailing slash is stripped. Tor onion
  addresses are ordinary hosts here and pass unchanged.
- Peer lists are sorted and deduplicated at creation; a directory that
  is not in canonical order fails verification.
- A directory lists at most 100 peers, is valid for at most 90 days,
  and may only name **public or `.onion` hosts**: loopback, private
  (RFC1918), link-local, and other non-global addresses are refused,
  because adopting a directory makes the node dial its entries every
  gossip round (SSRF/eclipse). An operator may still `add_peer` a
  LAN address explicitly — the boundary is who chose the address.
  A public hostname that *resolves* to a private address cannot be
  judged without DNS and remains a residual risk. A node also caps
  its total peer count and can `remove_peer` any adopted peer.

## Trust model

- A directory proves only that **its maintainer vouches for these
  peers, at this time**. It says nothing about whether the peers are
  honest. A listed peer can still serve forged posts, and those are
  dropped at the door like any other forgery — the signature on the
  post, not the directory, is what a node trusts.
- A node operator or reader chooses **which maintainer keys to trust**,
  and how: a key they already follow, a fingerprint compared
  out-of-band (first 16 hex chars of SHA-256 of the public key), or a
  list bundled with the software they installed. **No maintainer is
  trusted by default, and no list is authoritative.** Several
  directories may disagree; that is normal. A node may load as many as
  it likes and gossip with the union of their peers.
- Directories **expire** (30 days by default, set at creation). A
  maintainer who stops publishing stops being a source of peers;
  nobody has to revoke anything. A stale directory is rejected, not
  trusted "for now".
- The channel does not matter. A maintainer may distribute the signed
  JSON as a post, as a file served by their node, or pasted anywhere
  else. The signature, not the channel, is the trust — a tampered copy
  fails verification wherever it is found.

## Verification

A directory fails verification if **any** of these hold:

- the `directory_id` does not match the recomputed hash of the body
  (the list was altered after signing);
- the signature does not verify against the maintainer's public key;
- `valid_until` is not after `created_at`, the validity exceeds
  90 days, `created_at` is absurdly in the future, or the directory
  has expired;
- the peer list is empty, over 100 entries, unsorted, or contains a
  malformed, credentialed, or non-public/non-`.onion` URL.

A failing directory is rejected whole. A node never adopts half a
directory.

## Using it

```python
from cypherstack.identity import Identity
from cypherstack.directory import PeerDirectory
from cypherstack.node import VolunteerNode

# A volunteer publishes a directory (signs it locally, nothing is sent).
maintainer = Identity.generate()
directory = PeerDirectory.create(
    maintainer,
    ["http://node-a.example:8777", "http://node-b.example:8777"],
    valid_days=30,
)
print(directory.to_json())  # distribute this JSON however you like

# A node operator loads it — after deciding they trust this maintainer.
node = VolunteerNode("my-node", "./data", port=8777)
added = node.load_directory_json(directory.to_json())
print(f"adopted {added} peers")
```

`VolunteerNode.load_directory()` accepts a `PeerDirectory` object;
`load_directory_json()` accepts its JSON text. Both return the number
of peers newly added and add nothing if verification fails. A node
never adds its own base URL as a peer, and loading the same directory
twice is a no-op.

## What this does not do

- It does not authenticate peers: a peer's posts are verified by
  their own signatures, never by their presence in a directory.
- It does not rank or score peers, and it does not remove dead ones —
  a peer that stops answering simply yields nothing in the next gossip
  round.
- Peer addresses are public, so they may not carry secrets: a
  node's `/info` serves its peer list verbatim and the status page
  republishes it, so an operator `--peer` (like a directory entry)
  with credentials or a query token is refused before adoption,
  without echoing it — as are a fragment, a missing host and an
  impossible port, which gossip could only ever fail against
  silently. Loopback, LAN, `.onion` and reverse-proxy-subpath
  peers remain the operator's own choice; a peer behind an
  authenticating proxy is not supported, since the node API is
  unauthenticated by design.
- It does not hide the peer list: anyone who can read the directory
  can see which nodes it lists. Operators who need their node address
  private should run behind Tor (see `docs/ANONYMITY.md`) and share
  the `.onion` address only with maintainers they trust.
