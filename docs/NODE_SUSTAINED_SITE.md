# A site for plain browsers, sustained by its own nodes

*Design, plus a small proof of concept that runs today. Nothing here
is a live network, a registered name, or a chain. The honest limits
are part of the design, not fine print.*

The reader this document is about will never install the software.
They have a plain browser, a link somebody sent them, and about
eight seconds of patience. Can they read CypherStack — really read
it, not a brochure about it — without a central server existing
anywhere?

Yes, with one correction that decides everything else:

> **Somebody serves each visit. Nobody is the center.**

A plain browser speaks DNS and HTTPS to *some* address. There is no
such thing as a web page with no server in the path of that access;
anyone who promises one is hiding the server, usually inside a
gateway. What can be eliminated — completely — is the central
server: the owner, the source of truth, the one machine whose
seizure, bankruptcy, or change of mind ends the publication. The
volunteer who serves you a page can be anybody, is interchangeable
with everybody else, and cannot change a word of what they serve
and still pass verification.

That last clause carries weight, and an adversarial review of the
first proof of concept is why it is there. Signed documents alone do
not protect the HTML a plain-browser reader actually sees: the first
verifier hashed pages against the exporter's own manifest, so a
volunteer could keep the genuine posts, replace a page with a lying
one, re-sign the manifest, and be accepted. Verification now
re-renders every page from the author-verified posts and demands
byte equality, which closes that hole for anyone who checks the
folder — and a page a reader was simply handed, unchecked, is only
as honest as its server until somebody does. That gap is exactly
what the verifying shell in layer 2 exists to close, and it is not
built yet.

## Why this is possible at all

Most websites need a center because the center is where the truth
lives: the database says what the post is, so whoever runs the
database can edit, hide, or lose it. CypherStack moved the truth
into the documents themselves, before this document was written:

- A post is addressed by the hash of its content and signed by its
  author's key (`cypherstack/post.py`). Change one byte and the
  address changes; forge the address and the signature fails. A
  server can refuse to serve a post. It cannot alter one.
- An identity is a key pair made on the author's own machine
  (`cypherstack/identity.py`). No account exists for a server to
  suspend.
- Nodes already replicate by gossip, copying what they lack from
  whoever has it, verifying everything at the door
  (`cypherstack/sync.py`, `VolunteerNode.gossip` in
  `cypherstack/node.py`). There is no leader and no consensus round
  to capture.
- Lists of peers can themselves be signed documents, so discovery
  travels as data rather than as a service
  (`cypherstack/directory.py`).
- Pages per author and per post, with every author byte escaped,
  already exist (`cypherstack/publication.py`), as do community
  archives any node can re-import (`cypherstack/pruning.py`), a
  static status page any volunteer can regenerate
  (`scripts/status_page.py`), and an installed app whose network is
  off until its owner switches it on (`cypherstack/desktop.py`).

The sister projects in this family — a library and an audio library
built on the same ideas — have already paid for several of these
lessons in public, and this design reuses them rather than
relearning them: an opt-in network that is off by default and
propagates transitively (a work placed on one node reaches a third
that only ever talked to the second, with the first switched off),
signed catalogs that are refused when tampered with, static sites
generated from the signed collection, and an installed program in
its own window for the people who do want the software. Reuse is at
technical discretion, piece by piece; the rule is only that a proven
mechanism is not reinvented worse.

So the content problem is solved, and the distribution problem is
mostly solved. What remains is the door: how a stranger's browser
gets its first page, and what name they type.

## The design, in layers

### 1. Volunteer mirrors — the main door

Any node with a public address can serve a read-only static mirror
of the plain signed posts it already holds: an index, a page per
post, the signed documents themselves, and a manifest listing the hash of
every file, signed by the exporting volunteer's key. Many mirrors,
many domains, none of them official, none of them necessary. A
mirror that censors a post has censored only itself; a mirror that
disappears takes nothing with it, because the posts were never *in*
it the way a database holds them — it held copies of documents that
verify anywhere.

This layer exists now, as the proof of concept below.

### 2. A small identical shell that verifies in the browser

A static snapshot goes stale, and a reader should not have to trust
that the page they are looking at matches the signed document beside
it. The next layer is a minimal static shell — the same bytes on
every mirror — which, once loaded, fetches signed posts from several
nodes, checks each hash and signature *inside the reader's browser*,
and only then renders. The mirror that delivered the shell cannot
forge a text, because the shell believes signatures, not servers;
it can only refuse, and refusal is answered by asking the next node,
or by loading the identical shell from another mirror.

Two honest notes. The shell itself arrives over HTTPS from somebody,
so a malicious mirror could serve a lying shell to a first-time
visitor who has nothing to compare it with — multiplicity, pinned
hashes published in many places, and the cache below narrow this;
they do not make it metaphysically impossible. And this layer is
designed, not built: the slice is a verifier in the browser reusing
the protocol's existing canonical form, then multi-node fetch, then
rendering. It is labelled unbuilt here so nobody mistakes the
photograph for the film.

### 3. The browser remembers

A service worker can cache the shell and the signed posts already
read, so a returning reader keeps reading through an outage, a
seized domain, or a train tunnel, and re-checks signatures rather
than re-trusting a server. Reading is the easy direction, and this
is where it gets genuinely comfortable.

### 4. Browsers talking to browsers, later and optionally

Direct peer connections between browsers exist, and one day a
reader's browser could fetch a post from another reader. The limits
are structural, not a lack of effort: two browsers still need
somebody to introduce them, home connections hide behind address
translation that often refuses direct contact, and the fallback is a
relay — a server again, hopefully one of many. Worth adding when
there are readers to connect; a poor foundation to start from.

## The name is the hard part, and web3 is a small part of it

Content can be centerless. A human-readable name resists. An
ordinary domain is rented from a registry, resolved by a hierarchy,
and seizable one at a time. The defense is multiplicity, not
invincibility: many mirrors under many names in many jurisdictions,
plus onion addresses for readers who use them, plus the installed
app, which needs no name at all.

Name registries on a chain — what is usually meant by a web3 site —
fit here in exactly one narrow role: a small, optional pointer from
a name to the hash of the newest signed manifest. Never the content
(chains are slow, expensive, and public forever), never a payment
required to read, never the only door.

The browser reality, checked in December 2026, keeps that role
small. A few browsers resolve chain-registered names and
hash-addressed content natively; the dominant ones do not, and the
compatible ones are a minority of readers. Even where resolution is
built in, the lookup commonly passes through the browser maker's own
servers and the content through a public gateway — and at least one
browser that once shipped a local node removed it in 2024, leaving
the gateway. A single gateway is a central server wearing a costume:
it can log, refuse, and be seized exactly like the thing it replaced.

So there are two doors, and they are not equals:

1. **HTTPS mirrors for the plain browser** — the main door, for the
   reader who installs nothing and has never heard of any of this.
2. **A chain-registered name, as an official second door** — extra
   resilience for the *address*, for readers who already use a
   browser with native resolution of such names. It points at a
   hash. It does not replace the nodes, serve a page, or make a
   single post more available.

The second door has real requirements, and the mirror is born
meeting them rather than adapted later. In the form the name
registries themselves document: the name carries a content-hash
record pointing at hash-addressed content (a fixed snapshot, or a
mutable pointer to the newest one); the site behind it must be
fully static, with no backend; every link must be relative, so the
identical folder works under the name, under a gateway, under a
volunteer's domain, and from disk; and the files must be actively
kept — pinned — by at least one machine, because a hash nobody
holds is an address to nothing. In this design the pinners are the
users' own nodes, which is the point: the collection survives
because its readers hold it, not because a hosting bill is paid.
`check_static_requirements` in `cypherstack/mirror.py` checks the
static, backend-free, relative-link part with a real HTML parser —
tags, attributes in every quoting and case, event handlers, meta
refreshes, srcset, styles — and tests prove the generated mirror
passes and the known bypass spellings fail. It is not a browser, and
a browser is the only complete judge of HTML; a verified mirror does
not rest on it, because byte-exact re-rendering is stronger than any
lint. The check is for stating and testing the static property on
its own, including on folders nobody has verified.

What remains for that door is named, and deliberately not done:
registering a name costs money and is a real-world act, so it is a
future decision for the maintainer, taken when there is a network
worth naming. It would need a name chosen, a wallet and fees, the
content-hash record set to the current snapshot, and a habit of
updating that record — or a mutable pointer — as new snapshots are
signed. No name is registered, no chain is touched, and no money
moves in anything in this repository.

## The proof of concept, running today

`cypherstack/mirror.py`, demonstrated by `scripts/mirror_demo.py`
and tested in `tests/test_mirror.py`:

```bash
python scripts/mirror_demo.py mirror-demo
python -m http.server --bind 127.0.0.1 --directory mirror-demo 8000
# open http://127.0.0.1:8000/ in any browser
```

A node exports the plain signed posts it holds as a static site with
a signed manifest. Anyone verifies the folder offline: exact
manifest form, the manifest's ID against its content, its signature,
exactly the listed files and no others, every file's hash, every
post against its own author's key, and finally every page — each
post page and the index — byte for byte against a deterministic
re-rendering of those verified posts. Each file is read once, within
a stated byte bound derived from what honest code can produce. The
tests prove, with the origin store deleted outright, that the
content is still readable over plain HTTP from a second copy of the
folder, importable into a fresh node that never met the first, and
that an altered page, an altered manifest, a smuggled extra file, a
path escaping the folder, a snapshot re-signed by the wrong key, a
perfectly consistent signed manifest wrapped around a forged post,
and — the case an adversarial review found open — genuine documents
under lying, script-carrying or swapped HTML re-signed by an
attacker or by the pinned volunteer are all refused. No manifest
can vouch a post into existence, and none can bless words its
authors never signed.

Two consequences, plainly. Byte equality is with *this* rendering,
so a folder exported by older proof-of-concept code — no dates, no
content-security policy — does not verify under newer code; that is
intended while the mirror has never shipped in an installer, and
re-exporting the same signed posts is the whole migration. And
verification checks a folder at a moment: whoever serves it could
change files afterwards, which is why the check belongs to whoever
takes the folder in, and why many mirrors matter.

Retractions and encrypted text, stated rather than implied.
Encrypted envelopes are absent from a mirror entirely — a public
static folder is the wrong door for paid or private text — so a
mirror carries plain signed posts only, never everything a node
holds. A live node's store already drops a post its author
retracted, and the exporter also accepts verified tombstones so a
stale store or archive, handed those tombstones, does not
resurrect retracted text; a stranger's
tombstone censors nothing. But a snapshot does not update: a mirror
exported *before* a retraction keeps the text until whoever serves
it replaces the folder. Deletion-that-sticks ends at a stale
mirror's door, and no static design can honestly promise otherwise.

What it does not prove: a live network, discovery, updates
travelling between nodes, verification inside the browser, a name
anyone can type, or a single real reader. A mirror is a photograph,
stale the moment it is taken, bounded here to a stated number of
posts and a stated size per file, because verification reads every
file a stranger lists — the total job is still posts times post
size, which is what checking a snapshot means, but no single file
or manifest is unbounded. The manifest proves only that one key
exported this set at a stated time (in or after 2020; within that
window a stamp can still be backdated, because a stated time is not
proof of when anything happened); readers who care which volunteer
pin that key. Completeness and freshness are claims no snapshot can
make about itself.

## Limits that stay true at every layer

- **Somebody serves each visit.** Availability is volunteers switched
  on, holding copies. A rare post nobody keeps is gone; replication
  is a social fact before it is a technical one.
- **A home node usually cannot serve the plain web directly.** Behind
  address translation, without a public address and a valid
  certificate, it can hold, verify, gossip, and export — but the
  mirrors a stranger's browser can reach are volunteers with public
  addresses, or relays. Pretending otherwise would design for a
  network that does not exist.
- **Domains fall one at a time.** Multiplicity is the whole defense,
  and it works only if the mirrors are genuinely many and genuinely
  independent.
- **Reading is easy; publishing deserves the app.** A browser can
  hold a key and sign, and for a casual post that may be enough — but
  a key in browser storage is fragile, easily cleared and easily
  stolen by anything that compromises the page. Authors, whose key
  is their name, should use the installed program.
- **Addresses are visible.** A mirror sees the network address of
  who reads it, as every web server does; without an anonymity
  network or a VPN, reading is not anonymous merely because writing
  can be. Many mirrors means no single one sees everyone — it does
  not mean no one sees you.
- **Spam and abuse have no central janitor.** Each mirror chooses
  what it carries, readers filter their own view, signed curation
  can be followed or ignored. That is the design working, including
  on the days it is inconvenient.

## When to build the rest

Not now, and not for show. A chain-registered name bought before
there are readers is cost and dependency with no beneficiary; a
browser-to-browser layer with no browsers is a diagram. The trigger
is a real volunteer network: nodes that are not the author's,
mirrors that strangers actually read. Then, in order: the verifying
shell, the cache, signed mirror lists travelling by the same gossip
that already carries posts, and only then — judged on cost,
censorship resistance, and what plain browsers can actually resolve
at that date — an optional name pointing at a hash.

What is free to prepare is already being prepared: content addressed
by hash, signed manifests, a mirror any node can export, an opt-in
network reused from the sister projects. When the readers arrive,
the site should already be the kind of thing that no one can switch
off — because no one, in particular, is running it.
