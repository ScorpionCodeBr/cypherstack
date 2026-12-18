# Full-text search (v0.3)

Search in CypherStack is an index, not a service. There is no search
server to ask, to trust, or to censor: every reader builds the index
locally, over the posts their own node already holds, and it never
leaves the device. A post your node never fetched cannot be found —
that is by design, not a limitation to work around.

## What it searches

- **Python library** — `cypherstack/search.py`: `SearchIndex`,
  `search_posts()`, and `ContentStore.search()` in `cypherstack/store.py`.
- **Reader** — `frontend/src/lib/search.ts`, the same logic in
  TypeScript, with a search box in the Read tab. Both implementations
  were checked to agree on the same posts and queries (see below).

## Query language

| Query | Meaning |
|---|---|
| `mesh` | posts containing the word `mesh` |
| `mesh censorship` | posts containing **both** words (AND) |
| `"mesh network"` | posts containing the exact phrase, in order |
| `mesh*` | posts containing a word starting with `mesh` (`mesh`, `meshes`, `meshing`) |
| `cafe` | finds `café` — matching is case- and accent-insensitive |

An empty query finds nothing (the reader shows the full feed instead).
Single-letter tokens are ignored. A term with `*` is a prefix term;
anything else is an exact term. A query is capped at 8,192 Unicode
code points and 256 clauses — far above anything typed into a search
box, on both implementations. Over either cap the query finds
nothing: it is refused whole, never truncated, because dropping
clauses from an AND would return posts the query excluded.

## Ranking

Ranking is deliberately simple and explainable, so a reader can tell
why a post ranked first. Each clause contributes a fixed weight per
field it hits in:

| Hit | Weight |
|---|---|
| exact tag token | 4 |
| title token | 3 |
| body token | 1, plus up to +2 for extra occurrences |
| quoted phrase in title | 6 |
| quoted phrase in tags | 4 |
| quoted phrase in body | 3 |

Results are ordered by score (highest first), then newest first by
*effective* time — `min(created_at, first_seen)` from the caller's
local receipt record (reliable time, `docs/RELIABLE_TIME.md`) — then
by CID. A future-dated post therefore cannot win a search tie over
posts received earlier, exactly as it cannot pin the feed:
`ContentStore.search()` passes the store's record,
`VolunteerNode.search_encrypted()` the same record for envelopes,
and the reader passes its local first-seen record. A direct caller
that passes no record (or a post missing from it) gets the
pre-policy behaviour: ties break on the author-asserted
`created_at`. Malformed record entries are ignored, never trusted.
The library exposes `search_scored()` when the caller wants the
scores.

## Locked posts are searchable by their teaser

Encrypted envelopes carry a plaintext title and tags (the teaser —
see `docs/ENCRYPTED_POSTS.md`), and search covers exactly those
fields, with the same query language, weights, and ranking as open
posts: `search_encrypted_posts()` / `search_encrypted_posts_scored()`
in the Python library, `VolunteerNode.search_encrypted()` over the
envelopes a node holds, and `searchEncryptedPosts()` in the reader,
where the one search box now means the same thing for locked and
open posts (accent-insensitive terms, quoted phrases, prefix terms —
previously the reader matched locked posts by naive substring, so
`cafe` missed a `café` title and `mesh*` searched for a literal
asterisk). The ciphertext is never searched, folded, or tokenized:
a word that exists only inside the locked body matches nothing, on
either implementation, and search can neither leak nor pretend to
know anything about the body. A locked post ranks exactly as an
open post with the same title and tags would; it simply has no body
field to score in. Python/TypeScript agreement for envelope search
is proved by `scripts/search_check.py` (same ranked CIDs and scores
for term, accent, phrase, prefix, AND, body-only, and empty
queries, each run with and without a first-seen record — the
fixture's future-dated envelope wins its tie on its claim and loses
it once receipt caps it, on both sides).

## What the index holds

The index is in-memory only. It maps each term to the CIDs that carry
it, per field (tags / title / body), and keeps the post objects so a
search can return them ranked. Two lazy, derived caches sit on top:
the folded (lowercased, accent-stripped) text of posts a phrase
search has actually examined — so the first phrase search over a
post folds it once and every later phrase is a substring scan,
instead of a re-fold per query per phrase — and the sorted term list
per field, so a prefix clause bisects to the terms it matches
instead of scanning the whole vocabulary. Both are dropped or
invalidated when posts are added or removed. The store owns the
ground truth on disk; the store builds the index from it lazily, on
the first `search()` — never at startup. Indexing every held body
was the largest single startup cost (measured 2026-12-18: roughly
two thirds of load CPU for accented essay-length posts, ahead of
signature verification and parsing combined), and neither the node
nor the desktop app searches through the store — there is no search
route, the reader searches its own fetched copies — so every start
paid for an index nothing consulted. Verification is not deferred
with it: every file is still parsed and fully verified at load, so
a tampered or forged file on disk is refused exactly as before.
Once built, the index is updated on `put()`, and pruned or deleted
posts are removed from it when they leave the store; the first
search after a start pays the one-time build, under the store lock.
Startup itself stays linear in the archive — reading, parsing, and
verifying every held post is the price of never trusting the disk,
and there is no cache that skips it.

## Guarantees

- **No network call.** Search runs entirely on the local store.
- **No unverified posts.** The store only indexes posts that passed
  verification at the door, so a search can never surface a forgery.
- **No tracking.** The index records which local posts contain which
  words. It records nothing about who searched, what they searched
  for, or when — and it is never sent anywhere.

## Cross-implementation agreement

`search.py` and `search.ts` share tokenization, weights, AND
semantics, and tie-breaking (score, then effective time when a
first-seen record is passed, then CID). They were verified to return the same
posts in the same order for the same queries (single term,
accent-insensitive term, exact phrase, prefix + AND combination) on a
shared fixture. If either side changes the ranking, the other must
change with it — the two files carry a comment saying so.

## Limits, stated plainly

- Search only sees what the local node holds. A reader who wants to
  find a post must first fetch it (follow the author, or sync with a
  node that has it).
- There is no stemming: `censor` does not match `censorship` — use a
  prefix term (`censor*`) for that.
- There is no typo tolerance. A misspelled query finds nothing, and
  the reader says so rather than silently guessing.
- Speed, stated as costs rather than adjectives: the first phrase
  search over a post still folds its text once (an accented
  near-maximum body is the expensive case), and the folded cache
  then holds roughly the examined text's own size for the index's
  lifetime; a phrase scan is linear in the candidate text; a prefix
  that genuinely matches most of a hostile vocabulary is linear in
  the terms it matches — they are never silently truncated, because
  any one may carry a post no other term carries. Search is
  local-only, so these are reader-app costs, not a remote surface.
- Effective-time tie-breaking is only as good as the local receipt
  record: a post with no record (never observed by this node or
  reader, or dropped from the reader's bounded 1,000-sighting
  record) ties on its author-asserted claim until it is seen
  again. Different nodes and readers break the same tie
  differently — local policy, not consensus.
