# Mobile reader & offline reading (v0.3)

Two halves of the same promise: the reader must work on the phone in
your pocket, and it must keep working when the network does not.

## Mobile-friendly reader

The frontend is a single responsive page — no separate mobile app, no
app store, nothing to install (an app store is a choke point; see
`docs/JURISDICTION.md`).

- **Layout** (`frontend/src/index.css`, `@media (max-width: 640px)`):
  tabs stretch to fill the row, the toolbar stacks with the node URL
  and search full-width, cards and the full post lose their desktop
  padding, headings shrink one step.
- **Touch targets**: tab buttons are 44px tall, the publish button is
  full-width and 48px tall, small buttons are at least 44px. A thumb
  should never have to aim at a 12px link.
- **No iOS auto-zoom**: inputs and textareas use a 16px font on small
  screens, so focusing the writer does not zoom the page (iOS Safari
  zooms any input under 16px).
- **No horizontal scroll**: long CIDs and public keys already break
  anywhere (`word-break: break-all`); the mobile rules keep the
  toolbar from overflowing by letting it wrap.
- The viewport meta tag (`width=device-width, initial-scale=1.0`)
  was already in `frontend/index.html`.

Verify by hand: open the dev server on a phone (or a narrow browser
window) and read a post, follow an author, and publish one. The
desktop layout is unchanged — the media query only applies at 640px
and below.

## Offline reading of already-fetched posts

A node can go away, and so can the reader's connection. Posts the
browser already fetched are saved in `localStorage`
(`cypherstack.posts.cache`), so the reader keeps working offline.
Locked posts ride along as envelopes under their own key
(`cypherstack.encrypted.cache`): the signed ciphertext and its
plaintext teaser are public data, so a reader holding the key can
still unlock offline — the key and the decrypted body are never
cached. Verified retract tombstones persist under a third key
(`cypherstack.retracts.cache`), so a retraction this browser has
already verified is not forgotten when a later load cannot reach a
node, cannot fetch the retract listing, or reaches an older node
that still serves the post — without that memory the retracted
post would reappear and be re-cached. Verified key-revocation
statements persist under a fourth key
(`cypherstack.revocations.cache`) for the same reason: without
that memory, a reload with no node reachable would render cached
posts by a revoked or rotated key with no banner, even though
this browser had already verified the statement. Verified tip
profiles persist under a fifth key (`cypherstack.tips.cache`)
for the same reason again: without that memory, the "tip
author" panel would vanish offline even for authors whose
profile this browser already verified — and a stale node still
serving a pre-retraction profile could resurrect retracted
(possibly compromised) tip addresses after this browser
verified the newer signed empty retraction profile.

### Behaviour

1. **On load**, the feed starts from the cache immediately — the reader
   sees posts (and locked envelopes) before the node even answers.
   Tombstone verification is asynchronous, so cached content its
   author later retracted — a plain post or a locked envelope —
   can be on screen for the first moments; a mount effect then
   purges it from the feed and its cache as soon as the remembered
   tombstone verifies.
2. **On a successful fetch**, fresh posts and envelopes merge into
   their caches (fresh wins on the same CID; cache-only posts and
   envelopes survive a node that pruned them, never held them, or
   is censoring them — one empty or censoring node's listing is
   not proof a post is gone and must not wipe this browser's
   copies). A cache-only post is kept only when no remembered or
   newly learned tombstone retracts it and its signature verifies
   here, so a forged entry a lying node once got cached is dropped
   instead of persisting across every later node; the status line
   counts cache-only posts separately, never crediting them to
   the node. A failed envelope listing keeps the cached
   envelopes: unknown coverage is not proof the node holds none.
3. **When no node answers**, the reader shows the cached posts and
   locked envelopes with a status line that says so, including the
   cache's age (`offline — showing N cached post(s) and M locked
   from <date>`). Cached items are still signature-verified before
   display, exactly like fresh ones — a stale cache can never
   smuggle in a forgery.
4. **With no cache either** (first visit, cache cleared), the reader
   falls back to the labelled runtime-generated demo posts, as before.
5. **Your own posts join the cache** when published — locked ones
   as envelopes only — so a post you just wrote stays readable (or
   unlockable, with your key) here even if the node never answers.
6. **Verified revocation statements are remembered.** On load,
   remembered statements seed the key status of the authors on
   screen — including authors who appear only from the offline
   caches — re-verified before any banner shows, before or
   without any node answer. A live answer adds only statements
   that verify for that author to the cache and resolves status
   from the remembered+fresh merged set, so a failed or empty
   fetch erases nothing and a node that has not seen the newest
   statement cannot downgrade a remembered newer one. Your own
   commitment/revoke is remembered only through the read-back
   after a node accepts it, never merely because it was signed
   locally. Banner behaviour is unchanged: nothing is hidden and
   nobody is auto-followed.
7. **Verified tombstones are remembered.** On a successful fetch,
   remembered tombstones are consulted (and re-verified against
   each post and envelope) before the node's listing, so a failed
   listing or a node still serving the content cannot resurrect
   it; newly verified tombstones join the cache, including one
   listed for content held only in a cache. Offline, cached posts
   and envelopes are filtered through remembered tombstones
   before display and hidden ones are purged from their cache.
   Your own tombstone — for a post or a locked envelope — is
   remembered once a node accepts it, not before, so a failed
   publish keeps the content (and its retract control, for
   retrying) visible here instead of hiding it locally while it
   is still up everywhere else.
8. **Verified tip profiles are remembered.** On load, remembered
   profiles seed the tip panel of the authors on screen —
   including authors who appear only from the offline caches —
   re-verified for that author before any address shows, before
   or without any node answer. Opening a panel asks the node:
   a verified newer profile (or retraction) joins the cache
   and is shown, while a failed or empty fetch, an unverifiable
   or stranger-signed answer, or a stale node serving an older
   profile cannot take away or downgrade the remembered one —
   retracted addresses are never resurrected by an older
   non-empty profile. Your own profile or retraction is
   remembered only through the read-back after a node accepts
   it, never merely because it was signed locally, so an
   unaccepted retraction never hides your old addresses here
   while nodes still serve them.

### Bounds and safety

- **200 posts, ~1 MiB of JSON** — newest first, oldest dropped first.
  A single post larger than the whole budget is dropped, not kept.
  Locked envelopes have their own **100 envelopes, ~1 MiB** budget
  under the same rules; both caches share the browser's per-origin
  quota, and a save that hits it fails soft (see below).
- **Envelopes are exact-shape**: an entry with any field beyond the
  nine a signed envelope carries — a `key`, a decrypted `body`,
  anything — is refused on load and dropped on save. The cache
  holds ciphertext and teaser only, never a secret.
- **Tombstones are bounded and exact-shape**: newest **1,000
  statements, ~512 KiB** (a statement is ~380 bytes of JSON, so the
  count cap binds first; the byte cap is the backstop, sized at
  half a share because the post and envelope caches already budget
  ~1 MiB each against the shared quota). An entry with any field
  beyond the six a signed tombstone carries is refused on load and
  dropped on save; duplicates collapse by RID and by post+author
  (newest wins). Only tombstones verified against a post this
  browser holds are remembered — a stranger's tombstone is not
  cached, and a lying node cannot fill the cache with statements
  for posts nobody here has.
- **The tombstone cache is shape-only.** It does not verify
  signatures; every cached tombstone is re-verified against the
  actual post (hash, signature, signed by that post's own author
  key) before it hides anything, so a forged or stranger-signed
  entry planted in the cache hides nothing.
- **Revocation statements are bounded and exact-shape**:
  most-recently-remembered **500 statements, ~256 KiB** (at most
  two per author — the newest commit and the newest revoke, the
  slots a node keeps — so 250 authors' key status; a statement is
  ~430 bytes of JSON, so the count cap binds first and the byte
  cap is the backstop, sized at a quarter share of the shared
  quota). An entry with any field beyond the eight its kind
  carries — a commit carrying a `successor`, a revoke carrying a
  `successor_commit`, anything — is refused on load and dropped
  on save. Duplicates collapse by author+kind at the highest
  `seq`; an equal `seq` keeps the first-seen statement and a
  lower-seq replay never downgrades, mirroring node semantics.
  Recency is when this browser last saw the author's statements
  verified, not the author-asserted `created_at`. Only statements
  that verify for their author are remembered — unverified
  node-supplied junk never enters the cache, so a lying node
  cannot fill it and evict a real remembered banner.
- **The revocation cache is shape-only** too. It does not verify
  signatures; every remembered statement is re-verified
  (`resolveKeyStatus`) before any banner shows, so a forged or
  stranger-signed entry planted in the cache shows nothing, and a
  shown status is never downgraded by a later weaker resolution.
  No banner still never proves a key is active.
- **Tip profiles are bounded and exact-shape**:
  most-recently-remembered **250 profiles, ~256 KiB** (one per
  author — the newest profile, the slot a node keeps; a typical
  profile is a few hundred bytes of JSON and a maximal one
  ~2 KiB, so the count cap binds first for typical profiles and
  the byte cap is the backstop, sized at a quarter share of the
  shared quota). An entry with any field beyond the six a signed
  profile carries — or an address entry beyond
  network/address/label, a smuggled `key` or `body`, an unknown
  network, an invalid or duplicate address, more than 8
  addresses or 2 per network, a label that is a link — is
  refused on load and dropped on save; the empty retraction
  profile is valid shape. Duplicates collapse by author at the
  newest `updated_at`; an equal timestamp keeps the first-seen
  profile and an older replay never downgrades, mirroring node
  newer-wins semantics. Recency is when this browser last saw
  the author's profile verified, not the author-asserted
  `updated_at`. Only profiles that verify for their author are
  remembered — unverified node-supplied junk never enters the
  cache, so a lying node cannot fill it and evict a real
  remembered retraction.
- **The tip cache is shape-only** too. It does not verify
  signatures; every remembered profile is re-verified
  (`verifyTipProfile`, for that author) before any address
  shows, so a forged or stranger-signed entry planted in the
  cache shows nothing, and a shown profile is never downgraded
  by a later older resolution. No panel content still never
  proves an author published no tip addresses anywhere.
- **Versioned payload** (`version: 1`): a future format change makes
  old caches load as empty instead of misreading them.
- **Corrupt entries are deleted** on sight, so one bad write cannot
  poison every later load; entries that fail validation are filtered
  out and the valid ones survive.
- **A failing storage never breaks the reader**: a save that throws
  (quota, private mode) returns `false` and the app carries on
  without a cache.
- **Merging**: when fresh posts arrive, they win over cached copies of
  the same CID; cache-only posts survive (a node may have pruned a
  post the reader already has). The feed shows the untrimmed union
  (`unionPosts`); saving trims it to the cache bounds, so an old
  cache-only post can still be evicted by newer posts — survival
  is within the bounded cache, not forever.

### Privacy

The caches hold only the signed posts, envelopes, tombstones,
revocation statements and tip profiles themselves — public by
design. No identity, no private key, no
decryption key, no decrypted body, no follows/blocks (those live
under their own keys), no read history, no timestamps of what you
read. (A remembered tombstone does record, locally, that this
browser saw a post retracted — like the post cache records that it
saw the post.) Clearing the browser's site data clears the
caches; so do the `clearCachedPosts()` /
`clearCachedEncryptedPosts()` / `clearCachedRetracts()` /
`clearCachedRevocations()` / `clearCachedTipProfiles()`
helpers.
Nothing in a cache is ever sent anywhere: it is only read back by
the same browser.

## Writer draft autosave

The unpublished draft — title, body, tags and the encrypt toggle
— autosaves to localStorage on every change (`cypherstack.draft`,
`frontend/src/lib/draft.ts`) and is restored on load, so a reload,
a crashed tab, or a mobile browser killing the page no longer
erases a long text. Restoring the toggle matters as much as the
text: a draft meant to be locked cannot come back silently set
to publish in the clear.

The draft is bound to the author's public key. It is restored
only for that identity; switching identity shows that author's
stored draft (or empty fields), never the previous author's text,
and switching by itself never clears another author's stored
draft — so a draft written under one pseudonym cannot be
published under another by accident. There is one draft slot:
typing a new draft under a different identity replaces the stored
one. A confirmed publish empties the fields, which forgets the
stored draft; emptying the fields by hand does the same. Exact
stored shape only (a planted extra field refuses the entry), a
~1.25 MiB byte cap, and a failing or full storage simply does not
autosave — the in-memory draft is untouched.

Honest limits: the draft is plaintext in this browser's
localStorage, the same place the identity's private key already
lives — never sent anywhere, but readable by anyone with this
browser profile, including a draft meant for an encrypted post
(the envelope's key is still never stored). Clearing site data
forgets it, and a maximal draft may not fit beside full caches.

## Followed and blocked authors

The followed/blocked author sets (`cypherstack.follows`,
`cypherstack.blocked`, `frontend/src/lib/authorSets.ts`) persist
in the same plain JSON array format as always, so existing lists
keep working — but they are no longer loaded with a bare cast or
saved with an unguarded `setItem`. Loading keeps only well-formed
author keys (64 lowercase hex), deduplicated and capped at 2,000
entries; a non-array or corrupt entry is deleted, and an entry
carrying junk is rewritten cleaned instead of being re-saved
forever. Saving writes only well-formed keys, refuses an over-cap
set without clobbering the stored one, and never throws: with
storage full (the caches and a maximal draft can approach the
per-origin quota), following or blocking still applies in memory
for the session instead of the toggle failing outright.

Honest limits: both sets are per-browser, a toggle that could not
persist may not survive a reload, and clearing site data forgets
them. Neither set is ever sent anywhere.

## The chosen node address

The node address in the toolbar (`cypherstack.nodeUrl`,
`frontend/src/lib/nodeUrl.ts`) persists too. It used to live only
in component state, so every reload silently reset a reader
pointed at a volunteer node back to the local default
(`http://127.0.0.1:8777`) — the address had to be retyped after
every reload or killed mobile tab, and a publish attempted before
noticing the reset went where no node answers. Only a well-formed
node base address loads or saves: an absolute `http:`/`https:` URL
or a same-origin absolute path like the dev proxy's `/node`,
normalized (trimmed, no trailing slash, so request paths never
double to `//posts` — the client strips a trailing slash too).
Credentials, a query string and a fragment are refused and never
persisted; a corrupt or invalid stored entry is deleted and the
default applies; an invalid edit never clobbers the stored
address; failing storage never breaks the reader.

Honest limits: per-browser (clearing site data forgets it), and
the stored node is trusted exactly as a typed one is — for
availability and for seeing this browser's address and CID
lookups, never for content, which stays signature-checked in the
reader. On a shared browser, check the address shown before
publishing.

## Files

- `frontend/src/lib/offline.ts` — the caches: `saveCachedPosts`,
  `loadCachedPosts`, `unionPosts`, `mergePosts`, `trimForCache`,
  `clearCachedPosts`,
  the envelope twins `saveCachedEncryptedPosts`,
  `loadCachedEncryptedPosts`, `mergeEncryptedPosts`,
  `trimEncryptedForCache`, `clearCachedEncryptedPosts`, and the
  tombstone twins `saveCachedRetracts`, `loadCachedRetracts`,
  `mergeRetracts`, `trimRetractsForCache`, `rememberCachedRetracts`,
  `clearCachedRetracts`, and the revocation twins
  `saveCachedRevocations`, `loadCachedRevocations`,
  `mergeRevocations`, `trimRevocationsForCache`,
  `rememberCachedRevocations`, `clearCachedRevocations` (plus
  `revocationStatementsForAuthor`,
  `verifiedRevocationsForAuthor` and `preferKeyStatus`, the
  seed/merge/no-downgrade rules App.tsx applies), and the tip
  twins `saveCachedTipProfiles`, `loadCachedTipProfiles`,
  `mergeTipProfiles`, `trimTipProfilesForCache`,
  `rememberCachedTipProfiles`, `clearCachedTipProfiles` (plus
  `tipProfileForAuthor`, `verifiedTipProfileForAuthor` and
  `preferTipProfile`). Pure functions over a `Storage`-like
  object, so they are testable without a browser.
- `frontend/src/App.tsx` — starts the feed from the cache, saves on
  fetch and on publish, shows the offline status.
- `frontend/src/index.css` — the mobile media query.
- `scripts/offline_check.py` + `scripts/offline_harness.mjs` — the
  check: compiles the real module with the project's `tsc` and runs
  it in Node against a fake storage (190 assertions: round-trip,
  corrupt/stale entries, merge rules, the caps, failing storage,
  the envelope cache's ciphertext-only refusals, the tombstone
  cache's exact-shape refusals and deduplication, the
  revocation cache's exact-shape refusals, author+kind
  deduplication at the highest `seq` with equal-seq first-seen
  and no lower-seq downgrade, and the no-downgrade status rule,
  and the tip cache's exact-shape refusals, author
  deduplication at the newest `updated_at` with equal-timestamp
  first-seen and no older-replay downgrade — a remembered
  retraction is never resurrected — and the no-downgrade profile
  rule).
- `tests/test_offline.py` — pytest wrapper (skipped where node or the
  frontend toolchain is unavailable).
- `frontend/src/lib/draft.ts` — the writer draft autosave:
  `saveDraft`, `loadDraft`, `clearDraft`, `isEmptyDraft`, bound to
  the author's public key.
- `scripts/draft_check.py` + `scripts/draft_harness.mjs` — the
  check (20 assertions: round-trip with the encrypt toggle,
  author binding, corrupt/extra-field refusal, byte cap, failing
  storage).
- `tests/test_draft.py` — pytest wrapper, same skip rule.
- `frontend/src/lib/authorSets.ts` — followed/blocked author
  sets: `loadAuthorSet`, `saveAuthorSet`, `isAuthorKey`, validated
  and bounded, same stored format as before.
- `scripts/author_sets_check.py` + `scripts/author_sets_harness.mjs`
  — the check (26 assertions: round-trip in the plain-array format,
  junk/non-array refusal and healing, entry cap, failing storage).
- `tests/test_author_sets.py` — pytest wrapper, same skip rule.
- `frontend/src/lib/nodeUrl.ts` — the chosen node address:
  `normalizeNodeUrl`, `loadNodeUrl`, `saveNodeUrl`, validated and
  normalized, credentials/query/fragment refused.
- `scripts/node_url_check.py` + `scripts/node_url_harness.mjs`
  — the check (37 assertions: normalized round-trip,
  invalid/corrupt refusal and deletion, no credentials persisted,
  failing storage).
- `tests/test_node_url.py` — pytest wrapper, same skip rule.

## What is still missing

- The tip memory is per-browser and bounded: a profile or
  retraction verified on your laptop is not remembered on your
  phone, clearing site data forgets it, and a profile evicted
  past the 250-profile cap can lose its panel — or let a stale
  node resurrect retracted addresses — again if no node answers
  with the newest profile. An older node may keep serving the
  old addresses to everyone else, and a reader holding an old
  copy can still send to it — see `docs/TIPS.md`.
- The revocation memory is per-browser and bounded: a banner
  verified on your laptop is not remembered on your phone,
  clearing site data forgets it, and a statement evicted past
  the 500-statement cap can lose its banner again if no node
  answers or the answering node has not seen the statement. No
  banner never proves a key is active — see `docs/REVOCATION.md`.
- The tombstone memory is per-browser and bounded: a retraction
  verified on your laptop is not remembered on your phone, clearing
  site data forgets it, and a tombstone evicted past the
  1,000-statement cap can let its content reappear if a node
  still serves it and no listing is available. Copies of
  retracted content held elsewhere are not erased, an older node
  keeps serving a retracted envelope (it rejects the envelope
  tombstone as invalid), and a key already shared still opens
  downloaded ciphertext — see `docs/DELETION.md`.
- The cache is per-browser: a post fetched on your laptop is not on
  your phone until that phone fetches it from a node. Syncing a
  reader's cache across their own devices would need a keyed, signed
  sync the protocol does not have yet.
- There is no service worker and no installable app: the reader needs
  the page loaded once. A cached page shell for true "open the app
  with no connection at all" is a later step, and it must not phone
  home or check for updates in the background.
