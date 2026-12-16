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
cached.

### Behaviour

1. **On load**, the feed starts from the cache immediately — the reader
   sees posts (and locked envelopes) before the node even answers.
2. **On a successful fetch**, the fresh posts replace the cache;
   fresh envelopes merge into theirs (fresh wins on the same CID,
   cache-only envelopes survive a node that pruned them). A failed
   envelope listing keeps the cached envelopes: unknown coverage
   is not proof the node holds none.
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
  post the reader already has).

### Privacy

The caches hold only the signed posts and envelopes themselves —
public by design. No identity, no private key, no decryption key,
no decrypted body, no follows/blocks (those live under their own
keys), no read history, no timestamps of what you read. Clearing
the browser's site data clears the caches; so do the
`clearCachedPosts()` / `clearCachedEncryptedPosts()` helpers.
Nothing in a cache is ever sent anywhere: it is only read back by
the same browser.

## Files

- `frontend/src/lib/offline.ts` — the caches: `saveCachedPosts`,
  `loadCachedPosts`, `mergePosts`, `trimForCache`, `clearCachedPosts`,
  and the envelope twins `saveCachedEncryptedPosts`,
  `loadCachedEncryptedPosts`, `mergeEncryptedPosts`,
  `trimEncryptedForCache`, `clearCachedEncryptedPosts`. Pure
  functions over a `Storage`-like object, so they are testable
  without a browser.
- `frontend/src/App.tsx` — starts the feed from the cache, saves on
  fetch and on publish, shows the offline status.
- `frontend/src/index.css` — the mobile media query.
- `scripts/offline_check.py` + `scripts/offline_harness.mjs` — the
  check: compiles the real module with the project's `tsc` and runs
  it in Node against a fake storage (52 assertions: round-trip,
  corrupt/stale entries, merge rules, both caps, failing storage,
  and the envelope cache's ciphertext-only refusals).
- `tests/test_offline.py` — pytest wrapper (skipped where node or the
  frontend toolchain is unavailable).

## What is still missing

- The cache is per-browser: a post fetched on your laptop is not on
  your phone until that phone fetches it from a node. Syncing a
  reader's cache across their own devices would need a keyed, signed
  sync the protocol does not have yet.
- There is no service worker and no installable app: the reader needs
  the page loaded once. A cached page shell for true "open the app
  with no connection at all" is a later step, and it must not phone
  home or check for updates in the background.
