/**
 * Offline reading: a local cache of already-fetched posts.
 *
 * The reader fetches posts from a volunteer node, but a node can go
 * away — and so can the reader's connection. Posts the browser has
 * already fetched are saved in localStorage, so the reader keeps
 * working offline: it shows the cached posts, clearly labelled as
 * cached, until a node is reachable again.
 *
 * The cache is local-only and holds no identity, no private key, and
 * no tracking data — only the signed posts themselves, which are
 * public by design. A cached post or envelope is still fully
 * verified before it is shown (loadVerifiedCachedPosts /
 * loadVerifiedCachedEncryptedPosts below), exactly like a freshly
 * fetched one: a cache written by an older build that trusted a
 * node unverified, or edited in storage some other way, can hold a
 * forged title, body or ciphertext under a genuine CID and
 * signature, and a badged-invalid forgery is still a forgery on
 * screen under the victim's key. The shape-only loaders remain for
 * this module's own bookkeeping; nothing they return may be
 * displayed or trusted.
 *
 * Locked posts ride along as envelopes only, under their own key:
 * the signed ciphertext and its plaintext teaser are public data,
 * exactly what a node serves, so a reader holding the key can still
 * unlock offline. The decryption key and the decrypted body are
 * never cached — an envelope object carrying extra fields (a `key`,
 * a `body`, anything) is refused on load and dropped on save, so
 * this cache cannot become the place a secret is written to disk.
 *
 * Bounds: at most 200 posts and about 1 MiB of JSON, and likewise at
 * most 100 envelopes and about 1 MiB. Oldest items drop first. A
 * save that fails (e.g. storage quota) returns false and never
 * throws — the reader must never break because its cache did.
 *
 * Verified retract tombstones persist here too, under their own key,
 * so a retraction this browser has already verified is not forgotten
 * when a later load cannot reach a node, cannot fetch the retract
 * listing, or reaches an older node that still serves the content:
 * without that memory the retracted post or envelope would
 * reappear and be re-cached. This module stores statement *shape*
 * only — whether a cached tombstone actually retracts the content
 * (hash, signature, and signed by its own author key) is
 * re-verified on every use
 * in App.tsx via statementRetractsPost (lib/retract.ts), so a forged
 * or stranger-signed entry planted in this cache hides nothing.
 *
 * Verified key-revocation/rotation statements persist the same way,
 * under their own key, so a revoked or rotated key whose banner
 * this browser already verified keeps its banner after a reload
 * with no node reachable (cached posts and envelopes still render
 * from cache), a failed or empty revocation fetch, or a node that
 * has not seen the newest statement yet. Shape only again: App.tsx
 * re-verifies every remembered statement (resolveKeyStatus in
 * lib/revocation.ts) before any banner shows, so a forged or
 * stranger-signed entry planted here shows nothing — and no banner
 * still never proves a key is active.
 *
 * Verified tip profiles persist the same way, under their own
 * key, so the "Support this author" panel survives a reload with
 * no node reachable for authors whose profile this browser
 * already verified — and, worse, so a stale node still serving a
 * pre-retraction profile cannot resurrect retracted (possibly
 * compromised) tip addresses after this browser verified the
 * newer signed empty retraction profile. Shape only again:
 * App.tsx re-verifies every remembered profile (verifyTipProfile
 * in lib/tips.ts, for that author) before any address shows, so
 * a forged or stranger-signed entry planted here shows nothing.
 *
 * The functions take a Storage-like object instead of touching
 * localStorage directly, so they are unit-testable in Node — see
 * scripts/offline_harness.mjs (run by scripts/offline_check.py).
 */

import type { Post } from './crypto'
import type { EncryptedPost } from './encrypted'
// Type-only, like the imports above: erased at compile time, so the
// Node harness still loads this module with no runtime dependency
// (retract.ts itself imports ./crypto.js and tweetnacl).
import type { RetractStatement } from './retract'
import type { KeyStatus, RevocationStatement } from './revocation'
import type { TipAddress, TipProfile } from './tips'

export const OFFLINE_CACHE_KEY = 'cypherstack.posts.cache'
export const ENCRYPTED_CACHE_KEY = 'cypherstack.encrypted.cache'
export const RETRACT_CACHE_KEY = 'cypherstack.retracts.cache'
export const REVOCATION_CACHE_KEY = 'cypherstack.revocations.cache'
export const TIP_CACHE_KEY = 'cypherstack.tips.cache'
export const CACHE_VERSION = 1
/** Newest 200 posts at most — a feed, not an archive. */
export const MAX_CACHED_POSTS = 200
/** Newest 100 locked envelopes at most; ciphertext is bulky. */
export const MAX_CACHED_ENCRYPTED = 100
/** About 1 MiB of JSON per cache; localStorage is typically 5 MiB
 *  per origin, and the caches share that quota. */
export const MAX_CACHE_BYTES = 1_048_576
/** Newest 1,000 tombstones at most. A tombstone is small and fixed
 *  size (~380 bytes of JSON), so 1,000 of them is ~380 KiB — far
 *  more retractions than the 200-post cache can ever resurrect,
 *  while still bounded. */
export const MAX_CACHED_RETRACTS = 1000
/** About 512 KiB of JSON for tombstones: the post and envelope
 *  caches already budget ~1 MiB each against a typical 5 MiB
 *  per-origin quota that also holds the identity, follows/blocks
 *  and the first-seen record, so the tombstone cache takes half a
 *  share rather than a third full one. The count cap binds first
 *  for honest statements; this byte cap is the backstop. */
export const MAX_RETRACT_CACHE_BYTES = 524_288
/** Newest-remembered 500 revocation statements at most — at most
 *  two per author (the newest commit and the newest revoke, the
 *  same slots a node keeps), so this remembers 250 authors' key
 *  status, far more than the 200-post / 100-envelope caches can
 *  show at once. A statement is ~430 bytes of JSON, so 500 of them
 *  is ~215 KiB. */
export const MAX_CACHED_REVOCATIONS = 500
/** About 256 KiB of JSON for revocation statements: the post and
 *  envelope caches already budget ~1 MiB each and the tombstone
 *  cache ~512 KiB against a typical 5 MiB per-origin quota that
 *  also holds the identity, follows/blocks and the first-seen
 *  record, so this cache takes a quarter share. The count cap
 *  binds first for honest statements; this byte cap is the
 *  backstop. */
export const MAX_REVOCATION_CACHE_BYTES = 262_144
/** Most-recently-remembered 250 tip profiles at most — one per
 *  author (the newest profile, the same slot a node keeps), so
 *  this remembers 250 authors' tip addresses or retractions, more
 *  than the 200-post / 100-envelope caches can show at once. A
 *  typical profile is a few hundred bytes of JSON; a maximal one
 *  (8 long addresses with labels) is ~2 KiB. */
export const MAX_CACHED_TIP_PROFILES = 250
/** About 256 KiB of JSON for tip profiles: the post and envelope
 *  caches already budget ~1 MiB each, the tombstone cache
 *  ~512 KiB and the revocation cache ~256 KiB against a typical
 *  5 MiB per-origin quota that also holds the identity,
 *  follows/blocks and the first-seen record, so this cache takes
 *  a quarter share. The count cap binds first for typical
 *  profiles; this byte cap is the backstop for maximal ones. */
export const MAX_TIP_CACHE_BYTES = 262_144

/** Minimal storage surface, so tests can pass a fake. */
export interface StorageLike {
  getItem(key: string): string | null
  setItem(key: string, value: string): void
  removeItem(key: string): void
}

export interface CachedPosts {
  posts: Post[]
  /** Unix timestamp in milliseconds, when the cache was saved. */
  savedAt: number
}

export interface CachedEncryptedPosts {
  posts: EncryptedPost[]
  /** Unix timestamp in milliseconds, when the cache was saved. */
  savedAt: number
}

export interface CachedRetracts {
  statements: RetractStatement[]
  /** Unix timestamp in milliseconds, when the cache was saved. */
  savedAt: number
}

export interface CachedRevocations {
  /** Most-recently-remembered first (see mergeRevocations). */
  statements: RevocationStatement[]
  /** Unix timestamp in milliseconds, when the cache was saved. */
  savedAt: number
}

export interface CachedTipProfiles {
  /** Most-recently-remembered first (see mergeTipProfiles). */
  profiles: TipProfile[]
  /** Unix timestamp in milliseconds, when the cache was saved. */
  savedAt: number
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** A stored post must have every field a signed post carries. */
export function isValidPost(value: unknown): value is Post {
  if (!isRecord(value)) return false
  return (
    value.version === 1 &&
    typeof value.author === 'string' &&
    value.author.length === 64 &&
    typeof value.title === 'string' &&
    typeof value.body === 'string' &&
    Array.isArray(value.tags) &&
    value.tags.every((t) => typeof t === 'string') &&
    typeof value.created_at === 'number' &&
    typeof value.cid === 'string' &&
    value.cid.startsWith('cs1-') &&
    typeof value.signature === 'string' &&
    value.signature.length === 128
  )
}

/** Newest first. Does not mutate the input. */
export function sortNewestFirst<T extends { cid: string; created_at: number }>(
  posts: T[],
  firstSeen?: Record<string, number>,
): T[] {
  // Effective time mirrors lib/timekeeping.ts; kept inline so this
  // module stays dependency-free for its Node harness.
  const effective = (post: T): number => {
    const seen = firstSeen?.[post.cid]
    return typeof seen === 'number' && Number.isSafeInteger(seen) && seen > 0
      ? Math.min(post.created_at, seen)
      : post.created_at
  }
  return [...posts].sort(
    (a, b) =>
      effective(b) - effective(a) ||
      (a.cid < b.cid ? 1 : a.cid > b.cid ? -1 : 0),
  )
}

/**
 * Keep the newest posts within the count and byte budgets, dropping
 * the oldest first. A single post larger than the byte budget is
 * dropped too — one giant post must not evict the whole cache.
 */
export function trimForCache(
  posts: Post[],
  firstSeen?: Record<string, number>,
): Post[] {
  const sorted = sortNewestFirst(posts, firstSeen).slice(0, MAX_CACHED_POSTS)
  while (sorted.length > 0 && JSON.stringify(sorted).length > MAX_CACHE_BYTES) {
    sorted.pop()
  }
  return sorted
}

/**
 * Union of cached and freshly fetched posts, for display: same CID
 * means the same post, so the fresh copy wins (and a duplicate CID
 * in either list collapses to one); anything only in the cache
 * survives (a node may have pruned it, or never held it, but the
 * reader already has it — an empty or censoring node's listing is
 * not proof the post is gone, and must not wipe the reader's copy).
 * Newest-first, deliberately NOT trimmed to cache bounds: the feed
 * may show more than the cache keeps, and saving trims. Callers
 * filter the cached side first (tombstones, signature) — this layer
 * is shape-only, like the cache itself.
 */
export function unionPosts(
  cached: Post[],
  fresh: Post[],
  firstSeen?: Record<string, number>,
): Post[] {
  const byCid = new Map<string, Post>()
  for (const post of cached) byCid.set(post.cid, post)
  for (const post of fresh) byCid.set(post.cid, post)
  return sortNewestFirst([...byCid.values()], firstSeen)
}

/**
 * Merge freshly fetched posts into the cached ones: the unionPosts
 * rule (fresh wins, cache-only survives), trimmed to cache bounds.
 */
export function mergePosts(
  cached: Post[],
  fresh: Post[],
  firstSeen?: Record<string, number>,
): Post[] {
  return trimForCache(unionPosts(cached, fresh, firstSeen), firstSeen)
}

/** Save posts to the cache. Returns false (never throws) on failure. */
export function saveCachedPosts(
  storage: StorageLike,
  posts: Post[],
  firstSeen?: Record<string, number>,
): boolean {
  try {
    const payload = JSON.stringify({
      version: CACHE_VERSION,
      savedAt: Date.now(),
      posts: trimForCache(posts, firstSeen),
    })
    storage.setItem(OFFLINE_CACHE_KEY, payload)
    return true
  } catch {
    return false
  }
}

/** The stored document list under one cache key, unjudged: null
 *  when there is none, it is corrupt (a corrupt entry is deleted
 *  so it cannot poison every later load), or it was written by an
 *  older format. Callers apply their own shape check — and, for
 *  anything shown, full verification. */
function readCachedDocuments(
  storage: StorageLike,
  key: string,
): { posts: unknown[]; savedAt: number } | null {
  let raw: string | null
  try {
    raw = storage.getItem(key)
  } catch {
    return null
  }
  if (raw === null) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    try {
      storage.removeItem(key)
    } catch {
      /* best effort */
    }
    return null
  }
  if (!isRecord(parsed) || parsed.version !== CACHE_VERSION) return null
  if (typeof parsed.savedAt !== 'number' || !Array.isArray(parsed.posts)) {
    return null
  }
  return { posts: parsed.posts, savedAt: parsed.savedAt }
}

/**
 * The shape-valid candidates that actually verify, in newest-first
 * order. Verification is injected (verifyPost /
 * verifyEncryptedPost in App.tsx) so this module stays
 * dependency-free for its Node harness, the same pattern as
 * verifiedRevocationsForAuthor. It runs BEFORE any deduplication
 * or trimming to the cache caps, deliberately: deduplicating by
 * CID first lets a forgery stored beside the genuine copy be the
 * copy that survives (whichever the merge saw last), and trimming
 * first lets newer forgeries evict genuine documents before
 * anything is judged. Work is still bounded — at most twice the
 * cache cap of newest candidates is verified, which covers every
 * cache this code ever wrote (at most the cap, deduplicated on
 * save) with headroom for duplicate copies, while a hand-stuffed
 * storage entry cannot make startup verify thousands of
 * signatures. A verifier that throws refuses that document, never
 * the whole cache.
 */
async function verifiedCandidates<
  T extends { cid: string; created_at: number },
>(
  candidates: T[],
  cap: number,
  verify: (post: T) => Promise<boolean>,
  firstSeen?: Record<string, number>,
): Promise<T[]> {
  const bounded = sortNewestFirst(candidates, firstSeen).slice(0, cap * 2)
  const verdicts = await Promise.all(
    bounded.map((post) => verify(post).catch(() => false)),
  )
  return bounded.filter((_, index) => verdicts[index])
}

/**
 * Load the cache, or null when there is none, it is corrupt, it was
 * written by an older format, or it holds no valid post. A corrupt
 * entry is deleted so a bad cache cannot poison every later load.
 * Shape only: the reader displays loadVerifiedCachedPosts, never
 * this.
 */
export function loadCachedPosts(
  storage: StorageLike,
  firstSeen?: Record<string, number>,
): CachedPosts | null {
  const stored = readCachedDocuments(storage, OFFLINE_CACHE_KEY)
  if (stored === null) return null
  const posts = stored.posts.filter(isValidPost)
  if (posts.length === 0) return null
  return { posts: sortNewestFirst(posts, firstSeen), savedAt: stored.savedAt }
}

/**
 * Load the post cache for display: only posts whose CID and
 * signature verify here, deduplicated by CID and bounded by the
 * cache caps, or null when nothing stored verifies. A forged
 * legacy entry — cached by a build that trusted fresh posts
 * unverified, or written into storage some other way — is dropped
 * outright, not shown badged invalid under the victim's key, and
 * a genuine copy stored beside it survives (see
 * verifiedCandidates). Storage itself is not rewritten here:
 * verification is time-dependent (a post dated more than a day
 * ahead of this device's clock is refused, lib/crypto.ts), so
 * purging on a failed verdict could permanently delete genuine
 * posts from a reader whose clock is simply wrong; the next
 * ordinary cache save, made from verified lists only, is what
 * finally drops the forgery from disk.
 */
export async function loadVerifiedCachedPosts(
  storage: StorageLike,
  verify: (post: Post) => Promise<boolean>,
  firstSeen?: Record<string, number>,
): Promise<CachedPosts | null> {
  const stored = readCachedDocuments(storage, OFFLINE_CACHE_KEY)
  if (stored === null) return null
  const verified = await verifiedCandidates(
    stored.posts.filter(isValidPost),
    MAX_CACHED_POSTS,
    verify,
    firstSeen,
  )
  const posts = trimForCache(unionPosts([], verified, firstSeen), firstSeen)
  if (posts.length === 0) return null
  return { posts, savedAt: stored.savedAt }
}

/** Delete the cache/** Delete the cache (e.g. when the reader wants a clean slate). */
export function clearCachedPosts(storage: StorageLike): void {
  try {
    storage.removeItem(OFFLINE_CACHE_KEY)
  } catch {
    /* best effort */
  }
}

// ---------------------------------------------------------------------------
// Locked posts: the envelope cache (ciphertext only, never a key)
// ---------------------------------------------------------------------------

const ENCRYPTED_FIELDS = [
  'version', 'author', 'title', 'tags', 'algorithm',
  'ciphertext', 'created_at', 'cid', 'signature',
] as const

/** Base64 length of the largest envelope the protocol allows
 *  (1 MiB of sealed bytes — see lib/encrypted.ts). */
const MAX_CIPHERTEXT_B64_CHARS = Math.ceil((1024 * 1024) / 3) * 4

/**
 * A stored envelope must have exactly the fields a signed envelope
 * carries — no more. An extra field is where a decryption key or a
 * decrypted body would hide, so it refuses the entry outright
 * instead of being carried along. This is a shape check only: the
 * signature and content ID are still verified before display
 * (loadVerifiedCachedEncryptedPosts), so a forged envelope that
 * passes here is dropped, never shown or trusted.
 */
export function isValidEncryptedPost(
  value: unknown,
): value is EncryptedPost {
  if (!isRecord(value)) return false
  const keys = Object.keys(value)
  if (
    keys.length !== ENCRYPTED_FIELDS.length ||
    !ENCRYPTED_FIELDS.every((field) =>
      Object.prototype.hasOwnProperty.call(value, field),
    )
  ) {
    return false
  }
  if (
    value.version !== 1 ||
    value.algorithm !== 'xsalsa20-poly1305' ||
    typeof value.author !== 'string' ||
    !/^[0-9a-f]{64}$/.test(value.author) ||
    typeof value.title !== 'string' ||
    !value.title.trim() ||
    value.title.length > 300 ||
    !Array.isArray(value.tags) ||
    value.tags.length > 20 ||
    !value.tags.every(
      (t) => typeof t === 'string' && t.trim() && t.length <= 64,
    ) ||
    new Set(value.tags).size !== value.tags.length ||
    typeof value.created_at !== 'number' ||
    !Number.isSafeInteger(value.created_at) ||
    value.created_at < 0 ||
    typeof value.cid !== 'string' ||
    !/^cs1-enc-[0-9a-f]{64}$/.test(value.cid) ||
    typeof value.signature !== 'string' ||
    !/^[0-9a-f]{128}$/.test(value.signature) ||
    typeof value.ciphertext !== 'string' ||
    value.ciphertext.length === 0 ||
    value.ciphertext.length > MAX_CIPHERTEXT_B64_CHARS ||
    value.ciphertext.length % 4 !== 0 ||
    !/^[A-Za-z0-9+/]*={0,2}$/.test(value.ciphertext)
  ) {
    return false
  }
  // Decoded size: 24-byte nonce + 16-byte MAC + at least one body
  // byte, and never past the protocol's 1 MiB sealed cap.
  const padding = value.ciphertext.endsWith('==')
    ? 2
    : value.ciphertext.endsWith('=')
      ? 1
      : 0
  const sealedBytes = (value.ciphertext.length / 4) * 3 - padding
  return sealedBytes > 40 && sealedBytes <= 1024 * 1024
}

/** Keep only the signed envelope fields, in canonical order. */
function sanitiseEncryptedPost(post: EncryptedPost): EncryptedPost {
  return {
    version: post.version,
    author: post.author,
    title: post.title,
    tags: [...post.tags],
    algorithm: post.algorithm,
    ciphertext: post.ciphertext,
    created_at: post.created_at,
    cid: post.cid,
    signature: post.signature,
  }
}

/** Newest first by effective time, like sortNewestFirst. */
export function sortEncryptedNewestFirst(
  posts: EncryptedPost[],
  firstSeen?: Record<string, number>,
): EncryptedPost[] {
  return sortNewestFirst(posts, firstSeen)
}

/**
 * Keep the newest envelopes within the count and byte budgets,
 * dropping the oldest first. Entries that fail the shape check are
 * dropped outright, and survivors are rebuilt from the signed
 * fields only, so a
 * save can never write a key or a plaintext body that some caller
 * attached to the object. A single envelope larger than the byte
 * budget is dropped too.
 */
export function trimEncryptedForCache(
  posts: EncryptedPost[],
  firstSeen?: Record<string, number>,
): EncryptedPost[] {
  const valid = posts.filter(isValidEncryptedPost).map(sanitiseEncryptedPost)
  const sorted = sortEncryptedNewestFirst(valid, firstSeen).slice(
    0,
    MAX_CACHED_ENCRYPTED,
  )
  while (sorted.length > 0 && JSON.stringify(sorted).length > MAX_CACHE_BYTES) {
    sorted.pop()
  }
  return sorted
}

/**
 * Merge freshly fetched envelopes into the cached ones, with the
 * same rule as mergePosts: fresh wins on the same CID, cache-only
 * envelopes survive (a node may have pruned one the reader holds).
 */
export function mergeEncryptedPosts(
  cached: EncryptedPost[],
  fresh: EncryptedPost[],
  firstSeen?: Record<string, number>,
): EncryptedPost[] {
  const byCid = new Map<string, EncryptedPost>()
  for (const post of cached) byCid.set(post.cid, post)
  for (const post of fresh) byCid.set(post.cid, post)
  return trimEncryptedForCache([...byCid.values()], firstSeen)
}

/** Save envelopes to the cache. Returns false (never throws). */
export function saveCachedEncryptedPosts(
  storage: StorageLike,
  posts: EncryptedPost[],
  firstSeen?: Record<string, number>,
): boolean {
  try {
    const payload = JSON.stringify({
      version: CACHE_VERSION,
      savedAt: Date.now(),
      posts: trimEncryptedForCache(posts, firstSeen),
    })
    storage.setItem(ENCRYPTED_CACHE_KEY, payload)
    return true
  } catch {
    return false
  }
}

/**
 * Load the envelope cache, or null when there is none, it is
 * corrupt, it was written by an older format, or it holds no valid
 * envelope. A corrupt entry is deleted, as with the post cache.
 * Shape only: the reader displays
 * loadVerifiedCachedEncryptedPosts, never this.
 */
export function loadCachedEncryptedPosts(
  storage: StorageLike,
  firstSeen?: Record<string, number>,
): CachedEncryptedPosts | null {
  const stored = readCachedDocuments(storage, ENCRYPTED_CACHE_KEY)
  if (stored === null) return null
  const posts = stored.posts.filter(isValidEncryptedPost)
  if (posts.length === 0) return null
  // Merging into an empty cache deduplicates by CID and re-applies
  // the caps, so a hand-edited cache cannot exceed the bounds.
  const bounded = mergeEncryptedPosts([], posts, firstSeen)
  if (bounded.length === 0) return null
  return { posts: bounded, savedAt: stored.savedAt }
}

/**
 * Load the envelope cache for display: only envelopes whose CID
 * and signature verify here, deduplicated by CID and bounded by
 * the cache caps, or null when nothing stored verifies. The
 * envelope half of loadVerifiedCachedPosts, for the same reasons
 * and with the same storage rule (no rewrite on a failed verdict;
 * the next save from verified lists purges). Without it a forged
 * legacy envelope was the one document a successful node load
 * never judged: cache-only envelopes merged and re-saved
 * unverified, so the forgery survived every later node, shown
 * under the victim's key with an unlock form for ciphertext the
 * author never sealed.
 */
export async function loadVerifiedCachedEncryptedPosts(
  storage: StorageLike,
  verify: (post: EncryptedPost) => Promise<boolean>,
  firstSeen?: Record<string, number>,
): Promise<CachedEncryptedPosts | null> {
  const stored = readCachedDocuments(storage, ENCRYPTED_CACHE_KEY)
  if (stored === null) return null
  const verified = await verifiedCandidates(
    stored.posts.filter(isValidEncryptedPost),
    MAX_CACHED_ENCRYPTED,
    verify,
    firstSeen,
  )
  const posts = mergeEncryptedPosts([], verified, firstSeen)
  if (posts.length === 0) return null
  return { posts, savedAt: stored.savedAt }
}

/** Delete the envelope cache/** Delete the envelope cache. */
export function clearCachedEncryptedPosts(storage: StorageLike): void {
  try {
    storage.removeItem(ENCRYPTED_CACHE_KEY)
  } catch {
    /* best effort */
  }
}

// ---------------------------------------------------------------------------
// Retract tombstones: verified retractions this browser remembers
// ---------------------------------------------------------------------------

const RETRACT_FIELDS = [
  'version', 'author', 'cid', 'created_at', 'rid', 'signature',
] as const

/**
 * A stored tombstone must have exactly the six fields a signed
 * retract statement carries — no more — each in canonical form.
 * This is a shape check only, deliberately: it does not recompute
 * the RID hash or check the signature, and it cannot know whether
 * the signer authored the named post. That full verification
 * (statementRetractsPost in lib/retract.ts) runs in App.tsx on
 * every use, against the actual post, so an entry that passes here
 * but is forged or stranger-signed hides nothing. The timestamp
 * window mirrors lib/crypto.ts isSaneTimestamp (not imported: this
 * module stays dependency-free for its Node harness), so a
 * far-future-dated plant cannot pin itself at the front of the
 * eviction order either.
 */
export function isValidRetractStatementShape(
  value: unknown,
): value is RetractStatement {
  if (!isRecord(value)) return false
  const keys = Object.keys(value)
  if (
    keys.length !== RETRACT_FIELDS.length ||
    !RETRACT_FIELDS.every((field) =>
      Object.prototype.hasOwnProperty.call(value, field),
    )
  ) {
    return false
  }
  return (
    value.version === 1 &&
    typeof value.author === 'string' &&
    /^[0-9a-f]{64}$/.test(value.author) &&
    // A plain post CID or an encrypted-envelope CID
    // (cs1-enc-…); tip-profile TIDs and statement IDs do not
    // match, as in lib/retract.ts.
    typeof value.cid === 'string' &&
    /^cs1-(enc-)?[0-9a-f]{64}$/.test(value.cid) &&
    typeof value.created_at === 'number' &&
    Number.isSafeInteger(value.created_at) &&
    value.created_at >= 0 &&
    value.created_at <= Math.floor(Date.now() / 1000) + 86_400 &&
    typeof value.rid === 'string' &&
    /^cs1-ret-[0-9a-f]{64}$/.test(value.rid) &&
    typeof value.signature === 'string' &&
    /^[0-9a-f]{128}$/.test(value.signature)
  )
}

/** Keep only the signed statement fields, in canonical order. */
function sanitiseRetractStatement(
  statement: RetractStatement,
): RetractStatement {
  return {
    version: statement.version,
    author: statement.author,
    cid: statement.cid,
    created_at: statement.created_at,
    rid: statement.rid,
    signature: statement.signature,
  }
}

/** Newest first by asserted creation time, RID as tie-break.
 *  Does not mutate the input. */
export function sortRetractsNewestFirst(
  statements: RetractStatement[],
): RetractStatement[] {
  return [...statements].sort(
    (a, b) =>
      b.created_at - a.created_at ||
      (a.rid < b.rid ? 1 : a.rid > b.rid ? -1 : 0),
  )
}

/**
 * Keep the newest tombstones within the count and byte budgets,
 * dropping the oldest first. Entries that fail the shape check are
 * dropped outright and survivors are rebuilt from the six signed
 * fields only, so a save can never write an extra field some caller
 * attached. Duplicates collapse: the same RID twice is one
 * statement, and two statements by the same author for the same
 * post (signed at different times) keep only the newest — either
 * would hide the post once verified, so the older is dead weight
 * against the caps. A stranger's statement for the same CID is a
 * different author and is kept separately; it hides nothing, but
 * this layer does not judge authorship.
 */
export function trimRetractsForCache(
  statements: RetractStatement[],
): RetractStatement[] {
  const valid = statements
    .filter(isValidRetractStatementShape)
    .map(sanitiseRetractStatement)
  const seenRids = new Set<string>()
  const seenPostAuthor = new Set<string>()
  const deduped: RetractStatement[] = []
  for (const statement of sortRetractsNewestFirst(valid)) {
    const postAuthor = `${statement.cid}\n${statement.author}`
    if (seenRids.has(statement.rid) || seenPostAuthor.has(postAuthor)) {
      continue
    }
    seenRids.add(statement.rid)
    seenPostAuthor.add(postAuthor)
    deduped.push(statement)
  }
  const sorted = deduped.slice(0, MAX_CACHED_RETRACTS)
  while (
    sorted.length > 0 &&
    JSON.stringify(sorted).length > MAX_RETRACT_CACHE_BYTES
  ) {
    sorted.pop()
  }
  return sorted
}

/**
 * Merge freshly verified tombstones into the cached ones. The
 * union survives (a node that no longer lists a tombstone does not
 * un-retract the post here), deduplicated and bounded by
 * trimRetractsForCache — so for the same post and author the
 * newest statement wins, whichever side it came from.
 */
export function mergeRetracts(
  cached: RetractStatement[],
  fresh: RetractStatement[],
): RetractStatement[] {
  return trimRetractsForCache([...cached, ...fresh])
}

/** Save tombstones to the cache. Returns false (never throws). */
export function saveCachedRetracts(
  storage: StorageLike,
  statements: RetractStatement[],
): boolean {
  try {
    const payload = JSON.stringify({
      version: CACHE_VERSION,
      savedAt: Date.now(),
      statements: trimRetractsForCache(statements),
    })
    storage.setItem(RETRACT_CACHE_KEY, payload)
    return true
  } catch {
    return false
  }
}

/**
 * Load the tombstone cache, or null when there is none, it is
 * corrupt, it was written by an older format, or it holds no
 * valid-shaped statement. A corrupt entry is deleted, as with the
 * other caches. Shape-valid is not verified: callers must still
 * run statementRetractsPost before hiding anything.
 */
export function loadCachedRetracts(
  storage: StorageLike,
): CachedRetracts | null {
  let raw: string | null
  try {
    raw = storage.getItem(RETRACT_CACHE_KEY)
  } catch {
    return null
  }
  if (raw === null) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    try {
      storage.removeItem(RETRACT_CACHE_KEY)
    } catch {
      /* best effort */
    }
    return null
  }
  if (!isRecord(parsed) || parsed.version !== CACHE_VERSION) return null
  if (typeof parsed.savedAt !== 'number' || !Array.isArray(parsed.statements)) {
    return null
  }
  const statements = parsed.statements.filter(isValidRetractStatementShape)
  if (statements.length === 0) return null
  // Merging into an empty cache deduplicates and re-applies the
  // caps, so a hand-edited cache cannot exceed the bounds.
  const bounded = mergeRetracts([], statements)
  if (bounded.length === 0) return null
  return { statements: bounded, savedAt: parsed.savedAt }
}

/**
 * Remember newly verified tombstones alongside the ones already
 * cached: load, merge, save. Returns false (never throws) when the
 * save fails — the reader then simply re-learns the tombstone from
 * a node next time one answers, exactly as before this cache.
 */
export function rememberCachedRetracts(
  storage: StorageLike,
  fresh: RetractStatement[],
): boolean {
  if (fresh.length === 0) return true
  const cached = loadCachedRetracts(storage)?.statements ?? []
  return saveCachedRetracts(storage, mergeRetracts(cached, fresh))
}

/** Delete the tombstone cache. */
export function clearCachedRetracts(storage: StorageLike): void {
  try {
    storage.removeItem(RETRACT_CACHE_KEY)
  } catch {
    /* best effort */
  }
}

// ---------------------------------------------------------------------------
// Key revocation/rotation: verified statements this browser remembers
// ---------------------------------------------------------------------------

const COMMIT_FIELDS = [
  'version', 'author', 'kind', 'seq', 'created_at',
  'successor_commit', 'rid', 'signature',
] as const
const REVOKE_FIELDS = [
  'version', 'author', 'kind', 'seq', 'created_at',
  'successor', 'rid', 'signature',
] as const

/**
 * A stored revocation statement must have exactly the eight fields
 * its kind carries — a commit carrying a `successor`, or a revoke
 * carrying a `successor_commit`, is a different document — each in
 * canonical form, mirroring the strict-form rules of
 * lib/revocation.ts. This is a shape check only, deliberately: it
 * does not recompute the RID hash, check the signature, or check
 * that a commitment is not to the author key itself (that needs
 * the hash). Full verification (verifyRevocationStatement /
 * resolveKeyStatus in lib/revocation.ts) runs in App.tsx on every
 * use, so an entry that passes here but is forged or
 * stranger-signed shows no banner. The timestamp window mirrors
 * lib/crypto.ts isSaneTimestamp (not imported: this module stays
 * dependency-free for its Node harness), and `seq` must be a safe
 * integer, as in lib/revocation.ts.
 */
export function isValidRevocationStatementShape(
  value: unknown,
): value is RevocationStatement {
  if (!isRecord(value)) return false
  if (value.kind !== 'commit' && value.kind !== 'revoke') return false
  const fields = value.kind === 'commit' ? COMMIT_FIELDS : REVOKE_FIELDS
  const keys = Object.keys(value)
  if (
    keys.length !== fields.length ||
    !fields.every((field) =>
      Object.prototype.hasOwnProperty.call(value, field),
    )
  ) {
    return false
  }
  if (
    value.version !== 1 ||
    typeof value.author !== 'string' ||
    !/^[0-9a-f]{64}$/.test(value.author) ||
    typeof value.seq !== 'number' ||
    !Number.isSafeInteger(value.seq) ||
    value.seq < 1 ||
    typeof value.created_at !== 'number' ||
    !Number.isSafeInteger(value.created_at) ||
    value.created_at < 0 ||
    value.created_at > Math.floor(Date.now() / 1000) + 86_400 ||
    typeof value.rid !== 'string' ||
    !/^cs1-rev-[0-9a-f]{64}$/.test(value.rid) ||
    typeof value.signature !== 'string' ||
    !/^[0-9a-f]{128}$/.test(value.signature)
  ) {
    return false
  }
  if (value.kind === 'commit') {
    return (
      typeof value.successor_commit === 'string' &&
      /^[0-9a-f]{64}$/.test(value.successor_commit)
    )
  }
  return (
    value.successor === null ||
    (typeof value.successor === 'string' &&
      /^[0-9a-f]{64}$/.test(value.successor) &&
      // Rotating to yourself revokes nothing (lib/revocation.ts).
      value.successor !== value.author)
  )
}

/** Keep only the signed statement fields, in canonical order. */
function sanitiseRevocationStatement(
  statement: RevocationStatement,
): RevocationStatement {
  const base = {
    version: statement.version,
    author: statement.author,
    seq: statement.seq,
    created_at: statement.created_at,
    rid: statement.rid,
    signature: statement.signature,
  }
  return statement.kind === 'commit'
    ? {
        version: base.version,
        author: base.author,
        kind: 'commit',
        seq: base.seq,
        created_at: base.created_at,
        successor_commit: statement.successor_commit,
        rid: base.rid,
        signature: base.signature,
      }
    : {
        version: base.version,
        author: base.author,
        kind: 'revoke',
        seq: base.seq,
        created_at: base.created_at,
        successor: statement.successor,
        rid: base.rid,
        signature: base.signature,
      }
}

/** The cache slot a statement occupies: one commit and one revoke
 *  per author, the same slots a node keeps. */
function revocationSlot(statement: RevocationStatement): string {
  return `${statement.author}\n${statement.kind}`
}

/**
 * Keep statements within the count and byte budgets, evicting the
 * least-recently-remembered first. The input is in
 * most-recently-remembered-first order (the order mergeRevocations
 * produces and the cache stores) and that order is preserved:
 * recency here is when this browser last saw the author's
 * statements verified, not the author-asserted `created_at`, so a
 * statement signed long ago but verified on screen today is not
 * evicted ahead of one nobody has looked at since. Entries that
 * fail the shape check are dropped outright and survivors are
 * rebuilt from the eight signed fields only, so a save can never
 * write an extra field some caller attached. Duplicates collapse
 * by author+kind keeping the highest `seq`; an equal `seq` never
 * replaces the statement that came first in the input — first-seen
 * locally wins, mirroring node semantics, so a replayed or
 * equivocating equal-seq statement cannot swap the remembered
 * successor.
 */
export function trimRevocationsForCache(
  statements: RevocationStatement[],
): RevocationStatement[] {
  const bySlot = new Map<string, RevocationStatement>()
  const order: string[] = []
  for (const statement of statements) {
    if (!isValidRevocationStatementShape(statement)) continue
    const clean = sanitiseRevocationStatement(statement)
    const slot = revocationSlot(clean)
    const existing = bySlot.get(slot)
    if (existing === undefined) {
      bySlot.set(slot, clean)
      order.push(slot)
    } else if (clean.seq > existing.seq) {
      bySlot.set(slot, clean)
    }
    // Equal or lower seq: the already-remembered statement stands.
  }
  const sorted = order
    .map((slot) => bySlot.get(slot) as RevocationStatement)
    .slice(0, MAX_CACHED_REVOCATIONS)
  while (
    sorted.length > 0 &&
    JSON.stringify(sorted).length > MAX_REVOCATION_CACHE_BYTES
  ) {
    sorted.pop()
  }
  return sorted
}

/**
 * Merge freshly verified statements into the cached ones. The
 * union survives (a node that has not seen the newest statement,
 * or no longer lists one, does not un-revoke the key here),
 * deduplicated by author+kind: the highest `seq` wins, an equal
 * `seq` keeps the already-remembered statement, and a lower-seq
 * replay never downgrades — so resolving status from this merged
 * set cannot lose a banner to a stale node. A slot the fresh side
 * touches becomes most-recently-remembered even when its statement
 * does not replace the remembered one (the author is on screen
 * now; that is exactly the banner worth keeping), and untouched
 * cached slots keep their stored order behind it. Bounded by
 * trimRevocationsForCache.
 *
 * Callers must pass only statements that actually verified for
 * their author (see verifiedRevocationsForAuthor): this layer is
 * shape-only and would happily remember well-shaped junk, which
 * would then show nothing on re-verification but could evict a
 * real remembered statement.
 */
export function mergeRevocations(
  cached: RevocationStatement[],
  fresh: RevocationStatement[],
): RevocationStatement[] {
  const bySlot = new Map<string, RevocationStatement>()
  const order: string[] = []
  for (const statement of trimRevocationsForCache(cached)) {
    const slot = revocationSlot(statement)
    bySlot.set(slot, statement)
    order.push(slot)
  }
  for (const statement of fresh) {
    if (!isValidRevocationStatementShape(statement)) continue
    const clean = sanitiseRevocationStatement(statement)
    const slot = revocationSlot(clean)
    const existing = bySlot.get(slot)
    if (existing === undefined || clean.seq > existing.seq) {
      bySlot.set(slot, clean)
    }
    // Most-recently-remembered first: move the touched slot to the
    // front, whether or not its statement replaced the old one.
    const at = order.indexOf(slot)
    if (at !== -1) order.splice(at, 1)
    order.unshift(slot)
  }
  return trimRevocationsForCache(
    order.map((slot) => bySlot.get(slot) as RevocationStatement),
  )
}

/** The remembered statements for one author (at most the newest
 *  commit and the newest revoke), for seeding that author's key
 *  status before — or without — any node answer. Shape-valid is
 *  not verified: callers must still resolve via resolveKeyStatus
 *  before showing a banner. */
export function revocationStatementsForAuthor(
  statements: RevocationStatement[],
  author: string,
): RevocationStatement[] {
  return statements.filter((statement) => statement.author === author)
}

/**
 * The statements from a node answer that may be remembered and
 * resolved from: only ones belonging to `author` that pass the
 * caller's full verification (verifyRevocationStatement in
 * App.tsx — injected here so this module stays dependency-free
 * for its Node harness). A statement for a different author is
 * dropped even if it would verify for that author, and unverified
 * node-supplied junk is never cached.
 */
export async function verifiedRevocationsForAuthor(
  statements: readonly RevocationStatement[],
  author: string,
  verify: (statement: RevocationStatement) => Promise<boolean>,
): Promise<RevocationStatement[]> {
  const verified: RevocationStatement[] = []
  for (const statement of statements) {
    if (!statement || typeof statement !== 'object') continue
    if (statement.author !== author) continue
    if (await verify(statement)) verified.push(statement)
  }
  return verified
}

/**
 * Which of two resolved statuses for the same author the reader
 * keeps, so a status already shown can never be downgraded by a
 * later, weaker resolution (a stale node answer, an emptied or
 * evicted cache, an overlapping feed load finishing out of
 * order). A revoked/rotated status is terminal: nothing
 * non-terminal replaces it, a higher-seq revoke does, and an
 * equal-seq one only when it upgrades the rotation to committed
 * (a late-arriving pre-commitment) — an equal-seq equivocation
 * keeps the first-seen successor. A committed status yields to a
 * terminal one at any seq (a revoke need not out-seq an earlier
 * commitment to retire the key) or to a higher-seq commitment.
 * An active status (no verified statement) replaces nothing that
 * a statement decided: no banner never proves a key is active.
 */
export function preferKeyStatus(
  previous: KeyStatus | undefined,
  next: KeyStatus,
): KeyStatus {
  if (previous === undefined) return next
  const terminal = (status: KeyStatus): boolean =>
    status.state === 'revoked' || status.state === 'rotated'
  if (terminal(previous)) {
    if (!terminal(next)) return previous
    if ((next.seq ?? 0) > (previous.seq ?? 0)) return next
    if (
      next.seq === previous.seq &&
      next.committed &&
      !previous.committed &&
      next.successor === previous.successor
    ) {
      return next
    }
    return previous
  }
  if (terminal(next)) return next
  if (next.state === 'committed') {
    if (previous.state !== 'committed') return next
    return (next.seq ?? 0) > (previous.seq ?? 0) ? next : previous
  }
  return previous
}

/** Save revocation statements to the cache. Returns false (never
 *  throws) on failure. Input is most-recently-remembered first,
 *  as mergeRevocations produces. */
export function saveCachedRevocations(
  storage: StorageLike,
  statements: RevocationStatement[],
): boolean {
  try {
    const payload = JSON.stringify({
      version: CACHE_VERSION,
      savedAt: Date.now(),
      statements: trimRevocationsForCache(statements),
    })
    storage.setItem(REVOCATION_CACHE_KEY, payload)
    return true
  } catch {
    return false
  }
}

/**
 * Load the revocation cache, or null when there is none, it is
 * corrupt, it was written by an older format, or it holds no
 * valid-shaped statement. A corrupt entry is deleted, as with the
 * other caches. Shape-valid is not verified: callers must still
 * resolve via resolveKeyStatus before showing any banner.
 */
export function loadCachedRevocations(
  storage: StorageLike,
): CachedRevocations | null {
  let raw: string | null
  try {
    raw = storage.getItem(REVOCATION_CACHE_KEY)
  } catch {
    return null
  }
  if (raw === null) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    try {
      storage.removeItem(REVOCATION_CACHE_KEY)
    } catch {
      /* best effort */
    }
    return null
  }
  if (!isRecord(parsed) || parsed.version !== CACHE_VERSION) return null
  if (typeof parsed.savedAt !== 'number' || !Array.isArray(parsed.statements)) {
    return null
  }
  const statements = parsed.statements.filter(
    isValidRevocationStatementShape,
  )
  if (statements.length === 0) return null
  // Trimming deduplicates by author+kind and re-applies the caps,
  // so a hand-edited cache cannot exceed the bounds; the stored
  // most-recently-remembered order is preserved.
  const bounded = trimRevocationsForCache(statements)
  if (bounded.length === 0) return null
  return { statements: bounded, savedAt: parsed.savedAt }
}

/**
 * Remember newly verified statements alongside the ones already
 * cached: load, merge, save. Returns false (never throws) when
 * the save fails — the reader then simply re-learns the statement
 * from a node next time one answers, exactly as before this
 * cache. Only verified statements may be passed (see
 * mergeRevocations).
 */
export function rememberCachedRevocations(
  storage: StorageLike,
  fresh: RevocationStatement[],
): boolean {
  if (fresh.length === 0) return true
  const cached = loadCachedRevocations(storage)?.statements ?? []
  return saveCachedRevocations(storage, mergeRevocations(cached, fresh))
}

/** Delete the revocation cache. */
export function clearCachedRevocations(storage: StorageLike): void {
  try {
    storage.removeItem(REVOCATION_CACHE_KEY)
  } catch {
    /* best effort */
  }
}

// ---------------------------------------------------------------------------
// Tip profiles: verified profiles (and retractions) this browser remembers
// ---------------------------------------------------------------------------

const TIP_PROFILE_FIELDS = [
  'version', 'author', 'addresses', 'updated_at', 'tid', 'signature',
] as const

// The address rules mirror lib/tips.ts (validateAddress /
// validateLabel / validateTipAddresses) without importing it:
// this module stays dependency-free for its Node harness, and
// tips.ts imports tweetnacl. Keep the two in step — a profile
// this shape check refuses is simply not remembered, and full
// verification in App.tsx remains the authority on display.
const TIP_NETWORKS = ['bitcoin', 'ethereum', 'litecoin', 'monero']
const BASE58_RE = /^[123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]+$/
const BECH32_BODY_RE = /^[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+$/

function isValidTipAddressShape(network: unknown, address: unknown): boolean {
  if (typeof address !== 'string' || !address) return false
  if (address !== address.trim() || /\s/.test(address)) return false
  if (address.length > 128) return false
  if (network === 'bitcoin') {
    if (address.startsWith('bc1')) {
      const body = address.slice(3)
      return (
        body.length >= 11 && body.length <= 87 &&
        BECH32_BODY_RE.test(body) && address === address.toLowerCase()
      )
    }
    if (address[0] === '1' || address[0] === '3') {
      return address.length >= 26 && address.length <= 35 && BASE58_RE.test(address)
    }
    return false
  }
  if (network === 'ethereum') {
    return (
      address.startsWith('0x') && address.length === 42 &&
      /^[0-9a-fA-F]+$/.test(address.slice(2))
    )
  }
  if (network === 'litecoin') {
    if (address.startsWith('ltc1')) {
      const body = address.slice(4)
      return (
        body.length >= 11 && body.length <= 86 &&
        BECH32_BODY_RE.test(body) && address === address.toLowerCase()
      )
    }
    if (address[0] === 'L' || address[0] === 'M') {
      return address.length >= 26 && address.length <= 35 && BASE58_RE.test(address)
    }
    return false
  }
  if (network === 'monero') {
    return (
      address.startsWith('4') &&
      (address.length === 95 || address.length === 106) &&
      BASE58_RE.test(address)
    )
  }
  return false
}

/**
 * A stored tip profile must have exactly the six fields a signed
 * profile carries — no more — each in canonical form, and its
 * address list must satisfy the profile rules (allowlisted
 * networks, syntactic addresses, at most 8 addresses and 2 per
 * network, no duplicates, labels plain text and never links;
 * zero addresses is the signed retraction profile and is valid).
 * Each address entry carries exactly network/address and
 * optionally label. This is a shape check only, deliberately: it
 * does not recompute the TID hash or check the signature. Full
 * verification (verifyTipProfile in lib/tips.ts, for the author
 * whose panel would show it) runs in App.tsx on every use, so an
 * entry that passes here but is forged or stranger-signed shows
 * nothing. The timestamp window mirrors lib/crypto.ts
 * isSaneTimestamp (not imported: this module stays
 * dependency-free for its Node harness), so a far-future-dated
 * plant cannot pin its addresses — or a fake retraction — over
 * every honest later profile either.
 */
export function isValidTipProfileShape(value: unknown): value is TipProfile {
  if (!isRecord(value)) return false
  const keys = Object.keys(value)
  if (
    keys.length !== TIP_PROFILE_FIELDS.length ||
    !TIP_PROFILE_FIELDS.every((field) =>
      Object.prototype.hasOwnProperty.call(value, field),
    )
  ) {
    return false
  }
  if (
    value.version !== 1 ||
    typeof value.author !== 'string' ||
    !/^[0-9a-f]{64}$/.test(value.author) ||
    typeof value.updated_at !== 'number' ||
    !Number.isSafeInteger(value.updated_at) ||
    value.updated_at < 0 ||
    value.updated_at > Math.floor(Date.now() / 1000) + 86_400 ||
    typeof value.tid !== 'string' ||
    !/^cs1-tip-[0-9a-f]{64}$/.test(value.tid) ||
    typeof value.signature !== 'string' ||
    !/^[0-9a-f]{128}$/.test(value.signature) ||
    !Array.isArray(value.addresses) ||
    value.addresses.length > 8
  ) {
    return false
  }
  const perNetwork = new Map<string, number>()
  const seen = new Set<string>()
  for (const entry of value.addresses) {
    if (!isRecord(entry)) return false
    const entryKeys = Object.keys(entry)
    if (
      !entryKeys.includes('network') ||
      !entryKeys.includes('address') ||
      entryKeys.some((k) => !['network', 'address', 'label'].includes(k))
    ) {
      return false
    }
    if (
      typeof entry.network !== 'string' ||
      !TIP_NETWORKS.includes(entry.network) ||
      !isValidTipAddressShape(entry.network, entry.address)
    ) {
      return false
    }
    const address = entry.address as string
    if (seen.has(address)) return false
    seen.add(address)
    const count = (perNetwork.get(entry.network) ?? 0) + 1
    if (count > 2) return false
    perNetwork.set(entry.network, count)
    if ('label' in entry && entry.label !== '') {
      // An empty label is dropped by the canonical form
      // (lib/tips.ts normalizedAddress), so it is accepted here
      // and dropped on save; any other label must be plain,
      // trimmed, short text that is never a link.
      if (
        typeof entry.label !== 'string' ||
        entry.label.length > 64 ||
        entry.label !== entry.label.trim() ||
        entry.label.toLowerCase().includes('://') ||
        entry.label.toLowerCase().includes('www.')
      ) {
        return false
      }
    }
  }
  return true
}

/** Keep only the signed profile fields, in canonical order,
 *  dropping an empty label exactly as the canonical form does. */
function sanitiseTipProfile(profile: TipProfile): TipProfile {
  const addresses: TipAddress[] = profile.addresses.map((entry) => {
    const clean: TipAddress = { network: entry.network, address: entry.address }
    if (entry.label) clean.label = entry.label
    return clean
  })
  return {
    version: profile.version,
    author: profile.author,
    addresses,
    updated_at: profile.updated_at,
    tid: profile.tid,
    signature: profile.signature,
  }
}

/**
 * Keep profiles within the count and byte budgets, evicting the
 * least-recently-remembered first. The input is in
 * most-recently-remembered-first order (the order
 * mergeTipProfiles produces and the cache stores) and that order
 * is preserved: recency here is when this browser last saw the
 * author's profile verified, not the author-asserted
 * `updated_at`, so a retraction signed long ago but verified on
 * screen today is not evicted ahead of one nobody has looked at
 * since. Entries that fail the shape check are dropped outright
 * and survivors are rebuilt from the six signed fields only, so
 * a save can never write an extra field some caller attached.
 * Duplicates collapse by author keeping the newest `updated_at`;
 * an equal `updated_at` never replaces the profile that came
 * first in the input — first-seen locally wins, mirroring node
 * newer-wins semantics, so a replayed or equivocating
 * equal-timestamp profile cannot swap the remembered addresses
 * (or undo a remembered retraction).
 */
export function trimTipProfilesForCache(
  profiles: TipProfile[],
): TipProfile[] {
  const byAuthor = new Map<string, TipProfile>()
  const order: string[] = []
  for (const profile of profiles) {
    if (!isValidTipProfileShape(profile)) continue
    const clean = sanitiseTipProfile(profile)
    const existing = byAuthor.get(clean.author)
    if (existing === undefined) {
      byAuthor.set(clean.author, clean)
      order.push(clean.author)
    } else if (clean.updated_at > existing.updated_at) {
      byAuthor.set(clean.author, clean)
    }
    // Equal or older: the already-remembered profile stands.
  }
  const sorted = order
    .map((author) => byAuthor.get(author) as TipProfile)
    .slice(0, MAX_CACHED_TIP_PROFILES)
  while (
    sorted.length > 0 &&
    JSON.stringify(sorted).length > MAX_TIP_CACHE_BYTES
  ) {
    sorted.pop()
  }
  return sorted
}

/**
 * Merge freshly verified profiles into the cached ones. The
 * union survives (a node that has not seen the newest profile,
 * or no longer lists one, does not un-retract the addresses
 * here), deduplicated by author: the newest `updated_at` wins,
 * an equal `updated_at` keeps the already-remembered profile,
 * and an older replay never downgrades — so resolving the panel
 * from this merged set cannot resurrect retracted addresses from
 * a stale node. An author the fresh side touches becomes
 * most-recently-remembered even when its profile does not
 * replace the remembered one (the author is on screen now; that
 * is exactly the profile worth keeping), and untouched cached
 * authors keep their stored order behind it. Bounded by
 * trimTipProfilesForCache.
 *
 * Callers must pass only profiles that actually verified for
 * their author (see verifiedTipProfileForAuthor): this layer is
 * shape-only and would happily remember well-shaped junk, which
 * would then show nothing on re-verification but could evict a
 * real remembered profile.
 */
export function mergeTipProfiles(
  cached: TipProfile[],
  fresh: TipProfile[],
): TipProfile[] {
  const byAuthor = new Map<string, TipProfile>()
  const order: string[] = []
  for (const profile of trimTipProfilesForCache(cached)) {
    byAuthor.set(profile.author, profile)
    order.push(profile.author)
  }
  for (const profile of fresh) {
    if (!isValidTipProfileShape(profile)) continue
    const clean = sanitiseTipProfile(profile)
    const existing = byAuthor.get(clean.author)
    if (existing === undefined || clean.updated_at > existing.updated_at) {
      byAuthor.set(clean.author, clean)
    }
    // Most-recently-remembered first: move the touched author to
    // the front, whether or not its profile replaced the old one.
    const at = order.indexOf(clean.author)
    if (at !== -1) order.splice(at, 1)
    order.unshift(clean.author)
  }
  return trimTipProfilesForCache(
    order.map((author) => byAuthor.get(author) as TipProfile),
  )
}

/** The remembered profile for one author, if any, for seeding
 *  that author's tip panel before — or without — any node
 *  answer. Shape-valid is not verified: callers must still run
 *  verifyTipProfile before showing any address. */
export function tipProfileForAuthor(
  profiles: TipProfile[],
  author: string,
): TipProfile | undefined {
  return profiles.find((profile) => profile.author === author)
}

/**
 * The profile from a node answer that may be remembered and
 * shown: only one belonging to `author` that passes the
 * caller's full verification (verifyTipProfile in App.tsx —
 * injected here so this module stays dependency-free for its
 * Node harness). A profile for a different author is dropped
 * even if it would verify for that author — a lying node must
 * not put a stranger's addresses under this author's name — and
 * unverified node-supplied junk is never cached.
 */
export async function verifiedTipProfileForAuthor(
  profile: TipProfile | null,
  author: string,
  verify: (profile: TipProfile) => Promise<boolean>,
): Promise<TipProfile | null> {
  if (!profile || typeof profile !== 'object') return null
  if (profile.author !== author) return null
  return (await verify(profile)) ? profile : null
}

/**
 * Which of two verified profiles for the same author the reader
 * keeps, so a profile already shown can never be downgraded by
 * a later, older resolution (a stale node answer, an emptied or
 * evicted cache, an overlapping load finishing out of order) —
 * in particular a verified empty retraction profile is never
 * resurrected over by an older non-empty one. A strictly newer
 * `updated_at` wins; an equal one keeps the first-seen profile,
 * mirroring node semantics.
 */
export function preferTipProfile(
  previous: TipProfile | undefined,
  next: TipProfile,
): TipProfile {
  if (previous === undefined) return next
  return next.updated_at > previous.updated_at ? next : previous
}

/** Save tip profiles to the cache. Returns false (never throws)
 *  on failure. Input is most-recently-remembered first, as
 *  mergeTipProfiles produces. */
export function saveCachedTipProfiles(
  storage: StorageLike,
  profiles: TipProfile[],
): boolean {
  try {
    const payload = JSON.stringify({
      version: CACHE_VERSION,
      savedAt: Date.now(),
      profiles: trimTipProfilesForCache(profiles),
    })
    storage.setItem(TIP_CACHE_KEY, payload)
    return true
  } catch {
    return false
  }
}

/**
 * Load the tip-profile cache, or null when there is none, it is
 * corrupt, it was written by an older format, or it holds no
 * valid-shaped profile. A corrupt entry is deleted, as with the
 * other caches. Shape-valid is not verified: callers must still
 * run verifyTipProfile before showing any address.
 */
export function loadCachedTipProfiles(
  storage: StorageLike,
): CachedTipProfiles | null {
  let raw: string | null
  try {
    raw = storage.getItem(TIP_CACHE_KEY)
  } catch {
    return null
  }
  if (raw === null) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    try {
      storage.removeItem(TIP_CACHE_KEY)
    } catch {
      /* best effort */
    }
    return null
  }
  if (!isRecord(parsed) || parsed.version !== CACHE_VERSION) return null
  if (typeof parsed.savedAt !== 'number' || !Array.isArray(parsed.profiles)) {
    return null
  }
  const profiles = parsed.profiles.filter(isValidTipProfileShape)
  if (profiles.length === 0) return null
  // Trimming deduplicates by author and re-applies the caps, so
  // a hand-edited cache cannot exceed the bounds; the stored
  // most-recently-remembered order is preserved.
  const bounded = trimTipProfilesForCache(profiles)
  if (bounded.length === 0) return null
  return { profiles: bounded, savedAt: parsed.savedAt }
}

/**
 * Remember newly verified profiles alongside the ones already
 * cached: load, merge, save. Returns false (never throws) when
 * the save fails — the reader then simply re-learns the profile
 * from a node next time one answers, exactly as before this
 * cache. Only verified profiles may be passed (see
 * mergeTipProfiles).
 */
export function rememberCachedTipProfiles(
  storage: StorageLike,
  fresh: TipProfile[],
): boolean {
  if (fresh.length === 0) return true
  const cached = loadCachedTipProfiles(storage)?.profiles ?? []
  return saveCachedTipProfiles(storage, mergeTipProfiles(cached, fresh))
}

/** Delete the tip-profile cache. */
export function clearCachedTipProfiles(storage: StorageLike): void {
  try {
    storage.removeItem(TIP_CACHE_KEY)
  } catch {
    /* best effort */
  }
}
