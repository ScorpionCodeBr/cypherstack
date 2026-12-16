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
 * public by design. A cached post is still signature-verified before
 * it is shown (see App.tsx), exactly like a freshly fetched one.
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

export const OFFLINE_CACHE_KEY = 'cypherstack.posts.cache'
export const ENCRYPTED_CACHE_KEY = 'cypherstack.encrypted.cache'
export const RETRACT_CACHE_KEY = 'cypherstack.retracts.cache'
export const REVOCATION_CACHE_KEY = 'cypherstack.revocations.cache'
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
 * Merge freshly fetched posts into the cached ones: same CID means
 * the same post, so the fresh copy wins; anything only in the cache
 * survives (a node may have pruned it, but the reader already has
 * it). Result is newest-first and within cache bounds.
 */
export function mergePosts(
  cached: Post[],
  fresh: Post[],
  firstSeen?: Record<string, number>,
): Post[] {
  const byCid = new Map<string, Post>()
  for (const post of cached) byCid.set(post.cid, post)
  for (const post of fresh) byCid.set(post.cid, post)
  return trimForCache([...byCid.values()], firstSeen)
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

/**
 * Load the cache, or null when there is none, it is corrupt, it was
 * written by an older format, or it holds no valid post. A corrupt
 * entry is deleted so a bad cache cannot poison every later load.
 */
export function loadCachedPosts(
  storage: StorageLike,
  firstSeen?: Record<string, number>,
): CachedPosts | null {
  let raw: string | null
  try {
    raw = storage.getItem(OFFLINE_CACHE_KEY)
  } catch {
    return null
  }
  if (raw === null) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    try {
      storage.removeItem(OFFLINE_CACHE_KEY)
    } catch {
      /* best effort */
    }
    return null
  }
  if (!isRecord(parsed) || parsed.version !== CACHE_VERSION) return null
  if (typeof parsed.savedAt !== 'number' || !Array.isArray(parsed.posts)) {
    return null
  }
  const posts = parsed.posts.filter(isValidPost)
  if (posts.length === 0) return null
  return { posts: sortNewestFirst(posts, firstSeen), savedAt: parsed.savedAt }
}

/** Delete the cache (e.g. when the reader wants a clean slate). */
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
 * (verifyEncryptedPost in App.tsx), so a forged envelope that
 * passes here is shown as INVALID, never trusted.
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
 */
export function loadCachedEncryptedPosts(
  storage: StorageLike,
  firstSeen?: Record<string, number>,
): CachedEncryptedPosts | null {
  let raw: string | null
  try {
    raw = storage.getItem(ENCRYPTED_CACHE_KEY)
  } catch {
    return null
  }
  if (raw === null) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    try {
      storage.removeItem(ENCRYPTED_CACHE_KEY)
    } catch {
      /* best effort */
    }
    return null
  }
  if (!isRecord(parsed) || parsed.version !== CACHE_VERSION) return null
  if (typeof parsed.savedAt !== 'number' || !Array.isArray(parsed.posts)) {
    return null
  }
  const posts = parsed.posts.filter(isValidEncryptedPost)
  if (posts.length === 0) return null
  // Merging into an empty cache deduplicates by CID and re-applies
  // the caps, so a hand-edited cache cannot exceed the bounds.
  const bounded = mergeEncryptedPosts([], posts, firstSeen)
  if (bounded.length === 0) return null
  return { posts: bounded, savedAt: parsed.savedAt }
}

/** Delete the envelope cache. */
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
