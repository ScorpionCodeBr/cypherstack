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
 * Bounds: at most 200 posts and about 1 MiB of JSON. Oldest posts
 * drop first. A save that fails (e.g. storage quota) returns false
 * and never throws — the reader must never break because its cache
 * did.
 *
 * The functions take a Storage-like object instead of touching
 * localStorage directly, so they are unit-testable in Node — see
 * scripts/offline_harness.mjs (run by scripts/offline_check.py).
 */

import type { Post } from './crypto'

export const OFFLINE_CACHE_KEY = 'cypherstack.posts.cache'
export const CACHE_VERSION = 1
/** Newest 200 posts at most — a feed, not an archive. */
export const MAX_CACHED_POSTS = 200
/** About 1 MiB of JSON; localStorage is typically 5 MiB per origin. */
export const MAX_CACHE_BYTES = 1_048_576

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
export function sortNewestFirst(
  posts: Post[],
  firstSeen?: Record<string, number>,
): Post[] {
  // Effective time mirrors lib/timekeeping.ts; kept inline so this
  // module stays dependency-free for its Node harness.
  const effective = (post: Post): number => {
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
