/**
 * Reader-side reliable time: the local half, in the browser.
 *
 * `created_at` is author-asserted, so ordering a fetched feed by the
 * claim alone lets a future-dated post pin itself above posts this
 * reader actually received earlier — the gap node-side listings
 * already close with their own receipt record (docs/RELIABLE_TIME.md).
 * The reader now keeps the same kind of record: when this browser
 * first saw each post (`first_seen`, Unix seconds), persisted in
 * localStorage, never refreshed by re-fetching, and never sent
 * anywhere. Ordering uses effective time, `min(created_at,
 * first_seen)`: a future-dated post orders by receipt, an honest old
 * post keeps its claimed date. Ties break by CID, descending, exactly
 * like the Python store and feed.
 *
 * This is local policy, not consensus: two readers who first saw a
 * post on different days order it differently, the claimed date is
 * still displayed, and clearing site data resets the record (posts
 * are then stamped at next sighting, conservatively). Encrypted
 * envelopes share the record, and search-result tie-breaking uses
 * it too (lib/search.ts); tip profiles remain uncovered by design
 * — the same recorded limit as the node side.
 *
 * The functions take a Storage-like object instead of touching
 * localStorage directly, so they are unit-testable in Node — see
 * scripts/timekeeping_harness.mjs (run by
 * scripts/timekeeping_check.py).
 */

import type { Post } from './crypto'
import type { StorageLike } from './offline'

export const FIRST_SEEN_KEY = 'cypherstack.first_seen'
export const FIRST_SEEN_VERSION = 1
/** Bound the record: a feed's memory, not an archive. Oldest
 *  sightings drop first when the cap is exceeded. */
export const MAX_FIRST_SEEN_ENTRIES = 1000

/** Reader-observed receipt time (Unix seconds) per post CID. */
export type FirstSeenRecord = Record<string, number>

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isSaneStamp(value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isSafeInteger(value) &&
    value > 0
  )
}

/** Ordering time: the author's claim, capped at first sighting. A
 *  post with no record falls back to the claim (pre-policy). */
export function effectiveTime(
  post: Pick<Post, 'cid' | 'created_at'>,
  firstSeen: FirstSeenRecord,
): number {
  const seen = firstSeen[post.cid]
  return isSaneStamp(seen) ? Math.min(post.created_at, seen) : post.created_at
}

/**
 * Record first sightings for posts not yet in the record. Existing
 * entries are never refreshed — re-fetching a post is not a new
 * first sighting. Returns a new record when anything changed, and
 * the input itself when nothing did (so callers can skip persisting
 * and re-rendering); the input is never mutated.
 * When the cap is exceeded the oldest sightings drop first (those
 * posts fall back to their claim until seen again, which re-stamps
 * them — a bounded, honest degradation, never a pin).
 */
export function observePosts(
  record: FirstSeenRecord,
  posts: Array<Pick<Post, 'cid'>>,
  nowSeconds: number = Math.floor(Date.now() / 1000),
): FirstSeenRecord {
  let next: FirstSeenRecord | null = null
  for (const post of posts) {
    if (!isSaneStamp(record[post.cid])) {
      next ??= { ...record }
      next[post.cid] = nowSeconds
    }
  }
  if (next === null) {
    if (Object.keys(record).length <= MAX_FIRST_SEEN_ENTRIES) return record
    next = { ...record }
  }
  const entries = Object.entries(next)
  if (entries.length > MAX_FIRST_SEEN_ENTRIES) {
    entries.sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? 1 : -1))
    return Object.fromEntries(entries.slice(0, MAX_FIRST_SEEN_ENTRIES))
  }
  return next
}

/** Newest first by effective time, CID descending on ties — the
 *  Python store/feed order. Does not mutate the input. */
export function sortByEffectiveTime(
  posts: Post[],
  firstSeen: FirstSeenRecord,
): Post[] {
  return [...posts].sort(
    (a, b) =>
      effectiveTime(b, firstSeen) - effectiveTime(a, firstSeen) ||
      (a.cid < b.cid ? 1 : a.cid > b.cid ? -1 : 0),
  )
}

/** Save the record. Returns false (never throws) on failure — the
 *  reader must never break because its receipt record did. */
export function saveFirstSeen(
  storage: StorageLike,
  record: FirstSeenRecord,
): boolean {
  try {
    storage.setItem(
      FIRST_SEEN_KEY,
      JSON.stringify({ version: FIRST_SEEN_VERSION, first_seen: record }),
    )
    return true
  } catch {
    return false
  }
}

/**
 * Load the record. A missing, corrupt, or stale-format entry loads
 * as an empty record (posts are stamped at next sighting) rather
 * than breaking the reader — forgetting a receipt time only delays
 * nothing and orders by arrival, the same conservative reset the
 * node store uses. Malformed individual entries are dropped without
 * discarding the rest.
 */
export function loadFirstSeen(storage: StorageLike): FirstSeenRecord {
  let raw: string | null
  try {
    raw = storage.getItem(FIRST_SEEN_KEY)
  } catch {
    return {}
  }
  if (raw === null) return {}
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    try {
      storage.removeItem(FIRST_SEEN_KEY)
    } catch {
      /* best effort */
    }
    return {}
  }
  if (
    !isRecord(parsed) ||
    parsed.version !== FIRST_SEEN_VERSION ||
    !isRecord(parsed.first_seen)
  ) {
    return {}
  }
  const record: FirstSeenRecord = {}
  for (const [cid, stamp] of Object.entries(parsed.first_seen)) {
    if (cid.startsWith('cs1-') && isSaneStamp(stamp)) record[cid] = stamp
  }
  return record
}
