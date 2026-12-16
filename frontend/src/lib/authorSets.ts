/**
 * Followed / blocked author sets: validated, bounded persistence.
 *
 * These two sets were the last reader state still loaded with a
 * bare `JSON.parse(...) as string[]` cast and saved with an
 * unguarded `localStorage.setItem` inside the toggle handler —
 * while every cache and the writer draft had exact-shape refusal,
 * a size cap, and failing-storage tolerance. The gaps were real:
 * a planted or corrupt entry (a JSON string, numbers, objects, a
 * quota-filling array) loaded as-is, was re-saved on every toggle,
 * and lived forever; and with storage full — the caches budget
 * ~3 MiB and a maximal draft ~1.25 MiB against a typical 5 MiB
 * per-origin quota — the save threw inside the toggle, so
 * blocking an author could fail outright instead of applying for
 * the session.
 *
 * The stored format is unchanged (a plain JSON array of author
 * public-key hex under the same keys), so existing follows and
 * blocks keep working. Loading keeps only well-formed author keys
 * (64 lowercase hex), deduplicates preserving order, caps the set,
 * and rewrites a cleaned entry so junk does not ride along;
 * a non-array entry is deleted. Saving filters the same way,
 * refuses an over-cap set without clobbering the stored one, and
 * never throws: on a full or failing storage the toggle still
 * applies in memory for the session, it just may not survive a
 * reload — the same honest limit as the caches and the draft.
 *
 * The functions take a Storage-like object instead of touching
 * localStorage directly, so they are unit-testable in Node — see
 * scripts/author_sets_harness.mjs (run by
 * scripts/author_sets_check.py).
 */

import type { StorageLike } from './offline'

export const FOLLOWS_KEY = 'cypherstack.follows'
export const BLOCKED_KEY = 'cypherstack.blocked'

/** 2,000 author keys is about 134 KiB of JSON per set — far past
 *  any hand-built follow/block list, small beside the caches. */
export const MAX_AUTHOR_SET_ENTRIES = 2000

const AUTHOR_RE = /^[0-9a-f]{64}$/

export function isAuthorKey(value: unknown): value is string {
  return typeof value === 'string' && AUTHOR_RE.test(value)
}

/** Well-formed author keys only, deduplicated, order preserved,
 *  capped. Anything else in the input is dropped, never trusted. */
function cleanAuthors(values: Iterable<unknown>): string[] {
  const seen = new Set<string>()
  for (const value of values) {
    if (!isAuthorKey(value) || seen.has(value)) continue
    seen.add(value)
    if (seen.size >= MAX_AUTHOR_SET_ENTRIES) break
  }
  return [...seen]
}

/**
 * The stored set for `key`, cleaned. A corrupt or non-array entry
 * is deleted and reads as empty; an entry carrying junk, duplicates
 * or more than the cap is rewritten cleaned, so the junk is not
 * re-saved forever. Never throws.
 */
export function loadAuthorSet(storage: StorageLike, key: string): Set<string> {
  let raw: string | null
  try {
    raw = storage.getItem(key)
  } catch {
    return new Set()
  }
  if (raw === null) return new Set()
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch {
    value = undefined
  }
  if (!Array.isArray(value)) {
    try {
      storage.removeItem(key)
    } catch {
      // A storage that cannot delete cannot break the reader.
    }
    return new Set()
  }
  const cleaned = cleanAuthors(value)
  if (JSON.stringify(cleaned) !== raw) {
    try {
      storage.setItem(key, JSON.stringify(cleaned))
    } catch {
      // Healing is best-effort; the cleaned set still applies.
    }
  }
  return new Set(cleaned)
}

/**
 * Persist `set` under `key`. Only well-formed author keys are
 * written. An over-cap set is refused without clobbering the
 * stored one. Returns false when nothing was written (over cap,
 * or storage full/failing) — the caller's in-memory set is
 * untouched either way. Never throws.
 */
export function saveAuthorSet(
  storage: StorageLike,
  key: string,
  set: ReadonlySet<string>,
): boolean {
  const authors = [...set].filter(isAuthorKey)
  if (authors.length > MAX_AUTHOR_SET_ENTRIES) return false
  try {
    storage.setItem(key, JSON.stringify(authors))
    return true
  } catch {
    return false
  }
}
