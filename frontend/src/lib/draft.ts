/**
 * Writer draft autosave: the unpublished post survives a reload.
 *
 * The writer's title, body, tags and encrypt toggle used to live
 * only in memory, so a reload, a crashed tab, or a mobile browser
 * killing the page erased a long unpublished text — while the
 * identity, follows, offline caches and even verified tombstones
 * all persisted. Worse, the encrypt toggle reset to off, so a
 * retyped draft meant to be locked could go out in the clear by
 * one forgotten click. The draft now autosaves to localStorage on
 * every change and is restored on load.
 *
 * The draft is bound to the author's public key: it is restored
 * only for that identity, and switching identity by itself never
 * overwrites or clears another author's stored draft — so a draft
 * written under one pseudonym cannot be published under another
 * by accident, and forgetting/importing a key does not destroy
 * the previous author's unsaved text. There is one draft slot:
 * typing a new draft under a different identity replaces the
 * stored one, as any single-draft editor would. Publishing confirmed by the
 * node clears the fields, which clears the stored draft; emptying
 * the fields by hand does the same.
 *
 * Honest limits: this is plaintext in this browser's localStorage,
 * the same place the identity's private key already lives — it is
 * never sent anywhere, but anyone with this browser profile can
 * read it, including a draft meant for an encrypted post (the
 * envelope's key is still never stored; only the author's own
 * not-yet-published text). Clearing site data forgets it. A draft
 * too large for the byte cap, or a storage that throws (quota),
 * simply does not autosave — the in-memory draft is untouched.
 *
 * The functions take a Storage-like object instead of touching
 * localStorage directly, so they are unit-testable in Node — see
 * scripts/draft_harness.mjs (run by scripts/draft_check.py).
 */

import type { StorageLike } from './offline'

export const DRAFT_KEY = 'cypherstack.draft'
export const DRAFT_VERSION = 1
/** About 1.25 MiB of JSON: a maximal encrypted-post draft body is
 *  about 1 MiB of text, plus title/tags and JSON escaping. The
 *  caches already budget ~3 MiB against a typical 5 MiB per-origin
 *  quota, so a maximal draft may not fit beside full caches —
 *  then autosave returns false and the draft lives in memory
 *  only, exactly as before this module existed. */
export const MAX_DRAFT_BYTES = 1_310_720

export interface WriterDraft {
  /** Public key hex of the identity this draft belongs to. */
  author: string
  title: string
  body: string
  /** The raw comma-separated tags field, exactly as typed. */
  tags: string
  /** The encrypt toggle, so a locked-intended draft cannot come
   *  back from a reload silently set to publish in the clear. */
  encrypt: boolean
  /** Unix timestamp in milliseconds, when the draft was saved. */
  savedAt: number
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** Exact stored shape: version plus the six draft fields, nothing
 *  else — a planted extra field (a `key`, a `secret`) refuses the
 *  whole entry instead of riding along. */
function parseStoredDraft(raw: string): WriterDraft | null {
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch {
    return null
  }
  if (!isRecord(value)) return null
  const keys = Object.keys(value).sort()
  const expected = ['author', 'body', 'encrypt', 'savedAt', 'tags', 'title', 'version']
  if (keys.length !== expected.length || keys.some((k, i) => k !== expected[i])) {
    return null
  }
  if (
    value.version !== DRAFT_VERSION ||
    typeof value.author !== 'string' ||
    value.author.length !== 64 ||
    typeof value.title !== 'string' ||
    typeof value.body !== 'string' ||
    typeof value.tags !== 'string' ||
    typeof value.encrypt !== 'boolean' ||
    typeof value.savedAt !== 'number' ||
    !Number.isFinite(value.savedAt)
  ) {
    return null
  }
  return {
    author: value.author,
    title: value.title,
    body: value.body,
    tags: value.tags,
    encrypt: value.encrypt,
    savedAt: value.savedAt,
  }
}

/** A draft with no text is no draft, whatever the toggle says. */
export function isEmptyDraft(draft: Pick<WriterDraft, 'title' | 'body' | 'tags'>): boolean {
  return draft.title === '' && draft.body === '' && draft.tags === ''
}

/**
 * The stored draft for `author`, or null. A corrupt entry is
 * deleted; another author's valid draft is left exactly as it is
 * (switching back to that identity restores it). Never throws.
 */
export function loadDraft(storage: StorageLike, author: string): WriterDraft | null {
  let raw: string | null
  try {
    raw = storage.getItem(DRAFT_KEY)
  } catch {
    return null
  }
  if (raw === null) return null
  const draft = parseStoredDraft(raw)
  if (draft === null) {
    try {
      storage.removeItem(DRAFT_KEY)
    } catch {
      // A storage that cannot delete cannot break the writer.
    }
    return null
  }
  if (draft.author !== author || isEmptyDraft(draft)) return null
  return draft
}

/**
 * Remove the stored draft only if it belongs to `author` (or is
 * corrupt). Another author's draft is never cleared from under
 * them. Returns true when nothing of this author's remains.
 */
export function clearDraft(storage: StorageLike, author: string): boolean {
  let raw: string | null
  try {
    raw = storage.getItem(DRAFT_KEY)
  } catch {
    return false
  }
  if (raw === null) return true
  const draft = parseStoredDraft(raw)
  if (draft !== null && draft.author !== author) return false
  try {
    storage.removeItem(DRAFT_KEY)
    return true
  } catch {
    return false
  }
}

/**
 * Autosave `draft`. An empty draft clears this author's stored
 * one (confirmed publish and hand-emptied fields both land here).
 * Returns false — never throws — when the draft is over the byte
 * cap or storage refuses the write; the caller's in-memory draft
 * is unaffected either way.
 */
export function saveDraft(
  storage: StorageLike,
  draft: Omit<WriterDraft, 'savedAt'>,
  savedAt: number = Date.now(),
): boolean {
  if (isEmptyDraft(draft)) return clearDraft(storage, draft.author)
  const stored = JSON.stringify({ version: DRAFT_VERSION, ...draft, savedAt })
  if (new TextEncoder().encode(stored).length > MAX_DRAFT_BYTES) return false
  try {
    storage.setItem(DRAFT_KEY, stored)
    return true
  } catch {
    return false
  }
}
