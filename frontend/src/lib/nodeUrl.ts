/**
 * The chosen volunteer-node address: validated persistence.
 *
 * The reader's node address lived only in component state, so
 * every reload silently reset it to the default
 * (`http://127.0.0.1:8777`, or the dev proxy) — while the
 * identity, follows/blocks, the writer draft and every offline
 * cache persisted. A reader who had pointed the reader at a
 * volunteer node (the normal case for anyone not running a node
 * on their own machine, and the case that matters most where
 * reaching a node takes effort) had to retype the address after
 * every reload, crashed tab or killed mobile page, and a
 * publish attempted before noticing the reset went to a local
 * address where no node answers.
 *
 * The address now persists in this browser's localStorage under
 * `cypherstack.nodeUrl`, with the same discipline as the other
 * reader state: only a well-formed node base address loads —
 * an absolute `http:`/`https:` URL, or a same-origin absolute
 * path like the dev proxy's `/node` — normalized (trimmed, no
 * trailing slash, so `${base}/posts` never becomes `//posts`).
 * Credentials, a query string or a fragment are refused: none
 * belongs in a node base address, credentials must never be
 * persisted, and a query/fragment would corrupt every path the
 * client appends. A corrupt or invalid stored entry is deleted
 * and the default applies; a valid-but-unnormalized entry is
 * rewritten normalized. Saving an invalid address writes
 * nothing and never clobbers the stored one, and neither
 * function throws — full or blocked storage simply means the
 * choice applies for the session.
 *
 * Honest limits: per-browser (clearing site data forgets it),
 * and the stored node is trusted exactly as a typed one is —
 * for availability and for seeing this browser's address and
 * CID lookups, never for content, which stays signature-checked
 * in the reader. On a shared browser, check the address shown
 * before publishing.
 *
 * The functions take a Storage-like object instead of touching
 * localStorage directly, so they are unit-testable in Node —
 * see scripts/node_url_harness.mjs (run by
 * scripts/node_url_check.py).
 */

import type { StorageLike } from './offline'

export const NODE_URL_KEY = 'cypherstack.nodeUrl'

/** A node address is short; anything longer is not one. */
export const MAX_NODE_URL_CHARS = 2048

/**
 * The normalized node base address for `value`, or null when it
 * is not one: an absolute http(s) URL without credentials, query
 * or fragment, or a same-origin absolute path (`/node`) that is
 * not protocol-relative (`//host`). Trailing slashes are
 * stripped so appending `/posts` is always well-formed.
 */
export function normalizeNodeUrl(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const trimmed = value.trim()
  if (trimmed.length === 0 || trimmed.length > MAX_NODE_URL_CHARS) return null
  // Whitespace or control characters anywhere inside, or a
  // backslash (which URL parsers treat as a slash in special
  // schemes), make the address ambiguous — refuse, never guess.
  if (/[\s\\\u0000-\u001f\u007f]/.test(trimmed)) return null
  if (trimmed.startsWith('/')) {
    if (trimmed.startsWith('//')) return null
    if (trimmed.includes('?') || trimmed.includes('#')) return null
    const path = trimmed.replace(/\/+$/, '')
    return path === '' ? '/' : path
  }
  let url: URL
  try {
    url = new URL(trimmed)
  } catch {
    return null
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  if (url.hostname === '') return null
  if (url.username !== '' || url.password !== '') return null
  if (url.search !== '' || url.hash !== '') return null
  return `${url.origin}${url.pathname.replace(/\/+$/, '')}`
}

/**
 * The stored node address, or `fallback` when none is stored or
 * the stored entry is not a well-formed node address (deleted,
 * so it is not re-read forever). A valid entry stored
 * unnormalized is rewritten normalized. Never throws.
 */
export function loadNodeUrl(storage: StorageLike, fallback: string): string {
  let raw: string | null
  try {
    raw = storage.getItem(NODE_URL_KEY)
  } catch {
    return fallback
  }
  if (raw === null) return fallback
  const normalized = normalizeNodeUrl(raw)
  if (normalized === null) {
    try {
      storage.removeItem(NODE_URL_KEY)
    } catch {
      // A storage that cannot delete cannot break the reader.
    }
    return fallback
  }
  if (normalized !== raw) {
    try {
      storage.setItem(NODE_URL_KEY, normalized)
    } catch {
      // Healing is best-effort; the address still applies.
    }
  }
  return normalized
}

/**
 * Persist `value` as the chosen node address, normalized.
 * Returns the normalized address actually written, or null when
 * the value is not a well-formed node address (nothing written,
 * the stored address untouched) or storage is full/failing.
 * Never throws.
 */
export function saveNodeUrl(
  storage: StorageLike,
  value: string,
): string | null {
  const normalized = normalizeNodeUrl(value)
  if (normalized === null) return null
  try {
    storage.setItem(NODE_URL_KEY, normalized)
    return normalized
  } catch {
    return null
  }
}
