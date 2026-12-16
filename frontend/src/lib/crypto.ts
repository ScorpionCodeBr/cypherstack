/**
 * Crypto, identity and post primitives — the browser mirror of the
 * Python reference library (cypherstack/identity.py, post.py).
 *
 * Everything here runs locally, in the browser:
 *  - the private key is generated with tweetnacl and stored ONLY in
 *    localStorage under `cypherstack.identity` — it is never sent to
 *    any server, node or peer;
 *  - a post's CID is SHA-256 (WebCrypto) of the canonical JSON body;
 *  - the signature is Ed25519 over the CID bytes.
 */

import nacl from 'tweetnacl'

export const VERSION = 1
export const CID_PREFIX = 'cs1-'

// Size/time bounds, mirroring cypherstack/post.py exactly (F1/F8/F9):
// verification refuses oversized documents, non-canonical identity
// spellings, and far-future timestamps in both implementations.
export const MAX_TITLE_CHARS = 300
export const MAX_BODY_BYTES = 256 * 1024
export const MAX_TAGS = 20
export const MAX_TAG_CHARS = 64
export const MAX_FUTURE_SKEW_SECONDS = 86_400

export function isCanonicalAuthor(value: unknown): boolean {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value)
}

export function isCanonicalSignature(value: unknown): boolean {
  return typeof value === 'string' && /^[0-9a-f]{128}$/.test(value)
}

export function isSaneTimestamp(value: unknown): boolean {
  return (
    typeof value === 'number' &&
    Number.isInteger(value) &&
    value >= 0 &&
    value <= Math.floor(Date.now() / 1000) + MAX_FUTURE_SKEW_SECONDS
  )
}

export function validTitle(title: unknown): boolean {
  return (
    typeof title === 'string' &&
    title.trim().length > 0 &&
    title.length <= MAX_TITLE_CHARS
  )
}

export function validTags(tags: unknown): boolean {
  if (!Array.isArray(tags) || tags.length > MAX_TAGS) return false
  const seen = new Set<string>()
  for (const tag of tags) {
    if (
      typeof tag !== 'string' ||
      !tag.trim() ||
      tag.length > MAX_TAG_CHARS ||
      seen.has(tag)
    ) {
      return false
    }
    seen.add(tag)
  }
  return true
}

export function hasExactKeys(
  value: object,
  fields: readonly string[],
): boolean {
  const keys = Object.keys(value)
  return (
    keys.length === fields.length &&
    fields.every((field) => Object.prototype.hasOwnProperty.call(value, field))
  )
}

export interface Identity {
  publicKeyHex: string
  secretKeyHex: string
  pseudonym: string
}

export interface Post {
  version: number
  author: string // author public key, hex
  title: string
  body: string // Markdown
  tags: string[]
  created_at: number // Unix timestamp, seconds
  cid: string
  signature: string
}

// ---------------------------------------------------------------------------
// Hex helpers
// ---------------------------------------------------------------------------

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

export function fromHex(hex: string): Uint8Array {
  // Strict: invalid hex throws instead of silently becoming zeros.
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('invalid hex')
  }
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

export function generateIdentity(): Identity {
  const kp = nacl.sign.keyPair()
  return identityFromSecretKey(kp.secretKey)
}

export function identityFromSecretKey(secretKey: Uint8Array): Identity {
  const kp = nacl.sign.keyPair.fromSecretKey(secretKey)
  const publicKeyHex = toHex(kp.publicKey)
  return {
    publicKeyHex,
    secretKeyHex: toHex(kp.secretKey),
    pseudonym: `anon-${publicKeyHex.slice(0, 12)}`,
  }
}

/**
 * Restore an identity from a private-key backup. Two spellings exist
 * and both must keep working: the 64-hex-character seed (32 bytes —
 * what the Python library exports as `private_key_hex`, what the
 * import box asks for, and what `backupHex` shows) and the legacy
 * 128-hex-character tweetnacl secret key (seed + public key) older
 * readers stored and showed as the backup. The 64-hex form used to
 * be rejected here (`fromSecretKey` needs 64 bytes), so a Python
 * backup could not be restored in the browser at all, and a reader
 * backup could not be restored in Python. A legacy key whose public
 * half does not match its seed is refused: tweetnacl would otherwise
 * build an identity whose signatures do not verify under the public
 * key it displays.
 */
export function identityFromSecretHex(secretHex: string): Identity {
  const hex = typeof secretHex === 'string' ? secretHex.trim() : ''
  if (/^[0-9a-fA-F]{64}$/.test(hex)) {
    return identityFromSecretKey(nacl.sign.keyPair.fromSeed(fromHex(hex)).secretKey)
  }
  if (/^[0-9a-fA-F]{128}$/.test(hex)) {
    const identity = identityFromSecretKey(
      nacl.sign.keyPair.fromSeed(fromHex(hex.slice(0, 64))).secretKey,
    )
    if (identity.publicKeyHex !== hex.slice(64).toLowerCase()) {
      throw new Error('secret key public half does not match its seed')
    }
    return identity
  }
  throw new Error('invalid private key — expected 64 hex characters (32 bytes)')
}

/** The backup string to show the author: the 64-hex seed, the same
 *  spelling the Python library exports and the import box accepts.
 *  `secretKeyHex` stays the 64-byte tweetnacl form signing needs. */
export function backupHex(identity: Identity): string {
  return identity.secretKeyHex.slice(0, 64)
}

export const IDENTITY_STORAGE_KEY = 'cypherstack.identity'

export interface IdentityStorage {
  getItem(key: string): string | null
  setItem(key: string, value: string): void
  removeItem(key: string): void
}

/**
 * Identity persistence that never throws. Saving used to be a bare
 * `setItem`: with storage full or blocked, creating an identity
 * threw before it was even shown (the generated key was lost), and
 * importing a valid key was misreported as "invalid key". Now the
 * caller learns whether the key persisted and can keep the identity
 * for the session while warning that it will not survive a reload —
 * back it up now. Forgetting likewise reports failure instead of
 * throwing, so the UI never claims a key was deleted when it was
 * not. A corrupt stored entry is deleted on load instead of being
 * re-read (and failing) forever. Only the 64-hex seed is stored;
 * legacy 128-hex entries still load.
 */
export function loadIdentity(storage: IdentityStorage): Identity | null {
  let raw: string | null
  try {
    raw = storage.getItem(IDENTITY_STORAGE_KEY)
  } catch {
    return null
  }
  if (!raw) return null
  try {
    return identityFromSecretHex(raw)
  } catch {
    try {
      storage.removeItem(IDENTITY_STORAGE_KEY)
    } catch {
      // Best effort: a storage that cannot delete also cannot be
      // healed; the corrupt entry simply loads as no identity.
    }
    return null
  }
}

export function saveIdentity(storage: IdentityStorage, identity: Identity): boolean {
  try {
    storage.setItem(IDENTITY_STORAGE_KEY, backupHex(identity))
    return true
  } catch {
    return false
  }
}

export function forgetIdentity(storage: IdentityStorage): boolean {
  try {
    storage.removeItem(IDENTITY_STORAGE_KEY)
    return true
  } catch {
    return false
  }
}

// ---------------------------------------------------------------------------
// Posts: canonical form, CID, signing, verification
// ---------------------------------------------------------------------------

export function canonicalBytes(payload: Record<string, unknown>): Uint8Array {
  // Sorted keys, no whitespace — must match the Python reference exactly.
  const json = JSON.stringify(sortDeep(payload))
  return new TextEncoder().encode(json)
}

function sortDeep(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortDeep)
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      out[key] = sortDeep((value as Record<string, unknown>)[key])
    }
    return out
  }
  return value
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', data as BufferSource)
  return toHex(new Uint8Array(digest))
}

export interface UnsignedPost {
  author: string
  title: string
  body: string
  tags: string[]
  created_at: number
}

export function unsignedPayload(post: UnsignedPost): Record<string, unknown> {
  return {
    version: VERSION,
    author: post.author,
    title: post.title,
    body: post.body,
    tags: post.tags,
    created_at: post.created_at,
  }
}

export async function computeCid(payload: Record<string, unknown>): Promise<string> {
  return `${CID_PREFIX}${await sha256Hex(canonicalBytes(payload))}`
}

export async function createPost(
  identity: Identity,
  title: string,
  body: string,
  tags: string[],
  createdAt?: number,
): Promise<Post> {
  if (!validTitle(title.trim())) throw new Error('invalid title')
  if (!body.trim()) throw new Error('body must not be empty')
  if (new TextEncoder().encode(body).length > MAX_BODY_BYTES) {
    throw new Error('body exceeds the size limit')
  }
  if (!validTags(tags)) throw new Error('invalid tags')
  const stamp = createdAt ?? Math.floor(Date.now() / 1000)
  if (!isSaneTimestamp(stamp)) throw new Error('created_at out of range')
  const base = {
    author: identity.publicKeyHex,
    title: title.trim(),
    body,
    tags,
    created_at: stamp,
  }
  const cid = await computeCid(unsignedPayload(base))
  const secretKey = fromHex(identity.secretKeyHex)
  const signature = nacl.sign.detached(new TextEncoder().encode(cid), secretKey)
  return { ...base, version: VERSION, cid, signature: toHex(signature) }
}

export async function verifyPost(post: Post): Promise<boolean> {
  try {
    if (!post || typeof post !== 'object') return false
    if (
      !hasExactKeys(post, [
        'version', 'author', 'title', 'body', 'tags',
        'created_at', 'cid', 'signature',
      ])
    ) {
      return false
    }
    if (post.version !== VERSION) return false
    if (!isCanonicalAuthor(post.author)) return false
    if (!isCanonicalSignature(post.signature)) return false
    if (!/^cs1-[0-9a-f]{64}$/.test(post.cid)) return false
    if (!validTitle(post.title) || !validTags(post.tags)) return false
    if (typeof post.body !== 'string' || !post.body.trim()) return false
    if (new TextEncoder().encode(post.body).length > MAX_BODY_BYTES) return false
    if (!isSaneTimestamp(post.created_at)) return false
    const { cid, signature } = post
    const payload = unsignedPayload(post)
    if ((await computeCid(payload)) !== cid) return false
    return nacl.sign.detached.verify(
      new TextEncoder().encode(cid),
      fromHex(signature),
      fromHex(post.author),
    )
  } catch {
    return false
  }
}
