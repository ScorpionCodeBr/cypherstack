// Optional encrypted posts (v0.4).
//
// This mirrors cypherstack/encrypted.py exactly — same canonical form,
// same content IDs, same signatures, same XSalsa20-Poly1305 envelopes
// — so an encrypted post means the same thing in the Python library
// and in the reader. An author encrypts a post's body with a fresh
// random 32-byte key, publishes the signed envelope, and sells or
// shares the key through their own channel. The node never sees the
// plaintext or the key; a reader who holds the key decrypts locally,
// in this browser, and the key never leaves it.
//
// What verification proves — and what it does not: the signature
// proves the *author key* published this ciphertext. It does NOT
// prove the body is worth paying for, or that it matches the title —
// a reader buys the key on the author's reputation, like a sealed
// envelope with a label on it. The title and tags are public by
// design. Lose the key and the body is unreadable forever: there is
// no recovery, because there is nobody to recover it from.

import nacl from 'tweetnacl'

// NOTE: the ".js" suffix on the relative import is deliberate, as in
// tips.ts — the encrypted check (scripts/encrypted_check.py) compiles
// this module with tsc and runs it under plain Node ESM, where a
// relative import without an extension does not resolve.
import {
  canonicalBytes,
  fromHex,
  hasExactKeys,
  isCanonicalAuthor,
  isCanonicalSignature,
  isSaneTimestamp,
  sha256Hex,
  toHex,
  validTags,
  validTitle,
  type Identity,
} from './crypto.js'

export const ENCRYPTED_VERSION = 1
export const ENCRYPTED_ALGORITHM = 'xsalsa20-poly1305'
export const ENCRYPTED_CID_PREFIX = 'cs1-enc-'

export const KEY_BYTES = 32

/** Maximum decoded ciphertext (24-byte nonce + 16-byte MAC + body). */
export const MAX_CIPHERTEXT_BYTES = 1024 * 1024

const NONCE_BYTES = 24

export interface EncryptedPost {
  version: number
  author: string // author public key, hex
  title: string // plaintext teaser
  tags: string[]
  algorithm: string
  ciphertext: string // base64(nonce || box)
  created_at: number // Unix timestamp, seconds
  cid: string
  signature: string
}

// ---------------------------------------------------------------------------
// Base64 helpers (tweetnacl's util is untyped in its bundled d.ts, so
// these use the platform btoa/atob — present in browsers and Node).
// ---------------------------------------------------------------------------

export function encodeBase64(bytes: Uint8Array): string {
  let binary = ''
  const chunk = 0x8000
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk))
  }
  return btoa(binary)
}

export function decodeBase64(text: string): Uint8Array {
  if (typeof text !== 'string' || !text) throw new Error('ciphertext is not valid base64')
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) {
    throw new Error('ciphertext is not valid base64')
  }
  const binary = atob(text)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

// ---------------------------------------------------------------------------
// Keys: generation, parsing, sharing form
// ---------------------------------------------------------------------------

export function generateKey(): Uint8Array {
  return nacl.randomBytes(KEY_BYTES)
}

/** Parse a key shared as 64 hex characters or base64 of 32 bytes. */
export function parseKey(text: string): Uint8Array {
  if (typeof text !== 'string') throw new Error('key must be text')
  const cleaned = text.trim()
  if (cleaned.length === 2 * KEY_BYTES) {
    // The alphabet is checked here first so the error names the key.
    if (!/^[0-9a-fA-F]+$/.test(cleaned)) {
      throw new Error('key is not valid hex')
    }
    const key = fromHex(cleaned)
    if (key.length === KEY_BYTES) return key
    throw new Error('key must be 32 bytes')
  }
  try {
    const key = decodeBase64(cleaned)
    if (key.length !== KEY_BYTES) throw new Error('key must be 32 bytes')
    return key
  } catch (e) {
    if (e instanceof Error && e.message === 'key must be 32 bytes') throw e
    throw new Error('key must be 64 hex characters or base64 of 32 bytes')
  }
}

/** The canonical sharing form of a key: 64 lowercase hex characters. */
export function keyToHex(key: Uint8Array): string {
  if (key.length !== KEY_BYTES) throw new Error('key must be 32 bytes')
  return toHex(key)
}

// ---------------------------------------------------------------------------
// Encryption: XSalsa20-Poly1305 via tweetnacl secretbox, byte-compatible
// with PyNaCl SecretBox (nonce-prefixed output, same wire format).
// ---------------------------------------------------------------------------

export function encryptBody(body: string, key: Uint8Array, nonce?: Uint8Array): string {
  if (key.length !== KEY_BYTES) throw new Error('key must be 32 bytes')
  if (typeof body !== 'string' || !body.trim()) throw new Error('body must not be empty')
  if (nonce !== undefined && nonce.length !== NONCE_BYTES) {
    throw new Error('nonce must be 24 bytes')
  }
  const useNonce = nonce ?? nacl.randomBytes(NONCE_BYTES)
  const box = nacl.secretbox(new TextEncoder().encode(body), useNonce, key)
  const sealed = new Uint8Array(NONCE_BYTES + box.length)
  sealed.set(useNonce)
  sealed.set(box, NONCE_BYTES)
  return encodeBase64(sealed)
}

export function decryptBody(ciphertext: string, key: Uint8Array): string {
  if (key.length !== KEY_BYTES) throw new Error('key must be 32 bytes')
  const sealed = decodeBase64(ciphertext)
  if (sealed.length > MAX_CIPHERTEXT_BYTES) throw new Error('ciphertext exceeds the 1 MiB limit')
  if (sealed.length <= NONCE_BYTES + nacl.secretbox.overheadLength) {
    throw new Error('ciphertext too short to hold a body')
  }
  const nonce = sealed.subarray(0, NONCE_BYTES)
  const box = sealed.subarray(NONCE_BYTES)
  const plaintext = nacl.secretbox.open(box, nonce, key)
  if (plaintext === null) {
    throw new Error('decryption failed — wrong key or tampered ciphertext')
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(plaintext)
}

// ---------------------------------------------------------------------------
// Envelopes: canonical form, content ID, signing, verification
// ---------------------------------------------------------------------------

export function unsignedEncryptedPayload(post: {
  author: string
  title: string
  tags: string[]
  algorithm: string
  ciphertext: string
  created_at: number
}): Record<string, unknown> {
  return {
    version: ENCRYPTED_VERSION,
    author: post.author,
    title: post.title,
    tags: post.tags,
    algorithm: post.algorithm,
    ciphertext: post.ciphertext,
    created_at: post.created_at,
  }
}

export async function computeEncryptedCid(payload: Record<string, unknown>): Promise<string> {
  return `${ENCRYPTED_CID_PREFIX}${await sha256Hex(canonicalBytes(payload))}`
}

export async function createEncryptedPost(
  identity: Identity,
  title: string,
  body: string,
  tags: string[],
  key?: Uint8Array,
  createdAt?: number,
  nonce?: Uint8Array,
): Promise<{ post: EncryptedPost; key: Uint8Array }> {
  if (!validTitle(title.trim())) throw new Error('invalid title')
  if (!body.trim()) throw new Error('body must not be empty')
  if (!validTags(tags)) throw new Error('invalid tags')
  const useKey = key ?? generateKey()
  if (useKey.length !== KEY_BYTES) throw new Error('key must be 32 bytes')
  const base = {
    author: identity.publicKeyHex,
    title: title.trim(),
    tags,
    algorithm: ENCRYPTED_ALGORITHM,
    ciphertext: encryptBody(body, useKey, nonce),
    created_at: createdAt ?? Math.floor(Date.now() / 1000),
  }
  if (!isSaneTimestamp(base.created_at)) {
    throw new Error('created_at out of range')
  }
  const cid = await computeEncryptedCid(unsignedEncryptedPayload(base))
  const secretKey = fromHex(identity.secretKeyHex)
  const signature = nacl.sign.detached(new TextEncoder().encode(cid), secretKey)
  return {
    post: { ...base, version: ENCRYPTED_VERSION, cid, signature: toHex(signature) },
    key: useKey,
  }
}

export async function verifyEncryptedPost(post: EncryptedPost): Promise<boolean> {
  try {
    if (!post || typeof post !== 'object') return false
    if (
      !hasExactKeys(post, [
        'version', 'author', 'title', 'tags', 'algorithm',
        'ciphertext', 'created_at', 'cid', 'signature',
      ])
    ) {
      return false
    }
    if (post.version !== ENCRYPTED_VERSION) return false
    if (!/^cs1-enc-[0-9a-f]{64}$/.test(post.cid)) return false
    if (!isCanonicalAuthor(post.author)) return false
    if (!isCanonicalSignature(post.signature)) return false
    if (post.algorithm !== ENCRYPTED_ALGORITHM) return false
    if (!validTitle(post.title)) return false
    if (!validTags(post.tags)) return false
    if (!isSaneTimestamp(post.created_at)) return false
    if (typeof post.ciphertext !== 'string' || !post.ciphertext) return false
    const sealed = decodeBase64(post.ciphertext)
    if (sealed.length > MAX_CIPHERTEXT_BYTES) return false
    if (sealed.length <= NONCE_BYTES + nacl.secretbox.overheadLength) return false
    const payload = unsignedEncryptedPayload({
      author: post.author,
      title: post.title,
      tags: post.tags,
      algorithm: post.algorithm,
      ciphertext: post.ciphertext,
      created_at: post.created_at,
    })
    if ((await computeEncryptedCid(payload)) !== post.cid) return false
    return nacl.sign.detached.verify(
      new TextEncoder().encode(post.cid),
      fromHex(post.signature),
      fromHex(post.author),
    )
  } catch {
    return false
  }
}
