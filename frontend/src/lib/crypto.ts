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
  if (hex.length % 2 !== 0) throw new Error('invalid hex')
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

export function identityFromSecretHex(secretHex: string): Identity {
  return identityFromSecretKey(fromHex(secretHex))
}

const IDENTITY_STORAGE_KEY = 'cypherstack.identity'

export function loadIdentity(): Identity | null {
  try {
    const raw = localStorage.getItem(IDENTITY_STORAGE_KEY)
    if (!raw) return null
    return identityFromSecretHex(raw)
  } catch {
    return null
  }
}

export function saveIdentity(identity: Identity): void {
  localStorage.setItem(IDENTITY_STORAGE_KEY, identity.secretKeyHex)
}

export function forgetIdentity(): void {
  localStorage.removeItem(IDENTITY_STORAGE_KEY)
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
  const base = {
    author: identity.publicKeyHex,
    title: title.trim(),
    body,
    tags,
    created_at: createdAt ?? Math.floor(Date.now() / 1000),
  }
  const cid = await computeCid(unsignedPayload(base))
  const secretKey = fromHex(identity.secretKeyHex)
  const signature = nacl.sign.detached(new TextEncoder().encode(cid), secretKey)
  return { ...base, version: VERSION, cid, signature: toHex(signature) }
}

export async function verifyPost(post: Post): Promise<boolean> {
  try {
    const { cid, signature, version, ...rest } = post
    void version
    const payload = unsignedPayload(rest as UnsignedPost)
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
