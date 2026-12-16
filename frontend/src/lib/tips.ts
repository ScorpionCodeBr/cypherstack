// Voluntary tips for authors (v0.4).
//
// This mirrors cypherstack/tips.py exactly — same canonical form, same
// content IDs, same signatures, same validation rules — so a tip
// profile means the same thing in the Python library and in the
// reader. An author publishes a signed list of their own payment
// addresses; a reader who values their writing can tip them directly.
// There is no central payment processor, no platform, and no cut: the
// protocol never touches money.
//
// What verification proves — and what it does not: the signature
// proves the *author key* published these addresses. It does NOT prove
// the author controls the payment address, and the checks here are
// syntactic only (right alphabet, length, and prefix for the network).
// A mistyped address that still looks well-formed passes. Readers MUST
// verify an address out-of-band — compare the full string — before
// sending anything. Funds sent to a wrong address are unrecoverable.

import nacl from 'tweetnacl'

// NOTE: the ".js" suffix on the relative import is deliberate. The
// rest of the frontend uses extensionless imports, which Vite
// resolves — but the tips check (scripts/tips_check.py) compiles this
// module with tsc and runs it under plain Node ESM, where a relative
// import without an extension does not resolve. TypeScript maps
// "./crypto.js" back to crypto.ts, so the build is unaffected.
import {
  canonicalBytes,
  fromHex,
  hasExactKeys,
  isCanonicalAuthor,
  isCanonicalSignature,
  isSaneTimestamp,
  sha256Hex,
  toHex,
  type Identity,
} from './crypto.js'

export const TIP_VERSION = 1
export const TID_PREFIX = 'cs1-tip-'

export const MAX_ADDRESSES = 8
export const MAX_PER_NETWORK = 2
export const MAX_LABEL_LEN = 64

export const SUPPORTED_NETWORKS = ['bitcoin', 'ethereum', 'litecoin', 'monero'] as const
export type TipNetwork = (typeof SUPPORTED_NETWORKS)[number]

export interface TipAddress {
  network: string
  address: string
  label?: string
}

export interface TipProfile {
  version: number
  author: string // author public key, hex
  addresses: TipAddress[]
  updated_at: number // Unix timestamp, seconds
  tid: string
  signature: string
}

export function tipsUrl(baseUrl: string, authorPubkeyHex: string): string {
  return `${baseUrl.replace(/\/$/, '')}/author/${authorPubkeyHex}/tips`
}

// ---------------------------------------------------------------------------
// Address validation (syntactic only — see the header)
// ---------------------------------------------------------------------------

const BASE58_ALPHABET = new Set('123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz')
const BECH32_CHARSET = new Set('qpzry9x8gf2tvdw0s3jn54khce6mua7l')

function isBase58(text: string): boolean {
  return text.length > 0 && [...text].every((ch) => BASE58_ALPHABET.has(ch))
}

function isBech32Body(text: string): boolean {
  return text.length > 0 && [...text].every((ch) => BECH32_CHARSET.has(ch))
}

export function validateAddress(network: string, address: string): boolean {
  if (typeof address !== 'string' || !address) return false
  if (address !== address.trim() || /\s/.test(address)) return false
  if (address.length > 128) return false
  if (network === 'bitcoin') {
    if (address.startsWith('bc1')) {
      const body = address.slice(3)
      return body.length >= 11 && body.length <= 87 && isBech32Body(body) && address === address.toLowerCase()
    }
    if (address[0] === '1' || address[0] === '3') {
      return address.length >= 26 && address.length <= 35 && isBase58(address)
    }
    return false
  }
  if (network === 'ethereum') {
    return address.startsWith('0x') && address.length === 42 && /^[0-9a-fA-F]+$/.test(address.slice(2))
  }
  if (network === 'litecoin') {
    if (address.startsWith('ltc1')) {
      const body = address.slice(4)
      return body.length >= 11 && body.length <= 86 && isBech32Body(body) && address === address.toLowerCase()
    }
    if (address[0] === 'L' || address[0] === 'M') {
      return address.length >= 26 && address.length <= 35 && isBase58(address)
    }
    return false
  }
  if (network === 'monero') {
    return address.startsWith('4') && (address.length === 95 || address.length === 106) && isBase58(address)
  }
  return false
}

export function validateLabel(label: string | null | undefined): boolean {
  if (label === null || label === undefined) return true
  if (typeof label !== 'string') return false
  if (label.length > MAX_LABEL_LEN) return false
  if (label !== label.trim()) return false
  const lowered = label.toLowerCase()
  return !lowered.includes('://') && !lowered.includes('www.')
}

/** Returns an error message, or null when the address list is valid.
 * Zero addresses is valid: it is the explicit retraction profile —
 * signed and newer-wins like any other — telling readers the author
 * no longer publishes tip addresses at all. */
export function validateTipAddresses(addresses: unknown): string | null {
  if (!Array.isArray(addresses)) {
    return 'addresses must be a list'
  }
  if (addresses.length > MAX_ADDRESSES) {
    return `at most ${MAX_ADDRESSES} addresses per profile`
  }
  const perNetwork = new Map<string, number>()
  const seen = new Set<string>()
  for (const entry of addresses as Record<string, unknown>[]) {
    if (!entry || typeof entry !== 'object') return 'each address must be an object'
    const network = entry.network as string
    const address = entry.address as string
    if (!(SUPPORTED_NETWORKS as readonly string[]).includes(network)) {
      return `unsupported network: ${network}`
    }
    if (typeof address !== 'string' || !validateAddress(network, address)) {
      return `invalid ${network} address: ${address}`
    }
    if (seen.has(address)) return `duplicate address: ${address}`
    seen.add(address)
    const count = (perNetwork.get(network) ?? 0) + 1
    perNetwork.set(network, count)
    if (count > MAX_PER_NETWORK) return `at most ${MAX_PER_NETWORK} addresses per network`
    if (!validateLabel(entry.label as string | null | undefined)) {
      return `invalid label: ${entry.label}`
    }
    const extra = Object.keys(entry).filter((k) => !['network', 'address', 'label'].includes(k))
    if (extra.length > 0) return `unknown address fields: ${extra.sort().join(', ')}`
  }
  return null
}

// ---------------------------------------------------------------------------
// Profiles: canonical form, content ID, signing, verification
// ---------------------------------------------------------------------------

function normalizedAddress(entry: TipAddress): TipAddress {
  const out: TipAddress = { network: entry.network, address: entry.address }
  if (entry.label) out.label = entry.label
  return out
}

export function unsignedTipPayload(profile: {
  author: string
  addresses: TipAddress[]
  updated_at: number
}): Record<string, unknown> {
  return {
    version: TIP_VERSION,
    author: profile.author,
    addresses: profile.addresses.map(normalizedAddress),
    updated_at: profile.updated_at,
  }
}

export async function computeTid(payload: Record<string, unknown>): Promise<string> {
  return `${TID_PREFIX}${await sha256Hex(canonicalBytes(payload))}`
}

export async function createTipProfile(
  identity: Identity,
  addresses: TipAddress[],
  updatedAt?: number,
): Promise<TipProfile> {
  const cleaned: TipAddress[] = addresses.map((entry) => ({
    network: entry.network.trim(),
    address: entry.address.trim(),
    ...(entry.label?.trim() ? { label: entry.label.trim() } : {}),
  }))
  const error = validateTipAddresses(cleaned)
  if (error) throw new Error(error)
  const stamp = updatedAt ?? Math.floor(Date.now() / 1000)
  if (!isSaneTimestamp(stamp)) throw new Error('updated_at out of range')
  const base = { author: identity.publicKeyHex, addresses: cleaned, updated_at: stamp }
  const tid = await computeTid(unsignedTipPayload(base))
  const secretKey = fromHex(identity.secretKeyHex)
  const signature = nacl.sign.detached(new TextEncoder().encode(tid), secretKey)
  return { ...base, version: TIP_VERSION, tid, signature: toHex(signature) }
}

/** True for the empty profile that retracts all tip addresses. */
export function isTipRetraction(profile: TipProfile): boolean {
  return profile.addresses.length === 0
}

export async function verifyTipProfile(profile: TipProfile): Promise<boolean> {
  try {
    if (!profile || typeof profile !== 'object') return false
    if (
      !hasExactKeys(profile, [
        'version', 'author', 'addresses', 'updated_at', 'tid', 'signature',
      ])
    ) {
      return false
    }
    if (profile.version !== TIP_VERSION) return false
    if (!/^cs1-tip-[0-9a-f]{64}$/.test(profile.tid)) return false
    if (!isCanonicalAuthor(profile.author)) return false
    if (!isCanonicalSignature(profile.signature)) return false
    // Address entries carry exactly network/address/label, like the
    // Python library: an extra field is a different document (F9).
    if (!Array.isArray(profile.addresses)) return false
    for (const entry of profile.addresses) {
      if (!entry || typeof entry !== 'object') return false
      const keys = Object.keys(entry)
      if (
        !keys.includes('network') ||
        !keys.includes('address') ||
        keys.some((k) => !['network', 'address', 'label'].includes(k))
      ) {
        return false
      }
    }
    const addresses = profile.addresses.map(normalizedAddress)
    if (validateTipAddresses(addresses) !== null) return false
    if (!isSaneTimestamp(profile.updated_at)) return false
    const payload = unsignedTipPayload({
      author: profile.author,
      addresses,
      updated_at: profile.updated_at,
    })
    if ((await computeTid(payload)) !== profile.tid) return false
    return nacl.sign.detached.verify(
      new TextEncoder().encode(profile.tid),
      fromHex(profile.signature),
      fromHex(profile.author),
    )
  } catch {
    return false
  }
}
