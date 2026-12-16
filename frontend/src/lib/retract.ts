// Author-signed retract (tombstone), frozen into spec v1.
//
// This mirrors cypherstack/retract.py exactly — same canonical
// form, same content ID, same signature, same validation rules —
// so a tombstone means the same thing in the Python library and in
// the reader. An author may sign a retract statement naming exactly
// one of their own posts by CID — a plain post CID or, since
// 2026-12-16, an encrypted-envelope CID (cs1-enc-…). A node that
// verifies it stops serving that post or envelope and propagates
// the tombstone to peers, so the retract spreads like the content
// did; this reader does the same locally: a verified tombstone
// from the content's own author hides it and purges it from the
// offline cache.
//
// Honest limits (see docs/DELETION.md): a tombstone cannot erase
// copies already downloaded, archived, or held by nodes that refuse
// tombstones. It is a request the network honours by convention,
// not a proof of erasure. Whoever holds the author key can sign
// one — including a thief; the signature proves the *key* asked,
// not which human held it. There is no retract-everything message:
// each post is retracted explicitly, and each tombstone is
// auditable. The envelope form is a backward-compatible
// extension (same version 1, same RID/signature): an older node
// rejects an envelope tombstone as invalid and keeps serving the
// envelope. Tip-profile TIDs (cs1-tip-…) are never retract-able,
// and retracting an envelope does not unshare a key already sold
// or shared — ciphertext copies elsewhere stay decryptable by
// whoever holds the key.

import nacl from 'tweetnacl'

// NOTE: the ".js" suffix on the relative import is deliberate. The
// rest of the frontend uses extensionless imports, which Vite
// resolves — but the retract check (scripts/retract_check.py)
// compiles this module with tsc and runs it under plain Node ESM,
// where a relative import without an extension does not resolve.
// TypeScript maps "./crypto.js" back to crypto.ts, so the build is
// unaffected.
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

export const RETRACT_VERSION = 1
export const RID_PREFIX = 'cs1-ret-'

const POST_CID_RE = /^cs1-[0-9a-f]{64}$/
const ENCRYPTED_CID_RE = /^cs1-enc-[0-9a-f]{64}$/
const RID_RE = /^cs1-ret-[0-9a-f]{64}$/

export interface RetractStatement {
  version: number
  author: string // author public key, hex
  cid: string // the post or envelope CID being retracted
  created_at: number // Unix timestamp, seconds (asserted)
  rid: string
  signature: string
}

/** A plain post CID (cs1-<sha256>). Encrypted envelope CIDs
 *  (cs1-enc-…) and statement IDs deliberately do not match. */
export function isValidPostCid(value: unknown): boolean {
  return typeof value === 'string' && POST_CID_RE.test(value)
}

/** A CID a tombstone may name: a plain post CID or an encrypted
 *  envelope CID (cs1-enc-<sha256>). Tip-profile TIDs and
 *  statement IDs deliberately do not match. */
export function isValidRetractCid(value: unknown): boolean {
  return (
    typeof value === 'string' &&
    (POST_CID_RE.test(value) || ENCRYPTED_CID_RE.test(value))
  )
}

export function unsignedRetractPayload(
  statement: RetractStatement,
): Record<string, unknown> {
  return {
    version: statement.version,
    author: statement.author,
    cid: statement.cid,
    created_at: statement.created_at,
  }
}

export async function computeRetractRid(
  payload: Record<string, unknown>,
): Promise<string> {
  return `${RID_PREFIX}${await sha256Hex(canonicalBytes(payload))}`
}

/** Sign a tombstone for one of your own posts or envelopes.
 *  Nothing is sent
 *  anywhere — publish the statement to a node (POST /retract), and
 *  gossip carries it from there. Signing is not erasure: copies
 *  already downloaded or archived stay where they are. */
export async function createRetractStatement(
  identity: Identity,
  cid: string,
  createdAt?: number,
): Promise<RetractStatement> {
  if (!isValidRetractCid(cid)) {
    throw new Error(`not a post or envelope CID: ${cid}`)
  }
  const stamp = createdAt ?? Math.floor(Date.now() / 1000)
  if (!isSaneTimestamp(stamp)) {
    throw new Error('created_at is outside the sane window')
  }
  const unsigned = {
    version: RETRACT_VERSION,
    author: identity.publicKeyHex,
    cid,
    created_at: stamp,
  }
  const rid = await computeRetractRid(unsigned)
  const signature = nacl.sign.detached(
    new TextEncoder().encode(rid),
    fromHex(identity.secretKeyHex),
  )
  return { ...unsigned, rid, signature: toHex(signature) }
}

/** Full verification: strict exact fields, canonical form, hash
 *  matches RID, signature matches the author key, `created_at`
 *  inside the sane window. Returns false for any failure.
 *
 *  Note what this does NOT prove: that the signer authored the
 *  post the tombstone names. That is a separate check — see
 *  statementRetractsPost — because anyone can sign a tombstone
 *  naming someone else's CID, and only the post's own author key
 *  may retract it. */
export async function verifyRetractStatement(
  statement: RetractStatement,
): Promise<boolean> {
  try {
    if (!statement || typeof statement !== 'object') return false
    if (statement.version !== RETRACT_VERSION) return false
    // Strict form: exactly the fields of a tombstone. A statement
    // carrying anything extra is a different document and is
    // refused, not trimmed.
    if (
      !hasExactKeys(statement, [
        'version',
        'author',
        'cid',
        'created_at',
        'rid',
        'signature',
      ])
    ) {
      return false
    }
    if (!isCanonicalAuthor(statement.author)) return false
    if (!isValidRetractCid(statement.cid)) return false
    if (typeof statement.rid !== 'string' || !RID_RE.test(statement.rid)) {
      return false
    }
    if (!isCanonicalSignature(statement.signature)) return false
    if (!isSaneTimestamp(statement.created_at)) return false
    if ((await computeRetractRid(unsignedRetractPayload(statement))) !== statement.rid) {
      return false // content was altered after addressing
    }
    return nacl.sign.detached.verify(
      new TextEncoder().encode(statement.rid),
      fromHex(statement.signature),
      fromHex(statement.author),
    )
  } catch {
    return false
  }
}

/** Does this statement retract this post? The statement must
 *  verify, name the post's CID, and be signed by the post's own
 *  author key. A stranger's tombstone for your post is a valid
 *  signature over a statement nobody has to honour — it hides
 *  nothing here, exactly as a node refuses it for a held post. */
export async function statementRetractsPost(
  statement: RetractStatement,
  post: { cid: string; author: string },
): Promise<boolean> {
  if (!statement || typeof statement !== 'object') return false
  if (statement.cid !== post.cid || statement.author !== post.author) {
    return false
  }
  return verifyRetractStatement(statement)
}

/** Does this statement retract this encrypted envelope? The same
 *  rule as for a plain post: the statement must verify, name the
 *  envelope's CID, and be signed by the envelope's own author
 *  key. A stranger's tombstone hides no envelope here, exactly as
 *  a node refuses it for a held envelope. */
export async function statementRetractsEnvelope(
  statement: RetractStatement,
  envelope: { cid: string; author: string },
): Promise<boolean> {
  return statementRetractsPost(statement, envelope)
}
