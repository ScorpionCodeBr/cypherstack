// Key revocation and rotation.
//
// This mirrors cypherstack/revocation.py exactly — same canonical
// form, same content IDs, same signatures, same validation rules —
// so a revocation statement means the same thing in the Python
// library and in the reader. An author identity is an Ed25519 key; a
// stolen key used to mean permanent impersonation, with no signed
// way to say "that key is no longer me". Two statements close that
// hole as far as it can be closed without a central authority:
//
// - `commit` — a pre-commitment, published while the key is still
//   safe: the SHA-256 hash of a successor public key the author has
//   already generated and stored offline. It reveals nothing about
//   the successor key itself.
// - `revoke` — the key is retired, optionally naming a successor
//   public key (rotation). A revoke naming a successor that matches
//   an earlier `commit` from the same author is a committed rotation
//   (strong: the successor was chosen before anything went wrong).
//   A revoke with no matching earlier commitment is recorded but
//   labelled uncommitted.
//
// What verification proves — and what it does not: the signature
// proves the *key* signed the statement. It does NOT prove theft,
// and it does not prove the author rather than a thief holding the
// key signed it. That is exactly why pre-commitment exists, and why
// readers must verify an uncommitted successor out-of-band before
// trusting it. Revocation is not a takedown: posts from a revoked
// key are neither refused nor deleted, here or anywhere.

import nacl from 'tweetnacl'

// NOTE: the ".js" suffix on the relative import is deliberate. The
// rest of the frontend uses extensionless imports, which Vite
// resolves — but the revocation check (scripts/revocation_check.py)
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

export const REVOCATION_VERSION = 1
export const RID_PREFIX = 'cs1-rev-'

export const REVOCATION_KINDS = ['commit', 'revoke'] as const
export type RevocationKind = (typeof REVOCATION_KINDS)[number]

// Sequence numbers are per author, monotonic, and start at 1. The
// Python library accepts seq up to 2^63 - 1; a JavaScript number
// cannot represent integers above 2^53 - 1 exactly, and JSON.parse
// has already rounded such a value before this code sees it. So
// this mirror rejects any seq that is not a safe integer instead of
// verifying a rounded number the author never signed. That is not
// a practical limit on rotations — no author rotates 9 quadrillion
// times — but it is a real divergence: a statement with a seq above
// Number.MAX_SAFE_INTEGER verifies in Python and is refused here.
export const MAX_SEQ = Number.MAX_SAFE_INTEGER

export interface CommitStatement {
  version: number
  author: string // author public key, hex
  kind: 'commit'
  seq: number // per-author monotonic sequence
  created_at: number // Unix timestamp, seconds (asserted)
  successor_commit: string // sha256 of the successor's raw key bytes, hex
  rid: string
  signature: string
}

export interface RevokeStatement {
  version: number
  author: string // author public key, hex
  kind: 'revoke'
  seq: number // per-author monotonic sequence
  created_at: number // Unix timestamp, seconds (asserted)
  successor: string | null // successor public key, hex, or null (retired)
  rid: string
  signature: string
}

export type RevocationStatement = CommitStatement | RevokeStatement

export type KeyState = 'active' | 'committed' | 'rotated' | 'revoked'

// Resolved status for one author key, mirroring
// cypherstack.revocation.KeyStatus.to_dict field for field.
// `committed` is true only for a rotation whose successor matches
// an earlier (lower-seq) commit statement from the same author.
export interface KeyStatus {
  author: string
  state: KeyState
  successor: string | null
  committed: boolean
  seq: number | null // seq of the deciding statement
  successor_commit: string | null // published pre-commitment hash
}

export function revocationUrl(baseUrl: string, authorPubkeyHex: string): string {
  return `${baseUrl.replace(/\/$/, '')}/author/${authorPubkeyHex}/revocation`
}

// ---------------------------------------------------------------------------
// Successor keys: commitment hash and author-side input cleaning
// ---------------------------------------------------------------------------

/** The pre-commitment hash for a successor key: SHA-256 of the
 *  successor's raw 32 public-key bytes (not of the hex string), as
 *  lowercase hex. Throws unless the key is in canonical form. */
export async function successorCommitment(successorPubkeyHex: string): Promise<string> {
  if (!isCanonicalAuthor(successorPubkeyHex)) {
    throw new Error(
      'successor must be a 32-byte Ed25519 public key, 64 lowercase hex chars',
    )
  }
  return sha256Hex(fromHex(successorPubkeyHex))
}

/** Author-side successor input cleaning, like the Python library:
 *  whitespace removed, lowercased, then required to be canonical.
 *  Creation only — a statement rebuilt from the network is verified
 *  verbatim, canonical form only. The successor must differ from
 *  the author key: rotating to yourself revokes nothing. */
function normalizeSuccessor(successorHex: string, authorHex: string): string {
  if (typeof successorHex !== 'string') {
    throw new Error('successor must be a 32-byte Ed25519 public key, 64 hex chars')
  }
  const cleaned = successorHex.replace(/\s+/g, '').toLowerCase()
  if (!isCanonicalAuthor(cleaned)) {
    throw new Error('successor must be a 32-byte Ed25519 public key, 64 hex chars')
  }
  if (cleaned === authorHex) {
    throw new Error('successor must differ from the author key')
  }
  return cleaned
}

function checkSeq(seq: number): number {
  if (!Number.isSafeInteger(seq) || seq < 1 || seq > MAX_SEQ) {
    throw new Error(`seq must be an integer in [1, ${MAX_SEQ}]`)
  }
  return seq
}

function checkStamp(createdAt: number | undefined): number {
  const stamp = createdAt ?? Math.floor(Date.now() / 1000)
  if (!isSaneTimestamp(stamp)) {
    // A far-future created_at would pin this statement the same way
    // a far-future tip profile pinned payment addresses (F7).
    throw new Error('created_at is outside the sane window')
  }
  return stamp
}

// ---------------------------------------------------------------------------
// Statements: canonical form, content ID, signing, verification
// ---------------------------------------------------------------------------

export function unsignedRevocationPayload(
  statement: CommitStatement | RevokeStatement,
): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    version: statement.version,
    author: statement.author,
    kind: statement.kind,
    seq: statement.seq,
    created_at: statement.created_at,
  }
  if (statement.kind === 'commit') {
    payload.successor_commit = statement.successor_commit
  } else {
    payload.successor = statement.successor
  }
  return payload
}

export async function computeRid(payload: Record<string, unknown>): Promise<string> {
  return `${RID_PREFIX}${await sha256Hex(canonicalBytes(payload))}`
}

async function signStatement<T extends RevocationStatement>(
  identity: Identity,
  unsigned: Omit<T, 'rid' | 'signature'>,
): Promise<T> {
  const rid = await computeRid(unsignedRevocationPayload(unsigned as T))
  const secretKey = fromHex(identity.secretKeyHex)
  const signature = nacl.sign.detached(new TextEncoder().encode(rid), secretKey)
  return { ...unsigned, rid, signature: toHex(signature) } as T
}

/** Pre-commit to a successor key while the current key is safe.
 *  `successorPubkeyHex` is the successor's public key hex; only its
 *  SHA-256 hash is published. Generate the successor offline, back
 *  it up, publish this, and a later rotation to that successor is a
 *  committed rotation. Nothing is sent anywhere — publish the
 *  statement to a node. */
export async function createCommitStatement(
  identity: Identity,
  successorPubkeyHex: string,
  seq: number,
  createdAt?: number,
): Promise<CommitStatement> {
  const successor = normalizeSuccessor(successorPubkeyHex, identity.publicKeyHex)
  return signStatement<CommitStatement>(identity, {
    version: REVOCATION_VERSION,
    author: identity.publicKeyHex,
    kind: 'commit',
    seq: checkSeq(seq),
    created_at: checkStamp(createdAt),
    successor_commit: await successorCommitment(successor),
  })
}

/** Revoke the current key, optionally rotating to a successor. With
 *  `successorPubkeyHex` this is a rotation; without one the key is
 *  simply retired. The rotation is committed only if an earlier
 *  commit statement from this author names the same successor's
 *  hash; otherwise it is recorded as uncommitted — a thief holding
 *  the key could have signed it. Nothing is sent anywhere — publish
 *  the statement to a node. */
export async function createRevokeStatement(
  identity: Identity,
  successorPubkeyHex: string | null = null,
  seq = 1,
  createdAt?: number,
): Promise<RevokeStatement> {
  const successor =
    successorPubkeyHex === null
      ? null
      : normalizeSuccessor(successorPubkeyHex, identity.publicKeyHex)
  return signStatement<RevokeStatement>(identity, {
    version: REVOCATION_VERSION,
    author: identity.publicKeyHex,
    kind: 'revoke',
    seq: checkSeq(seq),
    created_at: checkStamp(createdAt),
    successor,
  })
}

/** Full verification: strict exact fields for the kind, canonical
 *  form, hash matches RID, signature matches the author key,
 *  `created_at` inside the sane window. Returns false for any
 *  failure. The time bound is load-bearing (F7/F8): a statement
 *  dated far in the future — from a stolen key, say — is refused
 *  for now; gossip will offer it again and it verifies once real
 *  time catches up.
 *
 *  Note what this does NOT prove: that the key was stolen, or that
 *  the person signing is the author rather than a thief holding
 *  the key (see the header). */
export async function verifyRevocationStatement(
  statement: RevocationStatement,
): Promise<boolean> {
  try {
    if (!statement || typeof statement !== 'object') return false
    if (statement.version !== REVOCATION_VERSION) return false
    if (statement.kind !== 'commit' && statement.kind !== 'revoke') return false
    // Strict form (F9): exactly the fields for its kind. A commit
    // carrying a successor, or a revoke carrying a successor_commit,
    // is a different document and is refused, not trimmed.
    const fields =
      statement.kind === 'commit'
        ? ['version', 'author', 'kind', 'seq', 'created_at', 'successor_commit', 'rid', 'signature']
        : ['version', 'author', 'kind', 'seq', 'created_at', 'successor', 'rid', 'signature']
    if (!hasExactKeys(statement, fields)) return false
    if (!/^cs1-rev-[0-9a-f]{64}$/.test(statement.rid)) return false
    if (!isCanonicalAuthor(statement.author)) return false
    if (!isCanonicalSignature(statement.signature)) return false
    if (!Number.isSafeInteger(statement.seq) || statement.seq < 1 || statement.seq > MAX_SEQ) {
      return false
    }
    if (!isSaneTimestamp(statement.created_at)) return false
    if (statement.kind === 'commit') {
      if (!/^[0-9a-f]{64}$/.test(statement.successor_commit)) return false
      // Committing to your own key is not a successor.
      if (statement.successor_commit === (await successorCommitment(statement.author))) {
        return false
      }
    } else if (statement.successor !== null) {
      if (!isCanonicalAuthor(statement.successor)) return false
      if (statement.successor === statement.author) return false
    }
    if ((await computeRid(unsignedRevocationPayload(statement))) !== statement.rid) {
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

// ---------------------------------------------------------------------------
// Resolution: statements -> key status
// ---------------------------------------------------------------------------

/** Resolve an author's status from their statements, mirroring
 *  cypherstack.revocation.resolve_status. Only statements that
 *  verify (and, when `author` is given, belong to that author)
 *  count — a node's own resolved status is never trusted here; the
 *  statements are re-verified in this browser. The newest commit
 *  and the newest revoke (highest `seq` each; ties break
 *  deterministically by RID) decide:
 *
 *  - a revoke is terminal — a later commit never un-revokes a key;
 *  - a rotation is committed only when the newest commit has a
 *    lower seq than the revoke and its hash matches the successor;
 *    a commit published after the revoke proves nothing about who
 *    chose the successor;
 *  - with no revoke, a commit means "committed" (pre-commitment
 *    published, key still active); with neither, "active".
 *
 *  Note the node keeps at most the newest statement of each kind
 *  per author, so a rotation to a successor whose commitment was
 *  itself superseded by a newer commitment resolves as
 *  uncommitted — conservative by design. */
export async function resolveKeyStatus(
  statements: readonly RevocationStatement[],
  author?: string,
): Promise<KeyStatus> {
  const verified: RevocationStatement[] = []
  for (const statement of statements) {
    if (!statement || typeof statement !== 'object') continue
    if (author !== undefined && statement.author !== author) continue
    if (await verifyRevocationStatement(statement)) verified.push(statement)
  }
  let resolvedAuthor = author
  let own = verified
  if (resolvedAuthor === undefined) {
    resolvedAuthor = verified[0]?.author ?? ''
    own = verified.filter((s) => s.author === resolvedAuthor)
  }
  const newest = <T extends RevocationStatement>(kind: RevocationKind): T | null => {
    let best: T | null = null
    for (const statement of own) {
      if (statement.kind !== kind) continue
      if (
        best === null ||
        statement.seq > best.seq ||
        (statement.seq === best.seq && statement.rid > best.rid)
      ) {
        best = statement as T
      }
    }
    return best
  }
  const commit = newest<CommitStatement>('commit')
  const revoke = newest<RevokeStatement>('revoke')
  if (revoke !== null) {
    const committed = Boolean(
      revoke.successor !== null &&
        commit !== null &&
        commit.seq < revoke.seq &&
        commit.successor_commit === (await successorCommitment(revoke.successor)),
    )
    return {
      author: resolvedAuthor,
      state: revoke.successor ? 'rotated' : 'revoked',
      successor: revoke.successor,
      committed,
      seq: revoke.seq,
      successor_commit: commit?.successor_commit ?? null,
    }
  }
  if (commit !== null) {
    return {
      author: resolvedAuthor,
      state: 'committed',
      successor: null,
      committed: false,
      seq: commit.seq,
      successor_commit: commit.successor_commit,
    }
  }
  return {
    author: resolvedAuthor,
    state: 'active',
    successor: null,
    committed: false,
    seq: null,
    successor_commit: null,
  }
}
