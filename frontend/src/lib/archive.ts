/**
 * Your work, in one file you own.
 *
 * The recovery key brings back the pseudonym, never the texts —
 * so the texts need a door of their own. Export writes the signed
 * documents themselves (open posts and locked envelopes, exactly
 * as nodes hold them) into one JSON file; import re-verifies every
 * signature here before anything is kept, so a tampered or forged
 * entry is refused and counted, never shown. No private key, no
 * decryption key and no draft ever enters the file: losing the
 * file loses nothing secret, and anyone may carry a copy — that
 * is the point of signed texts.
 *
 * A backup that cannot be restored is worse than none, because
 * the loss is discovered at the worst moment: export used to be
 * unbounded while import refuses files over MAX_ARCHIVE_BYTES and
 * stops verifying after MAX_ARCHIVE_ENTRIES entries per list, so
 * a large body of work exported into a file its own program
 * refused (or silently truncated). `buildArchiveParts` therefore
 * packs the work into as many parts as it takes, each one inside
 * both import limits, and duplicates never inflate a part.
 *
 * Honest limits: the entry budget bounds verification *attempts*
 * on plausibly-shaped entries, so junk and duplicates of accepted
 * texts no longer push genuine texts out of a file — but a file
 * deliberately stuffed with thousands of well-formed forgeries
 * ahead of the genuine texts can still exhaust the budget (whoever
 * can rewrite the file could simply delete the texts), and
 * verifying thousands of genuine signatures in pure JavaScript
 * takes a while. Signatures prove authorship, not welcome: a
 * stranger's genuinely signed texts import like anyone's, so the
 * interface, not this module, must mind what a large import does
 * to the bounded offline cache.
 */

import { verifyPost, type Identity, type Post } from './crypto.js'
import { verifyEncryptedPost, type EncryptedPost } from './encrypted.js'

export const ARCHIVE_FORMAT = 'cypherstack-obra'
export const MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
export const MAX_ARCHIVE_ENTRIES = 5000

/** The shapes verification could ever accept. Entries outside
 *  them are refused without spending the verification budget. */
const POST_CID = /^cs1-[0-9a-f]{64}$/
const ENCRYPTED_CID = /^cs1-enc-[0-9a-f]{64}$/

export interface WorkArchive {
  format: typeof ARCHIVE_FORMAT
  version: 1
  exported_at: string
  author: string
  pseudonym: string
  posts: Post[]
  encrypted_posts: EncryptedPost[]
}

function ownUnique<T extends { author: string; cid: string }>(
  entries: T[],
  author: string,
): T[] {
  const seen = new Set<string>()
  return entries.filter((entry) => {
    if (entry.author !== author || seen.has(entry.cid)) return false
    seen.add(entry.cid)
    return true
  })
}

export function buildArchive(
  identity: Identity,
  posts: Post[],
  encryptedPosts: EncryptedPost[],
): WorkArchive {
  return {
    format: ARCHIVE_FORMAT,
    version: 1,
    exported_at: new Date().toISOString(),
    author: identity.publicKeyHex,
    pseudonym: identity.pseudonym,
    posts: ownUnique(posts, identity.publicKeyHex),
    encrypted_posts: ownUnique(encryptedPosts, identity.publicKeyHex),
  }
}

/** The one serialization the size limit is measured against:
 *  compact, so indentation never decides whether a backup fits. */
export function serializeArchive(archive: WorkArchive): string {
  return JSON.stringify(archive)
}

function utf8Bytes(text: string): number {
  return new TextEncoder().encode(text).length
}

/**
 * The work packed into parts that import will actually accept:
 * every part serializes (via `serializeArchive`) to at most
 * MAX_ARCHIVE_BYTES and holds at most MAX_ARCHIVE_ENTRIES entries
 * per list, order preserved, nothing dropped or repeated. One
 * part for any ordinary body of work; an empty body of work is
 * one empty part, so callers keep their own "nothing to export"
 * check. A single protocol entry (at most a 256 KiB body or a
 * 1 MiB envelope) always fits a part of its own.
 */
export function buildArchiveParts(
  identity: Identity,
  posts: Post[],
  encryptedPosts: EncryptedPost[],
): WorkArchive[] {
  const whole = buildArchive(identity, posts, encryptedPosts)
  const remainingPosts = [...whole.posts]
  const remainingLocked = [...whole.encrypted_posts]
  const parts: WorkArchive[] = []
  do {
    const part: WorkArchive = { ...whole, posts: [], encrypted_posts: [] }
    // Compact JSON is additive: the empty part plus each entry's
    // own serialization and one comma is the exact final size.
    let bytes = utf8Bytes(serializeArchive(part))
    const fill = <T,>(queue: T[], into: T[]) => {
      while (queue.length > 0 && into.length < MAX_ARCHIVE_ENTRIES) {
        const cost = utf8Bytes(JSON.stringify(queue[0])) + 1
        if (bytes + cost > MAX_ARCHIVE_BYTES) break
        bytes += cost
        into.push(queue.shift() as T)
      }
    }
    fill(remainingPosts, part.posts)
    fill(remainingLocked, part.encrypted_posts)
    if (part.posts.length + part.encrypted_posts.length === 0) {
      // Nothing fit: either nothing is left, or one entry larger
      // than the whole limit (outside the protocol). Give such an
      // entry a part of its own rather than looping or dropping
      // it silently — import will refuse that part, not the rest.
      const post = remainingPosts.shift()
      const locked = post ? undefined : remainingLocked.shift()
      if (post) part.posts.push(post)
      if (locked) part.encrypted_posts.push(locked)
    }
    parts.push(part)
  } while (remainingPosts.length > 0 || remainingLocked.length > 0)
  return parts
}

export interface ImportedWork {
  posts: Post[]
  encryptedPosts: EncryptedPost[]
  /** Entries refused: bad signature, tampered, or not documents.
   *  A duplicate of an accepted text is not refused — it checked
   *  out the first time, and saying otherwise would be a lie. */
  refused: number
}

/** Parse and verify an archive file's text. Throws only when the
 *  file is not a CypherStack archive at all (over the byte limit,
 *  wrong format, or entry lists that are not lists — a corrupt
 *  shape must not read as "zero texts, nothing refused");
 *  individual bad entries are refused and counted. Authorship is
 *  whatever the signatures prove — the file's own claims are
 *  never trusted. */
export async function parseArchive(text: string): Promise<ImportedWork> {
  // The byte limit is this module's contract, not only the file
  // picker's. UTF-8 spends at most 3 bytes per UTF-16 unit, so a
  // short text needs no measuring pass.
  if (
    text.length > MAX_ARCHIVE_BYTES ||
    (text.length > MAX_ARCHIVE_BYTES / 3 && utf8Bytes(text) > MAX_ARCHIVE_BYTES)
  ) {
    throw new Error('too large')
  }
  let data: unknown
  try {
    data = JSON.parse(text)
  } catch {
    throw new Error('not json')
  }
  if (typeof data !== 'object' || data === null) throw new Error('not an archive')
  const a = data as Record<string, unknown>
  if (a.format !== ARCHIVE_FORMAT || a.version !== 1) {
    throw new Error('not an archive')
  }
  if (!Array.isArray(a.posts) || !Array.isArray(a.encrypted_posts)) {
    throw new Error('not an archive')
  }
  const seen = new Set<string>()
  let refused = 0
  // The budget counts verification attempts on plausibly-shaped,
  // not-yet-accepted entries — the expensive work it exists to
  // bound. Slicing the raw list first let 5,000 junk values or
  // duplicates in front of the genuine texts refuse the genuine
  // texts too, in a file holding almost nothing real.
  async function accept<T extends { cid: string }>(
    entries: unknown[],
    cidShape: RegExp,
    verify: (entry: T) => Promise<boolean>,
  ): Promise<T[]> {
    const kept: T[] = []
    let attempts = 0
    for (const entry of entries) {
      const cid = (entry as T | null)?.cid
      if (typeof cid !== 'string' || !cidShape.test(cid)) {
        refused += 1
      } else if (seen.has(cid)) {
        // Already accepted under this CID: a duplicate, not a forgery.
      } else if (attempts >= MAX_ARCHIVE_ENTRIES) {
        refused += 1
      } else {
        attempts += 1
        if (await verify(entry as T)) {
          seen.add(cid)
          kept.push(entry as T)
        } else refused += 1
      }
    }
    return kept
  }
  const posts = await accept<Post>(a.posts, POST_CID, verifyPost)
  const encryptedPosts = await accept<EncryptedPost>(
    a.encrypted_posts,
    ENCRYPTED_CID,
    verifyEncryptedPost,
  )
  return { posts, encryptedPosts, refused }
}
