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
 */

import { verifyPost, type Identity, type Post } from './crypto.js'
import { verifyEncryptedPost, type EncryptedPost } from './encrypted.js'

export const ARCHIVE_FORMAT = 'cypherstack-obra'
export const MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
const MAX_ARCHIVE_ENTRIES = 5000

export interface WorkArchive {
  format: typeof ARCHIVE_FORMAT
  version: 1
  exported_at: string
  author: string
  pseudonym: string
  posts: Post[]
  encrypted_posts: EncryptedPost[]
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
    posts: posts.filter((p) => p.author === identity.publicKeyHex),
    encrypted_posts: encryptedPosts.filter(
      (p) => p.author === identity.publicKeyHex,
    ),
  }
}

export interface ImportedWork {
  posts: Post[]
  encryptedPosts: EncryptedPost[]
  /** Entries refused: bad signature, tampered, or not documents. */
  refused: number
}

/** Parse and verify an archive file's text. Throws only when the
 *  file is not a CypherStack archive at all; individual bad
 *  entries are refused and counted. Authorship is whatever the
 *  signatures prove — the file's own claims are never trusted. */
export async function parseArchive(text: string): Promise<ImportedWork> {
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
  const rawPosts = Array.isArray(a.posts) ? a.posts.slice(0, MAX_ARCHIVE_ENTRIES) : []
  const rawLocked = Array.isArray(a.encrypted_posts)
    ? a.encrypted_posts.slice(0, MAX_ARCHIVE_ENTRIES)
    : []
  let refused =
    (Array.isArray(a.posts) ? a.posts.length - rawPosts.length : 0) +
    (Array.isArray(a.encrypted_posts)
      ? a.encrypted_posts.length - rawLocked.length
      : 0)
  const posts: Post[] = []
  const seen = new Set<string>()
  for (const entry of rawPosts) {
    const post = entry as Post
    if (post && typeof post.cid === 'string' && !seen.has(post.cid) && (await verifyPost(post))) {
      seen.add(post.cid)
      posts.push(post)
    } else refused += 1
  }
  const encryptedPosts: EncryptedPost[] = []
  for (const entry of rawLocked) {
    const post = entry as EncryptedPost
    if (post && typeof post.cid === 'string' && !seen.has(post.cid) && (await verifyEncryptedPost(post))) {
      seen.add(post.cid)
      encryptedPosts.push(post)
    } else refused += 1
  }
  return { posts, encryptedPosts, refused }
}
