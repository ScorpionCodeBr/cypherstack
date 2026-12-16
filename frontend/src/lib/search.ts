// Full-text search over the posts held locally in this browser.
//
// This mirrors cypherstack/search.py exactly — same tokenization, same
// weights, same AND semantics — so a search means the same thing in the
// Python library and in the reader. There is no search server: the index
// is built here, over the posts this browser already fetched from a
// volunteer node, and it never leaves the device.
//
// Matching is case-insensitive and accent-insensitive ("cafe" finds
// "café"). Terms combine with AND. A query may also carry quoted phrases
// ("exact phrase") and prefix terms ("mesh*" matches "mesh", "meshes").
//
// Score ties break newest first by effective time —
// min(created_at, firstSeen) when the caller passes the reader's
// local first-seen record (lib/timekeeping.ts) — so a future-dated
// post cannot win a search tie over posts received earlier, exactly
// as it cannot pin the feed. Without a record the author-asserted
// claim breaks ties, the pre-policy behaviour.

import type { Post } from './crypto'
import type { EncryptedPost } from './encrypted'

// Field weights: what one clause is worth when it hits in a field.
// Keep in sync with cypherstack/search.py.
export const TAG_WEIGHT = 4
export const TITLE_WEIGHT = 3
export const BODY_WEIGHT = 1
export const PHRASE_TITLE_WEIGHT = 6
export const PHRASE_BODY_WEIGHT = 3
export const PHRASE_TAG_WEIGHT = 4
export const MAX_BODY_BONUS = 2

export function fold(text: string): string {
  return text
    .normalize('NFKD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
}

export function tokenize(text: string): string[] {
  return fold(text)
    .split(/[^\p{L}\p{N}_]+/u)
    .filter((tok) => tok.length > 1)
}

type TermClause = { kind: 'term'; term: string; prefix: boolean }
type PhraseClause = { kind: 'phrase'; phrase: string }
type Clause = TermClause | PhraseClause

export function parseQuery(query: string): Clause[] {
  const clauses: Clause[] = []
  const phrases: string[] = []
  const withoutPhrases = query.replace(/"([^"]+)"/g, (_m, p: string) => {
    phrases.push(p)
    return ' '
  })
  for (const phrase of phrases) {
    const folded = fold(phrase).trim()
    if (folded) clauses.push({ kind: 'phrase', phrase: folded })
  }
  // Prefix terms are detected on the raw words, before tokenizing:
  // tokenize() strips the "*", so "mesh*" would otherwise lose it.
  for (const raw of withoutPhrases.split(/\s+/)) {
    if (!raw) continue
    if (raw.endsWith('*')) {
      const stems = tokenize(raw.slice(0, -1))
      if (stems.length === 1) {
        clauses.push({ kind: 'term', term: stems[0], prefix: true })
      }
      continue
    }
    for (const tok of tokenize(raw)) {
      clauses.push({ kind: 'term', term: tok, prefix: false })
    }
  }
  return clauses
}

export interface SearchResult {
  post: Post
  score: number
}

/** Reader-observed receipt time (Unix seconds) per CID — the
 *  FirstSeenRecord of lib/timekeeping.ts, spelled structurally so
 *  this module stays dependency-free for its Node harness. */
export type FirstSeenMap = Record<string, number>

/** Effective time for breaking score ties: the author's claim,
 *  capped at first sighting. No record, a missing CID, or a
 *  malformed stamp falls back to the claim. Mirrors
 *  effectiveTime in lib/timekeeping.ts (kept inline, like
 *  lib/offline.ts, so the harness compiles this file alone) and
 *  _tie_break_time in cypherstack/search.py. */
function tieBreakTime(
  post: { cid: string; created_at: number },
  firstSeen?: FirstSeenMap,
): number {
  const seen = firstSeen?.[post.cid]
  return typeof seen === 'number' && Number.isSafeInteger(seen) && seen > 0
    ? Math.min(post.created_at, seen)
    : post.created_at
}

function clauseMatches(post: Post, clause: Clause): number {
  if (clause.kind === 'phrase') {
    let score = 0
    if (fold(post.title).includes(clause.phrase)) score += PHRASE_TITLE_WEIGHT
    if (post.tags.map((t) => fold(t)).join(' ').includes(clause.phrase)) {
      score += PHRASE_TAG_WEIGHT
    }
    if (fold(post.body).includes(clause.phrase)) score += PHRASE_BODY_WEIGHT
    return score
  }
  let score = 0
  // Score per distinct term matched, mirroring search.py: a prefix that
  // matches several words ("mesh*" → "mesh", "meshes") scores once per word.
  const matchedTerms = (tokens: string[]): string[] => {
    const distinct = [...new Set(tokens)]
    return distinct.filter((t) =>
      clause.prefix ? t.startsWith(clause.term) : t === clause.term,
    )
  }
  const tagTokens = post.tags.flatMap((t) => tokenize(t))
  score += matchedTerms(tagTokens).length * TAG_WEIGHT
  const titleTokens = tokenize(post.title)
  score += matchedTerms(titleTokens).length * TITLE_WEIGHT
  const bodyTokens = tokenize(post.body)
  for (const term of matchedTerms(bodyTokens)) {
    const count = bodyTokens.filter((t) => t === term).length
    score += BODY_WEIGHT + Math.min(count - 1, MAX_BODY_BONUS)
  }
  return score
}

/** Search posts held locally, best match first. Empty query → []. */
export function searchPosts(
  posts: Post[],
  query: string,
  limit?: number,
  firstSeen?: FirstSeenMap,
): SearchResult[] {
  const clauses = parseQuery(query)
  if (clauses.length === 0) return []
  const results: SearchResult[] = []
  for (const post of posts) {
    let score = 0
    let matched = true
    for (const clause of clauses) {
      const hit = clauseMatches(post, clause)
      if (hit === 0) {
        matched = false
        break
      }
      score += hit
    }
    if (matched) results.push({ post, score })
  }
  results.sort(
    (a, b) =>
      b.score - a.score ||
      tieBreakTime(b.post, firstSeen) - tieBreakTime(a.post, firstSeen) ||
      (a.post.cid < b.post.cid ? -1 : a.post.cid > b.post.cid ? 1 : 0),
  )
  return limit === undefined ? results : results.slice(0, limit)
}

// ---------------------------------------------------------------------------
// Encrypted envelopes: title and tags only, never the ciphertext
// ---------------------------------------------------------------------------

export interface EncryptedSearchResult {
  post: EncryptedPost
  score: number
}

function envelopeClauseMatches(post: EncryptedPost, clause: Clause): number {
  // Only the plaintext teaser fields are read — the ciphertext is
  // never searched, folded, or tokenized. Same title/tag weights as
  // plain posts, mirroring search_encrypted_posts in search.py.
  if (clause.kind === 'phrase') {
    let score = 0
    if (fold(post.title).includes(clause.phrase)) score += PHRASE_TITLE_WEIGHT
    if (post.tags.map((t) => fold(t)).join(' ').includes(clause.phrase)) {
      score += PHRASE_TAG_WEIGHT
    }
    return score
  }
  let score = 0
  const matchedTerms = (tokens: string[]): string[] => {
    const distinct = [...new Set(tokens)]
    return distinct.filter((t) =>
      clause.prefix ? t.startsWith(clause.term) : t === clause.term,
    )
  }
  score += matchedTerms(post.tags.flatMap((t) => tokenize(t))).length * TAG_WEIGHT
  score += matchedTerms(tokenize(post.title)).length * TITLE_WEIGHT
  return score
}

/**
 * Search encrypted envelopes by plaintext title/tags, best match
 * first. Same query language and ranking as searchPosts; the
 * ciphertext is never searched. Empty query → [].
 */
export function searchEncryptedPosts(
  posts: EncryptedPost[],
  query: string,
  limit?: number,
  firstSeen?: FirstSeenMap,
): EncryptedSearchResult[] {
  const clauses = parseQuery(query)
  if (clauses.length === 0) return []
  const results: EncryptedSearchResult[] = []
  for (const post of posts) {
    let score = 0
    let matched = true
    for (const clause of clauses) {
      const hit = envelopeClauseMatches(post, clause)
      if (hit === 0) {
        matched = false
        break
      }
      score += hit
    }
    if (matched) results.push({ post, score })
  }
  results.sort(
    (a, b) =>
      b.score - a.score ||
      tieBreakTime(b.post, firstSeen) - tieBreakTime(a.post, firstSeen) ||
      (a.post.cid < b.post.cid ? -1 : a.post.cid > b.post.cid ? 1 : 0),
  )
  return limit === undefined ? results : results.slice(0, limit)
}
