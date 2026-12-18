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

// A post prepared once per search: tokens and folded text are
// derived lazily and reused across clauses, never re-derived per
// clause. The old per-clause version also re-scanned the whole body
// token list once per distinct matched term, so one valid stuffed
// post (20,000 invented "meshNNNNN" tokens) froze the reader for
// tens of seconds on an honest "mesh*" — quadratic in a body any
// author may publish.
interface PreparedPost {
  post: Post
  tokens: { tags: string[]; title: string[]; body: string[] } | null
  folded: { title: string; tags: string[]; body: string } | null
}

function preparedTokens(prep: PreparedPost) {
  prep.tokens ??= {
    tags: prep.post.tags.flatMap((t) => tokenize(t)),
    title: tokenize(prep.post.title),
    body: tokenize(prep.post.body),
  }
  return prep.tokens
}

function preparedFolded(prep: PreparedPost) {
  prep.folded ??= {
    title: fold(prep.post.title),
    tags: prep.post.tags.map((t) => fold(t)),
    body: fold(prep.post.body),
  }
  return prep.folded
}

function clauseMatches(prep: PreparedPost, clause: Clause): number {
  if (clause.kind === 'phrase') {
    const folded = preparedFolded(prep)
    let score = 0
    if (folded.title.includes(clause.phrase)) score += PHRASE_TITLE_WEIGHT
    // Per tag, never across two tags joined by a space the author
    // never wrote.
    if (folded.tags.some((t) => t.includes(clause.phrase))) {
      score += PHRASE_TAG_WEIGHT
    }
    if (folded.body.includes(clause.phrase)) score += PHRASE_BODY_WEIGHT
    return score
  }
  const tokens = preparedTokens(prep)
  const hits = (tok: string) =>
    clause.prefix ? tok.startsWith(clause.term) : tok === clause.term
  // One fixed weight per field hit (docs/SEARCH.md), however many
  // distinct terms a prefix matched there — mirroring search.py.
  // Scoring per distinct term let a stuffed post score 20,000 on
  // "mesh*" against an honest guide's 8. Extra matched body
  // occurrences add the same capped bonus an exact term gets.
  let score = 0
  if (tokens.tags.some(hits)) score += TAG_WEIGHT
  if (tokens.title.some(hits)) score += TITLE_WEIGHT
  let occurrences = 0
  for (const tok of tokens.body) if (hits(tok)) occurrences++
  if (occurrences > 0) {
    score += BODY_WEIGHT + Math.min(occurrences - 1, MAX_BODY_BONUS)
  }
  return score
}

/** Distinct clauses with their repetition counts: a repeated
 *  clause still scores per repetition, but is evaluated once. */
function distinctClauses(
  clauses: Clause[],
): Array<{ clause: Clause; count: number }> {
  const byKey = new Map<string, { clause: Clause; count: number }>()
  for (const clause of clauses) {
    const key =
      clause.kind === 'phrase'
        ? `p:${clause.phrase}`
        : `t:${clause.prefix ? '*' : ''}${clause.term}`
    const entry = byKey.get(key)
    if (entry) entry.count++
    else byKey.set(key, { clause, count: 1 })
  }
  return [...byKey.values()]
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
  const distinct = distinctClauses(clauses)
  for (const post of posts) {
    const prep: PreparedPost = { post, tokens: null, folded: null }
    let score = 0
    let matched = true
    for (const { clause, count } of distinct) {
      const hit = clauseMatches(prep, clause)
      if (hit === 0) {
        matched = false
        break
      }
      score += hit * count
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
    if (post.tags.some((t) => fold(t).includes(clause.phrase))) {
      score += PHRASE_TAG_WEIGHT
    }
    return score
  }
  // One fixed weight per field hit, as plain search: a teaser
  // stuffed with invented prefix words ranks as the same teaser
  // with the word once would.
  const hits = (tok: string) =>
    clause.prefix ? tok.startsWith(clause.term) : tok === clause.term
  let score = 0
  if (post.tags.flatMap((t) => tokenize(t)).some(hits)) score += TAG_WEIGHT
  if (tokenize(post.title).some(hits)) score += TITLE_WEIGHT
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
