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
// A query is something a person types into a search box. These caps
// are far above that and exist so a pasted megabyte cannot make
// parsing — or 250,000 quoted phrases — the expensive part of a
// search. A query over either cap finds nothing: refusing whole is
// honest, where silently dropping AND clauses would return posts
// the query excluded. Keep in sync with cypherstack/search.py.
export const MAX_QUERY_CHARS = 8192 // Unicode code points
export const MAX_QUERY_CLAUSES = 256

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
  // Length first, before any regex, so the refusal costs nothing.
  // The cap counts code points, as Python's len() does; a UTF-16
  // length over twice the cap is over it in code points too, so the
  // spread below only ever walks a bounded string.
  if (
    query.length > MAX_QUERY_CHARS * 2 ||
    [...query].length > MAX_QUERY_CHARS
  ) {
    return []
  }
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
  return clauses.length > MAX_QUERY_CLAUSES ? [] : clauses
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

// A post prepared once, then kept: tokens and folded text are
// derived lazily, reused across clauses, and cached across
// searches, so typing does not retokenize the whole library per
// keystroke (measured before this cache: ~110-196 ms a key at
// 200 texts, ~1.2 s at 2,000, on the interface thread). The old
// per-clause version also re-scanned the whole body token list
// once per distinct matched term, so one valid stuffed post
// (20,000 invented "meshNNNNN" tokens) froze the reader for tens
// of seconds on an honest "mesh*" — quadratic in a body any
// author may publish.
//
// The cache is keyed by CID, which is sound here twice over. In
// the reader every post searched already verified — its CID was
// recomputed over exactly this content — so one CID names one
// document. And the entry still keeps the source fields and is
// reused only when title, body and tags are exactly the strings
// it was derived from, so even a caller handing two different
// documents under one CID gets each searched as itself: the
// cache can change how fast a search answers, never what it
// answers. Bounded, oldest-unused out first; a library past the
// bound simply re-prepares what fell out, as it always did.
export const MAX_PREPARED_POSTS = 4096

interface PreparedPost {
  title: string
  body: string
  tags: string[]
  // Distinct tokens per field, body tokens with their occurrence
  // counts: an exact term is one lookup, a prefix walks the
  // distinct words, and the counts give the same occurrences the
  // full token list did.
  tokens: {
    tags: Set<string>
    title: Set<string>
    body: Map<string, number>
  } | null
  folded: { title: string; tags: string[]; body: string } | null
}

const preparedPosts = new Map<string, PreparedPost>()

function sameTags(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((tag, i) => tag === b[i])
}

/** The cache entry for `key`, marked freshly used, or a new one
 *  built by `make` — evicting oldest-unused entries past the
 *  bound. `reusable` decides whether a kept entry still describes
 *  the document in hand. */
function cachedPrepared<T>(
  cache: Map<string, T>,
  key: string,
  reusable: (entry: T) => boolean,
  make: () => T,
): T {
  const hit = cache.get(key)
  if (hit !== undefined && reusable(hit)) {
    cache.delete(key)
    cache.set(key, hit)
    return hit
  }
  const entry = make()
  cache.set(key, entry)
  while (cache.size > MAX_PREPARED_POSTS) {
    const oldest = cache.keys().next().value
    if (oldest === undefined) break
    cache.delete(oldest)
  }
  return entry
}

function preparedPost(post: Post): PreparedPost {
  return cachedPrepared(
    preparedPosts,
    post.cid,
    (entry) =>
      entry.title === post.title &&
      entry.body === post.body &&
      sameTags(entry.tags, post.tags),
    () => ({
      title: post.title,
      body: post.body,
      tags: [...post.tags],
      tokens: null,
      folded: null,
    }),
  )
}

function preparedTokens(prep: PreparedPost) {
  if (prep.tokens === null) {
    const body = new Map<string, number>()
    for (const tok of tokenize(prep.body)) {
      body.set(tok, (body.get(tok) ?? 0) + 1)
    }
    prep.tokens = {
      tags: new Set(prep.tags.flatMap((t) => tokenize(t))),
      title: new Set(tokenize(prep.title)),
      body,
    }
  }
  return prep.tokens
}

function preparedFolded(prep: PreparedPost) {
  prep.folded ??= {
    title: fold(prep.title),
    tags: prep.tags.map((t) => fold(t)),
    body: fold(prep.body),
  }
  return prep.folded
}

/** Whether a field's distinct tokens hold the clause's term. */
function fieldHits(tokens: Set<string>, clause: TermClause): boolean {
  if (!clause.prefix) return tokens.has(clause.term)
  for (const tok of tokens) if (tok.startsWith(clause.term)) return true
  return false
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
  // One fixed weight per field hit (docs/SEARCH.md), however many
  // distinct terms a prefix matched there — mirroring search.py.
  // Scoring per distinct term let a stuffed post score 20,000 on
  // "mesh*" against an honest guide's 8. Extra matched body
  // occurrences add the same capped bonus an exact term gets.
  let score = 0
  if (fieldHits(tokens.tags, clause)) score += TAG_WEIGHT
  if (fieldHits(tokens.title, clause)) score += TITLE_WEIGHT
  let occurrences = 0
  if (clause.prefix) {
    for (const [tok, count] of tokens.body) {
      if (tok.startsWith(clause.term)) occurrences += count
    }
  } else {
    occurrences = tokens.body.get(clause.term) ?? 0
  }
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
    const prep = preparedPost(post)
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

// The teaser half of the prepared cache, under the same rule as
// posts: keyed by CID, reused only for exactly the title and tags
// it was derived from, bounded the same way. Only the plaintext
// teaser fields ever enter it — the ciphertext is never searched,
// folded, tokenized, or kept here.
interface PreparedEnvelope {
  title: string
  tags: string[]
  tokens: { tags: Set<string>; title: Set<string> } | null
  folded: { title: string; tags: string[] } | null
}

const preparedEnvelopes = new Map<string, PreparedEnvelope>()

function preparedEnvelope(post: EncryptedPost): PreparedEnvelope {
  return cachedPrepared(
    preparedEnvelopes,
    post.cid,
    (entry) => entry.title === post.title && sameTags(entry.tags, post.tags),
    () => ({
      title: post.title,
      tags: [...post.tags],
      tokens: null,
      folded: null,
    }),
  )
}

function envelopeClauseMatches(
  prep: PreparedEnvelope,
  clause: Clause,
): number {
  // Only the plaintext teaser fields are read — the ciphertext is
  // never searched, folded, or tokenized. Same title/tag weights as
  // plain posts, mirroring search_encrypted_posts in search.py.
  if (clause.kind === 'phrase') {
    prep.folded ??= {
      title: fold(prep.title),
      tags: prep.tags.map((t) => fold(t)),
    }
    let score = 0
    if (prep.folded.title.includes(clause.phrase)) {
      score += PHRASE_TITLE_WEIGHT
    }
    if (prep.folded.tags.some((t) => t.includes(clause.phrase))) {
      score += PHRASE_TAG_WEIGHT
    }
    return score
  }
  // One fixed weight per field hit, as plain search: a teaser
  // stuffed with invented prefix words ranks as the same teaser
  // with the word once would.
  prep.tokens ??= {
    tags: new Set(prep.tags.flatMap((t) => tokenize(t))),
    title: new Set(tokenize(prep.title)),
  }
  let score = 0
  if (fieldHits(prep.tokens.tags, clause)) score += TAG_WEIGHT
  if (fieldHits(prep.tokens.title, clause)) score += TITLE_WEIGHT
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
    const prep = preparedEnvelope(post)
    let score = 0
    let matched = true
    for (const clause of clauses) {
      const hit = envelopeClauseMatches(prep, clause)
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
