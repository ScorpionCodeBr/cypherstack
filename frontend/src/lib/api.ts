/**
 * Client for a volunteer node over HTTP.
 *
 * A node exposes:  GET  /posts          -> { cids: [...] }
 *                   GET  /post/<cid>    -> a signed post
 *                   POST /post          -> publish a signed post
 *                   GET  /encrypted     -> { cids: [...] }
 *                   GET  /encrypted/<cid> -> a signed encrypted envelope
 *                   POST /encrypted-post -> publish a signed envelope
 *                   GET  /author/<hex>/revocation
 *                                       -> { author, status, statements }
 *                   POST /revocation    -> publish a signed revocation
 *                   GET  /retracts      -> { cids: [...] } retracted CIDs
 *                   GET  /retract/<cid> -> a signed retract tombstone
 *                   POST /retract       -> publish a signed tombstone
 *                   GET  /author/<hex>/tips -> a signed tip profile
 *                   POST /tips          -> publish a signed tip profile
 *                   GET  /info          -> node metadata
 *
 * The frontend never sends an identity, a private key, or any
 * tracking data — only signed posts and CID lookups. A decryption
 * key is never sent to a node: it is shown once to the author and
 * typed in by readers who hold it, locally.
 */

// NOTE: the ".js" suffixes on the relative imports are deliberate,
// like in lib/tips.ts: scripts/publish_check.py compiles this
// module with tsc and runs it under plain Node ESM, where a
// relative import without an extension does not resolve.
// TypeScript maps "./crypto.js" back to crypto.ts, so the Vite
// build is unaffected.
import { verifyPost, type Post } from './crypto.js'
import {
  verifyEncryptedPost,
  type EncryptedPost,
} from './encrypted.js'
import { verifyTipProfile, type TipProfile } from './tips.js'
import {
  verifyRevocationStatement,
  type RevocationStatement,
} from './revocation.js'
import {
  verifyRetractStatement,
  type RetractStatement,
} from './retract.js'

export interface NodeInfo {
  node: string
  posts: number
  peers: string[]
  version: string
}

/** Outcome of a publish attempt, confirmed by reading the document
 *  back from the node — never by the POST response alone.
 *
 *  A node deliberately answers `{"stored": true}` even for a valid
 *  post its local policy silently drops (anti-spam quota full,
 *  operator-denied, pruned), so that nobody can probe a node for
 *  what it deleted or whose quota is full. That means the POST
 *  response cannot tell the author "you are published": only a
 *  successful read-back of the exact signed document can. The
 *  opposite failure counts too: a POST whose answer was lost may
 *  still have landed, and a node answering non-200 may already
 *  hold the exact document, so the read-back runs whatever the
 *  POST answered and it is the whole verdict — `confirmed` can be
 *  true with an error `status`, or with `status` null. When not
 *  confirmed, `status` is the POST status (null when no answer
 *  arrived) and `error` carries the node's own error message when
 *  it sent one. Confirmation proves only that this node served
 *  the document back then. */
export interface PublishResult {
  confirmed: boolean
  status: number | null
  error?: string
}

async function nodeError(res: Response): Promise<string | undefined> {
  try {
    const data = (await res.json()) as { error?: unknown }
    return typeof data.error === 'string' ? data.error : undefined
  } catch {
    return undefined
  }
}

export class NodeClient {
  public baseUrl: string

  constructor(baseUrl: string) {
    // A trailing slash typed or pasted into the address would
    // make every request path `//posts`; strip it once here so
    // every caller is safe, persisted address or not.
    this.baseUrl = baseUrl.replace(/\/+$/, '')
  }

  async info(): Promise<NodeInfo> {
    const res = await fetch(`${this.baseUrl}/info`)
    if (!res.ok) throw new Error(`node info failed: ${res.status}`)
    return (await res.json()) as NodeInfo
  }

  async listCids(): Promise<string[]> {
    const res = await fetch(`${this.baseUrl}/posts`)
    if (!res.ok) throw new Error(`list posts failed: ${res.status}`)
    const data = (await res.json()) as { cids: string[] }
    return data.cids
  }

  async fetchPost(cid: string): Promise<Post> {
    const res = await fetch(`${this.baseUrl}/post/${cid}`)
    if (!res.ok) throw new Error(`post ${cid} not found (${res.status})`)
    return (await res.json()) as Post
  }

  /** Every post this node serves that verifies here — and only
   *  those. This is the trust boundary for fresh content: a node
   *  is volunteer-run and may lie, so a document is adopted only
   *  when it is the one asked for (its CID is the listed CID, not
   *  a substitute served under that address) and `verifyPost`
   *  passes — exact shape, the CID recomputed over the content,
   *  and the author signature over that CID. A forged title or
   *  body under a genuine post's CID therefore never reaches the
   *  caller at all: it cannot be shown, cannot be written to the
   *  offline cache, and — because its CID is absent from what was
   *  fetched — cannot displace the genuine cached copy, which
   *  survives as cache-only. Invalid documents are dropped
   *  silently, like a listed CID the node can no longer serve;
   *  the counts the reader shows are counts of verified posts.
   *  Verification is one SHA-256 and one Ed25519 check per post,
   *  inside a loop that already fetches the posts one request at
   *  a time, so it is not the slow part of a load. */
  async fetchAllPosts(): Promise<Post[]> {
    const cids = await this.listCids()
    const posts: Post[] = []
    // A listing naming one CID twice holds one post, not two.
    for (const cid of new Set(cids)) {
      if (typeof cid !== 'string') continue
      try {
        const post = await this.fetchPost(cid)
        if (post?.cid !== cid) continue
        if (!(await verifyPost(post))) continue
        posts.push(post)
      } catch {
        // A node may list a CID it can no longer serve; skip it.
      }
    }
    return posts.sort((a, b) => b.created_at - a.created_at)
  }

  /** Publish a post and confirm by read-back: `confirmed` is true
   *  only when this node now serves the exact signed post,
   *  verified here. The read-back runs whatever the POST
   *  answered — a lost answer may still have landed, and a
   *  non-200 answer may come from a node already holding the
   *  exact post — so neither is reported as "not published"
   *  when the node serves the post back. A node that does not
   *  serve it refused it under local policy (quota, denylist,
   *  pruning) or never got it: the caller must keep the author's
   *  draft and say so, not claim success. */
  async publish(post: Post): Promise<PublishResult> {
    let status: number | null = null
    let error: string | undefined
    try {
      const res = await fetch(`${this.baseUrl}/post`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(post),
      })
      status = res.status
      if (!res.ok) error = await nodeError(res)
    } catch {
      // The POST may still have landed; the read-back decides.
    }
    const back = await this.fetchPost(post.cid).catch(() => null)
    if (
      back &&
      back.cid === post.cid &&
      back.signature === post.signature &&
      (await verifyPost(back))
    ) {
      return { confirmed: true, status }
    }
    return { confirmed: false, status, ...(error ? { error } : {}) }
  }

  /** List the encrypted envelopes held by the node. */
  async listEncryptedCids(): Promise<string[]> {
    const res = await fetch(`${this.baseUrl}/encrypted`)
    if (!res.ok) throw new Error(`list encrypted posts failed: ${res.status}`)
    const data = (await res.json()) as { cids: string[] }
    return data.cids
  }

  /** Fetch one signed encrypted envelope (ciphertext only — the node
   *  never sees the plaintext or the key). */
  async fetchEncrypted(cid: string): Promise<EncryptedPost> {
    const res = await fetch(`${this.baseUrl}/encrypted/${cid}`)
    if (!res.ok) throw new Error(`encrypted post ${cid} not found (${res.status})`)
    return (await res.json()) as EncryptedPost
  }

  /** Every envelope this node serves that verifies here, under
   *  exactly the rule `fetchAllPosts` states: the document asked
   *  for (CID equal to the listed CID) and `verifyEncryptedPost`
   *  passing — exact shape (so no key or plaintext field rides
   *  along), CID recomputed over the envelope, author signature
   *  over that CID. A forged teaser or ciphertext under a genuine
   *  envelope's CID never reaches the caller, so it can neither
   *  be shown nor overwrite the genuine cached envelope, which
   *  survives the merge as cache-only. */
  async fetchAllEncrypted(): Promise<EncryptedPost[]> {
    const cids = await this.listEncryptedCids()
    const posts: EncryptedPost[] = []
    for (const cid of new Set(cids)) {
      if (typeof cid !== 'string') continue
      try {
        const post = await this.fetchEncrypted(cid)
        if (post?.cid !== cid) continue
        if (!(await verifyEncryptedPost(post))) continue
        posts.push(post)
      } catch {
        // A node may list a CID it can no longer serve; skip it.
      }
    }
    return posts.sort((a, b) => b.created_at - a.created_at)
  }

  /** Publish an encrypted envelope, confirmed by read-back exactly
   *  like a plain post: envelopes share the anti-spam quota, so the
   *  POST response alone cannot prove the node kept this one, and
   *  the read-back runs whatever the POST answered so an envelope
   *  that landed before its answer was lost still confirms — the
   *  author is not told to republish the draft into a fresh
   *  envelope and key for one the node already serves. */
  async publishEncrypted(post: EncryptedPost): Promise<PublishResult> {
    let status: number | null = null
    let error: string | undefined
    try {
      const res = await fetch(`${this.baseUrl}/encrypted-post`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(post),
      })
      status = res.status
      if (!res.ok) error = await nodeError(res)
    } catch {
      // The POST may still have landed; the read-back decides.
    }
    const back = await this.fetchEncrypted(post.cid).catch(() => null)
    if (
      back &&
      back.cid === post.cid &&
      back.signature === post.signature &&
      (await verifyEncryptedPost(back))
    ) {
      return { confirmed: true, status }
    }
    return { confirmed: false, status, ...(error ? { error } : {}) }
  }

  /** Fetch an author's signed tip profile, or null when they have none. */
  async fetchTips(author: string): Promise<TipProfile | null> {
    const res = await fetch(`${this.baseUrl}/author/${author}/tips`)
    if (res.status === 404) return null
    if (!res.ok) throw new Error(`tips for ${author} failed: ${res.status}`)
    return (await res.json()) as TipProfile
  }

  /** Publish a tip profile and confirm by read-back, like every
   *  other kind: returns the exact signed profile this node now
   *  serves (same author, TID and signature, verified here), or
   *  null when it does not serve that profile. The door answers
   *  every valid profile alike — stored, operator-deleted, or
   *  already superseded by a profile at least as new, including
   *  a replayed pre-retraction profile after the signed
   *  retraction — so the POST answer alone must never tell an
   *  author their addresses, or their retraction, are what the
   *  node now serves. And the read-back runs whatever the POST
   *  answered: a retraction that landed before its answer was
   *  lost still confirms, instead of falsely reporting that the
   *  old (possibly compromised) addresses are still served. A
   *  superseded profile confirms nothing. The caller remembers
   *  only the returned profile, never the locally signed one on
   *  its own. Confirmation proves only that this node served it
   *  back then. */
  async publishTips(profile: TipProfile): Promise<TipProfile | null> {
    try {
      await fetch(`${this.baseUrl}/tips`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(profile),
      })
    } catch {
      // The POST may still have landed; the read-back decides.
    }
    const held = await this.fetchTips(profile.author).catch(() => null)
    if (
      held &&
      held.author === profile.author &&
      held.tid === profile.tid &&
      held.signature === profile.signature &&
      (await verifyTipProfile(held))
    ) {
      return held
    }
    return null
  }

  /** Fetch an author's revocation statements, or null when this node
   *  knows none for that key (404 — which is not proof none exists
   *  elsewhere). Only the statements are returned: the node's own
   *  resolved `status` is deliberately not handed to the reader,
   *  which re-verifies the statements and resolves the status
   *  itself (see lib/revocation.ts). A node is a witness, not an
   *  authority. */
  async fetchRevocation(author: string): Promise<RevocationStatement[] | null> {
    const res = await fetch(`${this.baseUrl}/author/${author}/revocation`)
    if (res.status === 404) return null
    if (!res.ok) throw new Error(`revocation for ${author} failed: ${res.status}`)
    const data = (await res.json()) as { statements?: RevocationStatement[] }
    return Array.isArray(data.statements) ? data.statements : null
  }

  /** Publish a revocation statement and confirm by read-back:
   *  true only when this node now serves the exact signed
   *  statement (same author, kind, RID and signature, verified
   *  here). The POST answer alone cannot be trusted in either
   *  direction — a node answering 200 may not hold the statement,
   *  and an older node answers an exact replay 400 even though it
   *  holds and serves that very statement, which must not tell
   *  the author "no node accepted it" about a revoke that is live
   *  there. So the read-back runs whatever the POST answered
   *  (including a lost answer), and it is the whole verdict: a
   *  forged statement, or a different statement at an equal or
   *  lower seq than the one held, confirms nothing. Confirmation
   *  proves only that this node served it back then. */
  async publishRevocation(statement: RevocationStatement): Promise<boolean> {
    try {
      await fetch(`${this.baseUrl}/revocation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(statement),
      })
    } catch {
      // The POST may still have landed; the read-back decides.
    }
    const held = await this.fetchRevocation(statement.author).catch(
      () => null,
    )
    if (!held) return false
    for (const candidate of held) {
      if (
        candidate &&
        candidate.author === statement.author &&
        candidate.kind === statement.kind &&
        candidate.rid === statement.rid &&
        candidate.signature === statement.signature &&
        (await verifyRevocationStatement(candidate))
      ) {
        return true
      }
    }
    return false
  }

  /** List the post CIDs this node claims an author tombstone for.
   *  The listing alone proves nothing — a lying node can name any
   *  CID — so callers fetch and verify the statement itself (see
   *  lib/retract.ts) before hiding anything. */
  async listRetractedCids(): Promise<string[]> {
    const res = await fetch(`${this.baseUrl}/retracts`)
    if (!res.ok) throw new Error(`list retracts failed: ${res.status}`)
    const data = (await res.json()) as { cids: string[] }
    return Array.isArray(data.cids) ? data.cids : []
  }

  /** Fetch the signed tombstone for a retracted CID, or null when
   *  this node knows none (404). The statement is returned
   *  unverified; the reader verifies it locally. */
  async fetchRetract(cid: string): Promise<RetractStatement | null> {
    const res = await fetch(`${this.baseUrl}/retract/${cid}`)
    if (res.status === 404) return null
    if (!res.ok) throw new Error(`retract ${cid} failed: ${res.status}`)
    return (await res.json()) as RetractStatement
  }

  /** Publish a retract tombstone and confirm by read-back: true
   *  only when this node now serves a verified tombstone for the
   *  same CID signed by the same author. The POST answer alone
   *  cannot be trusted — a node holding a stranger's
   *  pre-tombstone for content it has never seen answers the
   *  author's own tombstone 200 ("present") while still holding
   *  only the stranger's, which retracts nothing and lets the
   *  post arrive and be served there; claiming success then
   *  would hide the post in this browser while the network
   *  keeps serving it. So the read-back runs whatever the POST
   *  answered (including a lost answer, which may still have
   *  landed), and it is the whole verdict. Any author-signed
   *  tombstone for the CID confirms, not only the exact RID
   *  submitted: every attempt signs a fresh statement, and an
   *  earlier attempt that landed before its answer was lost has
   *  already retracted the content there. A forged submission,
   *  a stranger's tombstone served back, or a node holding
   *  nothing confirms nothing. Confirmation proves only that
   *  this node served it back then. */
  async publishRetract(statement: RetractStatement): Promise<boolean> {
    try {
      await fetch(`${this.baseUrl}/retract`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(statement),
      })
    } catch {
      // The POST may still have landed; the read-back decides.
    }
    if (!(await verifyRetractStatement(statement))) return false
    const held = await this.fetchRetract(statement.cid).catch(
      () => null,
    )
    if (!held) return false
    return (
      held.cid === statement.cid &&
      held.author === statement.author &&
      (await verifyRetractStatement(held))
    )
  }
}

/**
 * Default node URL.
 *
 * Served over http(s), the reader's node is its own origin: the
 * installed app's embedded node serves the reader and the node
 * API from the same place, so a common person never sees, types,
 * or pastes an address to read and write. The one exception is
 * the Vite dev server (:5173), which proxies `/node` to a local
 * volunteer node. A static copy with no node at its origin simply
 * gets no answer there and falls back to the local cache or the
 * labelled examples, exactly as before. Opened from a file (no
 * origin to speak of), a local node on the default port applies.
 *
 * An address a person explicitly chose in Advanced still wins
 * over this default — see lib/nodeUrl.ts, unchanged.
 */
export function defaultNodeUrl(): string {
  if (typeof window !== 'undefined') {
    const { protocol, port, origin } = window.location
    if (protocol === 'http:' || protocol === 'https:') {
      return port === '5173' ? '/node' : origin
    }
  }
  return 'http://127.0.0.1:8777'
}
