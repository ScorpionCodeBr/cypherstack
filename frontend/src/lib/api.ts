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
 *                   GET  /info          -> node metadata
 *
 * The frontend never sends an identity, a private key, or any
 * tracking data — only signed posts and CID lookups. A decryption
 * key is never sent to a node: it is shown once to the author and
 * typed in by readers who hold it, locally.
 */

import type { Post } from './crypto'
import type { EncryptedPost } from './encrypted'
import type { TipProfile } from './tips'
import {
  verifyRevocationStatement,
  type RevocationStatement,
} from './revocation'
import {
  verifyRetractStatement,
  type RetractStatement,
} from './retract'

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
 *  successful read-back of the exact CID can. `status` is the POST
 *  status, or null when no node answered at all; `error` carries the
 *  node's own error message when it sent one. */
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
  constructor(public baseUrl: string) {}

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

  async fetchAllPosts(): Promise<Post[]> {
    const cids = await this.listCids()
    const posts: Post[] = []
    for (const cid of cids) {
      try {
        posts.push(await this.fetchPost(cid))
      } catch {
        // A node may list a CID it can no longer serve; skip it.
      }
    }
    return posts.sort((a, b) => b.created_at - a.created_at)
  }

  /** Publish a post and confirm by read-back: `confirmed` is true
   *  only when this node now serves the exact signed post. A node
   *  that answered the POST but does not hold the post refused it
   *  under local policy (quota, denylist, pruning) — the caller must
   *  keep the author's draft and say so, not claim success. */
  async publish(post: Post): Promise<PublishResult> {
    let res: Response
    try {
      res = await fetch(`${this.baseUrl}/post`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(post),
      })
    } catch {
      return { confirmed: false, status: null }
    }
    if (!res.ok) {
      return { confirmed: false, status: res.status, error: await nodeError(res) }
    }
    try {
      const back = await this.fetchPost(post.cid)
      if (back.cid === post.cid && back.signature === post.signature) {
        return { confirmed: true, status: res.status }
      }
    } catch {
      // Answered the POST, does not serve the post: not published.
    }
    return { confirmed: false, status: res.status }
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

  async fetchAllEncrypted(): Promise<EncryptedPost[]> {
    const cids = await this.listEncryptedCids()
    const posts: EncryptedPost[] = []
    for (const cid of cids) {
      try {
        posts.push(await this.fetchEncrypted(cid))
      } catch {
        // A node may list a CID it can no longer serve; skip it.
      }
    }
    return posts.sort((a, b) => b.created_at - a.created_at)
  }

  /** Publish an encrypted envelope, confirmed by read-back exactly
   *  like a plain post: envelopes share the anti-spam quota, so the
   *  POST response alone cannot prove the node kept this one. */
  async publishEncrypted(post: EncryptedPost): Promise<PublishResult> {
    let res: Response
    try {
      res = await fetch(`${this.baseUrl}/encrypted-post`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(post),
      })
    } catch {
      return { confirmed: false, status: null }
    }
    if (!res.ok) {
      return { confirmed: false, status: res.status, error: await nodeError(res) }
    }
    try {
      const back = await this.fetchEncrypted(post.cid)
      if (back.cid === post.cid && back.signature === post.signature) {
        return { confirmed: true, status: res.status }
      }
    } catch {
      // Answered the POST, does not serve the envelope: not published.
    }
    return { confirmed: false, status: res.status }
  }

  /** Fetch an author's signed tip profile, or null when they have none. */
  async fetchTips(author: string): Promise<TipProfile | null> {
    const res = await fetch(`${this.baseUrl}/author/${author}/tips`)
    if (res.status === 404) return null
    if (!res.ok) throw new Error(`tips for ${author} failed: ${res.status}`)
    return (await res.json()) as TipProfile
  }

  async publishTips(profile: TipProfile): Promise<boolean> {
    const res = await fetch(`${this.baseUrl}/tips`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(profile),
    })
    return res.ok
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

/** Default node URL: the Vite dev proxy when running `npm run dev`,
 *  otherwise a local node on the default port. */
export function defaultNodeUrl(): string {
  if (typeof window !== 'undefined' && window.location.port === '5173') {
    return '/node'
  }
  return 'http://127.0.0.1:8777'
}
