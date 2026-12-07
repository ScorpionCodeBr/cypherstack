/**
 * Client for a volunteer node over HTTP.
 *
 * A node exposes:  GET  /posts          -> { cids: [...] }
 *                   GET  /post/<cid>    -> a signed post
 *                   POST /post          -> publish a signed post
 *                   GET  /info          -> node metadata
 *
 * The frontend never sends an identity, a private key, or any
 * tracking data — only signed posts and CID lookups.
 */

import type { Post } from './crypto'

export interface NodeInfo {
  node: string
  posts: number
  peers: string[]
  version: string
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

  async publish(post: Post): Promise<boolean> {
    const res = await fetch(`${this.baseUrl}/post`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(post),
    })
    return res.ok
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
