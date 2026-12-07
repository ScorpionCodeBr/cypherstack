/**
 * Demo posts shown when no volunteer node is reachable, so the reader
 * works standalone. These are example posts signed with throwaway demo
 * keys — they are clearly labelled as demos, not real publications.
 *
 * NOTE: demo posts are generated at runtime (their signatures are real
 * Ed25519 signatures over real CIDs), so the verification badges in the
 * UI exercise the same code path as live posts.
 */

import nacl from 'tweetnacl'
import {
  computeCid,
  createPost,
  fromHex,
  identityFromSecretKey,
  toHex,
  unsignedPayload,
  type Identity,
  type Post,
} from './crypto'

const DEMO_AUTHORS = [
  'cypherstack demo author one — ideas are not crimes',
  'cypherstack demo author two — the network remembers',
]

const DEMO_POSTS: Array<{ author: number; title: string; body: string; tags: string[]; created_at: number }> = [
  {
    author: 0,
    title: 'Ideas are not crimes',
    body: `No one should be attacked for an idea itself.\n\nAnonymity is a shield, not a mask to hide behind — it lets the idea be judged on its own merit, not on who dared to say it.\n\n**CypherStack exists because a platform that can delete you can silence you.** Here there is no platform. There are only keys, hashes, and volunteers.`,
    tags: ['manifesto', 'freedom'],
    created_at: 1765065600,
  },
  {
    author: 1,
    title: 'Why no central server?',
    body: `A central server is a single throat to choke: one company to subpoena, one database to seize, one switch to flip.\n\nCypherStack has no center. Volunteer nodes in many countries hold copies of every post. Take one down and nothing is lost — the post lives on every other node that replicated it.\n\n> Publish once. The network remembers.`,
    tags: ['architecture', 'decentralization'],
    created_at: 1765152000,
  },
  {
    author: 0,
    title: 'Your key is your byline',
    body: `There is no account here. Your Ed25519 keypair — generated in your browser, never sent anywhere — is your identity.\n\nSame key, same pseudonym, every time. That is the whole reputation system. Lose the key and the pseudonym is gone with it; there is no password reset, because there is nobody to reset it with.\n\nKeep your key like a diary key.`,
    tags: ['identity', 'how-to'],
    created_at: 1765238400,
  },
]

export async function buildDemoPosts(): Promise<Post[]> {
  const identities: Identity[] = []
  for (const seed of DEMO_AUTHORS) {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(seed))
    identities.push(identityFromSecretKey(new Uint8Array(digest)))
  }
  const posts: Post[] = []
  for (const demo of DEMO_POSTS) {
    const identity = identities[demo.author]
    const post = await createPost(identity, demo.title, demo.body, demo.tags)
    // Pin the demo timestamps so the feed order is stable, then re-sign
    // the pinned content so the CID and signature stay valid.
    const pinned = { ...post, created_at: demo.created_at }
    pinned.cid = await computeCid(unsignedPayload(pinned))
    pinned.signature = toHex(
      nacl.sign.detached(new TextEncoder().encode(pinned.cid), fromHex(identity.secretKeyHex)),
    )
    posts.push(pinned)
  }
  return posts.sort((a, b) => b.created_at - a.created_at)
}
