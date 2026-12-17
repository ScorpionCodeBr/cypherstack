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
import type { Lang } from './i18n'

const DEMO_AUTHORS = [
  'cypherstack demo author one — ideas are not crimes',
  'cypherstack demo author two — the network remembers',
]

type Demo = { author: number; title: string; body: string; tags: string[]; created_at: number }

// The examples say only what is true today: there is no living
// volunteer network yet, and an example claiming copies in many
// countries would be the first lie a new reader meets.
const DEMO_POSTS: Record<Lang, Demo[]> = {
  pt: [
    {
      author: 0,
      title: 'Ideias não são crimes',
      body: `Ninguém deveria ser atacado por uma ideia em si.\n\nO anonimato é um escudo, não uma máscara: ele deixa a ideia ser julgada pelo que ela vale, não por quem teve coragem de dizê-la.\n\n**O CypherStack existe porque uma plataforma que pode apagar você pode calar você.** Aqui não há plataforma. Há pseudônimos, assinaturas e quem guarda cópias.`,
      tags: ['manifesto', 'liberdade'],
      created_at: 1765065600,
    },
    {
      author: 1,
      title: 'Por que não há um servidor central?',
      body: `Um servidor central é uma garganta só para apertar: uma empresa para intimar, um banco de dados para apreender, um interruptor para desligar.\n\nO CypherStack não tem centro. Cada computador que participa guarda cópias e troca textos com os nós a que se conecta. Sendo honesto: ainda não existe uma rede viva de voluntários — hoje, um texto vive nos computadores que de fato o guardam, e um texto que ninguém guarda pode sumir.\n\n> Publique uma vez. Quem guarda, lembra.`,
      tags: ['arquitetura', 'descentralização'],
      created_at: 1765152000,
    },
    {
      author: 0,
      title: 'Seu pseudônimo é a sua assinatura',
      body: `Aqui não há conta. A identidade criada neste computador, e nunca enviada a ninguém, é quem você é.\n\nA mesma chave, o mesmo pseudônimo, sempre. Esse é o sistema de reputação inteiro. Se a chave se perder, o pseudônimo se perde junto: não há “esqueci minha senha”, porque não há ninguém com quem recuperar.\n\nGuarde a chave como a chave de um diário.`,
      tags: ['identidade', 'como-funciona'],
      created_at: 1765238400,
    },
  ],
  en: [
    {
      author: 0,
      title: 'Ideas are not crimes',
      body: `No one should be attacked for an idea itself.\n\nAnonymity is a shield, not a mask to hide behind — it lets the idea be judged on its own merit, not on who dared to say it.\n\n**CypherStack exists because a platform that can delete you can silence you.** Here there is no platform. There are pseudonyms, signatures, and whoever keeps copies.`,
      tags: ['manifesto', 'freedom'],
      created_at: 1765065600,
    },
    {
      author: 1,
      title: 'Why no central server?',
      body: `A central server is a single throat to choke: one company to subpoena, one database to seize, one switch to flip.\n\nCypherStack has no center. Every computer taking part keeps copies and exchanges texts with the nodes it connects to. Honestly: there is no living volunteer network yet — today a text lives on the computers that actually keep it, and a text nobody keeps can disappear.\n\n> Publish once. Whoever keeps it, remembers.`,
      tags: ['architecture', 'decentralization'],
      created_at: 1765152000,
    },
    {
      author: 0,
      title: 'Your pseudonym is your byline',
      body: `There is no account here. The identity created on this computer, and never sent anywhere, is who you are.\n\nSame key, same pseudonym, every time. That is the whole reputation system. Lose the key and the pseudonym is gone with it; there is no password reset, because there is nobody to reset it with.\n\nKeep your key like a diary key.`,
      tags: ['identity', 'how-to'],
      created_at: 1765238400,
    },
  ],
}

export async function buildDemoPosts(lang: Lang = 'pt'): Promise<Post[]> {
  const identities: Identity[] = []
  for (const seed of DEMO_AUTHORS) {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(seed))
    // The digest is a 32-byte seed, not a 64-byte secret key:
    // passing it as one threw "bad secret key size" and the whole
    // offline example feed died silently on "connecting…".
    identities.push(
      identityFromSecretKey(
        nacl.sign.keyPair.fromSeed(new Uint8Array(digest)).secretKey,
      ),
    )
  }
  const posts: Post[] = []
  for (const demo of DEMO_POSTS[lang]) {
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
