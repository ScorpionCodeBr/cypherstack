import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  MAX_BODY_BYTES,
  MAX_TAGS,
  MAX_TAG_CHARS,
  MAX_TITLE_CHARS,
  createPost,
  formatRecoveryKey,
  parseRecoveryKey,
  RecoveryKeyError,
  forgetIdentity,
  generateIdentity,
  loadIdentity,
  saveIdentity,
  verifyPost,
  type Identity,
  type Post,
} from './lib/crypto'
import { defaultNodeUrl, isOwnOriginNode, NodeClient } from './lib/api'
import { sendWorkImport } from './lib/workImport'
import { buildDemoPosts } from './lib/demoPosts'
import { renderMarkdown } from './lib/markdown'
import {
  MAX_CACHED_ENCRYPTED,
  MAX_CACHED_POSTS,
  loadVerifiedCachedEncryptedPosts,
  loadVerifiedCachedPosts,
  loadCachedRetracts,
  loadCachedRevocations,
  loadCachedTipProfiles,
  mergeEncryptedPosts,
  mergeRevocations,
  mergeTipProfiles,
  preferKeyStatus,
  preferTipProfile,
  rememberCachedRetracts,
  rememberCachedRevocations,
  rememberCachedTipProfiles,
  revocationStatementsForAuthor,
  saveCachedEncryptedPosts,
  saveCachedPosts,
  tipProfileForAuthor,
  unionPosts,
  verifiedRevocationsForAuthor,
  verifiedTipProfileForAuthor,
} from './lib/offline'
import {
  loadFirstSeen,
  observePosts,
  saveFirstSeen,
  sortByEffectiveTime,
  type FirstSeenRecord,
} from './lib/timekeeping'
import { searchEncryptedPosts, searchPosts } from './lib/search'
import { isEmptyDraft, loadDraft, saveDraft } from './lib/draft'
import {
  BLOCKED_KEY,
  FOLLOWS_KEY,
  loadAuthorSet,
  saveAuthorSet,
} from './lib/authorSets'
import {
  NODE_URL_KEY,
  loadNodeUrl,
  normalizeNodeUrl,
  saveNodeUrl,
} from './lib/nodeUrl'
import {
  MAX_CIPHERTEXT_BYTES,
  createEncryptedPost,
  decryptBody,
  keyToHex,
  parseKey,
  verifyEncryptedPost,
  type EncryptedPost,
} from './lib/encrypted'
import {
  SUPPORTED_NETWORKS,
  createTipProfile,
  validateTipAddresses,
  verifyTipProfile,
  type TipAddress,
  type TipProfile,
} from './lib/tips'
import {
  createCommitStatement,
  createRevokeStatement,
  resolveKeyStatus,
  verifyRevocationStatement,
  type KeyStatus,
  type RevocationStatement,
} from './lib/revocation'
import {
  createRetractStatement,
  statementRetractsPost,
  type RetractStatement,
} from './lib/retract'
import {
  loadLang,
  makeTranslator,
  plainNodeError,
  saveLang,
  type Lang,
  type MessageKey,
  type Translator,
} from './lib/i18n'
import {
  fetchNetwork,
  postNetwork,
  type NetworkAction,
  type NetworkStatus,
} from './lib/network'
import {
  buildArchiveParts,
  parseArchive,
  serializeArchive,
  MAX_ARCHIVE_BYTES,
} from './lib/archive'
import logoUrl from './assets/logo.png'
// The reader's own version, from the one place the release bumps
// it — shown in the identity footer so a person reporting a
// problem can say what they run, never typed twice.
import { version as APP_VERSION } from '../package.json'

/** The real doors out of the empty network — the site, the node
 *  guide and the public Discussions. No node of ours is invented. */
const SITE_URL = 'https://scorpioncodebr.github.io/cypherstack/'
const NODE_GUIDE_URL =
  'https://github.com/ScorpionCodeBr/cypherstack/blob/main/docs/DECENTRALIZED_DB.md#6-volunteer-node-operator-guide'
const DISCUSSIONS_URL = 'https://github.com/ScorpionCodeBr/cypherstack/discussions'

type Tab =
  | 'welcome'
  | 'read'
  | 'following'
  | 'search'
  | 'write'
  | 'network'
  | 'identity'

/** Set once the welcome has been seen through, so the guided
 *  first opening never ambushes a returning reader. */
const WELCOMED_KEY = 'cypherstack.welcomed'

/** Backend last_error is a stable code, never raw socket text;
 *  this is the plain sentence a person actually reads. */
function peerProblem(t: Translator, code: string): string {
  const http = /^http_(\d{3})$/.exec(code)
  // Redirects are never followed (they could dial an address the
  // person never chose): say what to do instead of a bare code.
  if (http && ['301', '302', '303', '307', '308'].includes(http[1]))
    return t('network.peerProblem.redirect')
  if (http) return t('network.peerProblem.http', { code: http[1] })
  switch (code) {
    case 'unreachable':
      return t('network.peerProblem.unreachable')
    case 'timeout':
      return t('network.peerProblem.timeout')
    case 'unknown_host':
      return t('network.peerProblem.unknown_host')
    case 'bad_response':
      return t('network.peerProblem.bad_response')
    case 'disk_full':
      return t('network.peerProblem.disk_full')
    case 'tls_error':
      return t('network.peerProblem.tls_error')
    default:
      return t('network.peerProblem.generic')
  }
}

function localeOf(lang: Lang): string {
  return lang === 'pt' ? 'pt-BR' : 'en-US'
}

function formatDate(lang: Lang, ts: number): string {
  return new Date(ts * 1000).toLocaleString(localeOf(lang), {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

/** A feed excerpt: the text's own opening words as one flowing
 *  paragraph — markdown marks and line shape stripped, cut at a
 *  word, never a raw slice of the source. */
function excerptOf(body: string): string {
  const flat = body
    .replace(/[#>*`_]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
  if (flat.length <= 190) return flat
  return `${flat.slice(0, flat.lastIndexOf(' ', 190))}…`
}

function shortKey(hex: string): string {
  return `${hex.slice(0, 8)}…${hex.slice(-6)}`
}

// Does any of these tombstones retract this post or envelope?
// Every candidate is fully re-verified against the content itself
// (hash, signature, signed by its own author key) — a tombstone
// read back from the local cache is never trusted on shape alone,
// so a forged or stranger-signed entry planted there hides
// nothing, plain post or locked envelope alike.
async function postIsRetracted(
  post: { cid: string; author: string },
  statements: RetractStatement[],
): Promise<boolean> {
  for (const statement of statements) {
    if (statement.cid !== post.cid) continue
    if (await statementRetractsPost(statement, post)) return true
  }
  return false
}

/** Split posts or envelopes into those still shown and those a
 *  verified tombstone retracts. */
async function withoutRetracted<T extends { cid: string; author: string }>(
  posts: T[],
  statements: RetractStatement[],
): Promise<{ visible: T[]; hidden: T[] }> {
  const visible: T[] = []
  const hidden: T[] = []
  for (const post of posts) {
    if (await postIsRetracted(post, statements)) hidden.push(post)
    else visible.push(post)
  }
  return { visible, hidden }
}

// Key status from the statements this browser already verified on
// an earlier load and remembered in the revocation cache. Every
// remembered statement is re-verified here (resolveKeyStatus
// verifies each one), so a forged or stranger-signed entry planted
// in the cache resolves to nothing — and a null result (nothing
// remembered, or nothing that verifies) is never shown as proof
// the key is active.
async function rememberedKeyStatus(
  author: string,
  remembered: RevocationStatement[],
): Promise<KeyStatus | null> {
  const own = revocationStatementsForAuthor(remembered, author)
  if (own.length === 0) return null
  const status = await resolveKeyStatus(own, author)
  return status.seq === null ? null : status
}

// Learn from a node's answer for one author: only statements that
// belong to this author and verify here are remembered in the
// revocation cache (never unverified node-supplied junk), and the
// status is resolved from the remembered+fresh merged set — so a
// node that has not seen the newest statement cannot downgrade a
// remembered newer one, and an equal-seq replay cannot swap the
// remembered successor. Null when the answer held nothing that
// verifies for this author; the caller then keeps whatever status
// it already had.
async function learnedKeyStatus(
  author: string,
  statements: RevocationStatement[],
  remembered: RevocationStatement[],
): Promise<KeyStatus | null> {
  const verified = await verifiedRevocationsForAuthor(
    statements,
    author,
    verifyRevocationStatement,
  )
  if (verified.length === 0) return null
  rememberCachedRevocations(localStorage, verified)
  const merged = mergeRevocations(remembered, verified)
  const status = await resolveKeyStatus(
    revocationStatementsForAuthor(merged, author),
    author,
  )
  return status.seq === null ? null : status
}

// The tip profile this browser already verified on an earlier
// load and remembered in the tip cache, re-verified here for this
// author — a forged or stranger-signed entry planted in the
// cache resolves to nothing. Null when nothing is remembered (or
// nothing verifies), which is never shown as proof the author
// has no tip addresses anywhere.
async function rememberedTipProfile(
  author: string,
  remembered: TipProfile[],
): Promise<TipProfile | null> {
  const own = tipProfileForAuthor(remembered, author)
  if (!own) return null
  return verifiedTipProfileForAuthor(own, author, verifyTipProfile)
}

// Learn from a node's answer for one author: only a profile that
// belongs to this author and verifies here is remembered in the
// tip cache (never unverified node-supplied junk, never a
// stranger's addresses under this author's name), and the panel
// resolves from the remembered+fresh merged set — so a node
// still serving a pre-retraction profile cannot resurrect
// retracted addresses over a remembered newer retraction, and an
// equal-timestamp replay cannot swap the remembered addresses.
// Null when the answer held nothing that verifies for this
// author; the caller then keeps whatever profile it already had.
async function learnedTipProfile(
  author: string,
  profile: TipProfile | null,
  remembered: TipProfile[],
): Promise<TipProfile | null> {
  const verified = await verifiedTipProfileForAuthor(
    profile,
    author,
    verifyTipProfile,
  )
  if (!verified) return null
  rememberCachedTipProfiles(localStorage, [verified])
  const merged = mergeTipProfiles(remembered, [verified])
  return tipProfileForAuthor(merged, author) ?? null
}

export default function App() {
  // Brazilian Portuguese by default; English only when chosen.
  // Every visible word comes from lib/i18n.ts.
  const [lang, setLang] = useState<Lang>(() => loadLang(localStorage))
  const t = useMemo(() => makeTranslator(lang), [lang])
  const changeLang = (next: Lang) => {
    setLang(next)
    saveLang(localStorage, next)
  }
  useEffect(() => {
    document.documentElement.lang = lang === 'pt' ? 'pt-BR' : 'en'
  }, [lang])
  const [identity, setIdentity] = useState<Identity | null>(() => loadIdentity(localStorage))
  // The guided first opening: only for someone with no identity
  // who has never been through it. Reading without creating one
  // is always offered, and everything works offline from here.
  const [tab, setTab] = useState<Tab>(() => {
    try {
      return !identity && localStorage.getItem(WELCOMED_KEY) !== '1'
        ? 'welcome'
        : 'read'
    } catch {
      return identity ? 'read' : 'welcome'
    }
  })
  const [welcomeDone, setWelcomeDone] = useState(false)
  const [recoveryCopied, setRecoveryCopied] = useState(false)
  const finishWelcome = (next: Tab) => {
    try {
      localStorage.setItem(WELCOMED_KEY, '1')
    } catch {
      // Blocked storage: the welcome simply returns next time.
    }
    setTab(next)
  }
  // Start from the offline cache, so already-fetched posts are
  // readable before the node answers, and even with no connection
  // at all — but only after verification (the mount effect below):
  // verification is async, and a synchronous cache snapshot put a
  // forged legacy entry on screen unverified, then badged invalid
  // under the victim's key, body and all. The feed therefore
  // starts empty for the moments verification takes (no status is
  // shown yet either), and nothing unverified is ever displayed.
  // The node refresh replaces the cache when it can.
  // Reader-side reliable time: when this browser first saw each post.
  // Ordering uses min(created_at, first_seen), so a future-dated post
  // cannot pin itself above earlier arrivals on this screen either
  // (docs/RELIABLE_TIME.md). Local only, never sent anywhere.
  const [firstSeen, setFirstSeen] = useState<FirstSeenRecord>(() =>
    loadFirstSeen(localStorage),
  )
  const [posts, setPosts] = useState<Post[]>([])
  // Whether anything authoritative (a node load, a publish, an
  // import, a retract) has written each half of the feed. The
  // async verified-cache seed applies only to a half nothing has
  // written yet, so it can never restore a stale snapshot over a
  // load that already landed.
  const feedWrittenRef = useRef({ posts: false, locked: false })
  const [verified, setVerified] = useState<Map<string, boolean>>(new Map())
  // Encrypted envelopes (v0.4): signed, content-addressed, bodies
  // readable only by key-holders. They start from their own offline
  // cache like posts — the envelope is public ciphertext, so a
  // key-holder can still unlock with no node reachable. The key and
  // the decrypted body never enter any cache; decryption happens
  // in memory, per card.
  const [encryptedPosts, setEncryptedPosts] = useState<EncryptedPost[]>([])
  const [encryptedVerified, setEncryptedVerified] = useState<Map<string, boolean>>(new Map())
  // What the feed holds right now, for the node load to reuse:
  // everything here verified before it was shown, so a listed CID
  // among it needs no second request (lib/api.ts). A ref, not a
  // load dependency — a load that sets the feed must not retrigger
  // itself.
  const feedRef = useRef<{ posts: Post[]; locked: EncryptedPost[] }>({
    posts: [],
    locked: [],
  })
  useEffect(() => {
    feedRef.current = { posts, locked: encryptedPosts }
  }, [posts, encryptedPosts])
  // Revocation status per author key, resolved in this browser from
  // the signed statements themselves (never from the node's own
  // resolved status — a node is a witness, not an authority).
  // Statements verified on earlier loads are remembered in the
  // revocation cache and seed this map, so a banner survives a
  // reload with no node reachable; authors with no verified
  // statement seen here are simply absent, which is not proof
  // their key is active.
  const [keyStatuses, setKeyStatuses] = useState<Map<string, KeyStatus>>(new Map())
  // Verified tip profile per author key, resolved in this browser
  // from the signed profile itself (never trusted from the node).
  // Profiles verified on earlier loads are remembered in the tip
  // cache and seed this map, so the "tip author" panel — including
  // a signed empty retraction profile — survives a reload with no
  // node reachable, and a stale node serving older addresses
  // cannot resurrect retracted ones. Authors with no verified
  // profile seen here are simply absent, which is not proof they
  // have published none.
  const [tipProfiles, setTipProfiles] = useState<Map<string, TipProfile>>(
    new Map(),
  )
  const [nodeStatus, setNodeStatus] = useState<string | null>(null)
  const [nodeOk, setNodeOk] = useState(false)
  // The chosen node address persists in this browser
  // (lib/nodeUrl.ts), so a reload does not silently reset a
  // reader pointed at a volunteer node back to the local
  // default; only a well-formed address ever loads.
  const [nodeUrl, setNodeUrl] = useState<string>(() =>
    loadNodeUrl(localStorage, defaultNodeUrl()),
  )
  const [selected, setSelected] = useState<Post | null>(null)
  const [follows, setFollows] = useState<Set<string>>(() => loadAuthorSet(localStorage, FOLLOWS_KEY))
  const [blocked, setBlocked] = useState<Set<string>>(() => loadAuthorSet(localStorage, BLOCKED_KEY))
  // "Seguindo" is its own place now, not a hidden filter; the
  // search words apply only on the search page.
  const showFollowedOnly = tab === 'following'
  const [notice, setNotice] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  // The search itself waits a breath after the last key: the
  // prepared cache (lib/search.ts) made each search cheap, but
  // re-ranking and redrawing a large library for every letter of
  // a word still fights the typing. Clearing the box applies at
  // once, so the empty page never lags behind the hand.
  const [settledQuery, setSettledQuery] = useState('')
  useEffect(() => {
    if (!query.trim()) {
      setSettledQuery('')
      return
    }
    const timer = setTimeout(() => setSettledQuery(query), 150)
    return () => clearTimeout(timer)
  }, [query])
  const activeQuery = tab === 'search' ? settledQuery : ''
  // The embedded app's network panel (lib/network.ts). Null until
  // /app/network answers with a real status: a dev server, a
  // remote node, or a static copy has no panel, and none is shown.
  const [network, setNetwork] = useState<NetworkStatus | null>(null)
  const [peerUrl, setPeerUrl] = useState('')
  const [networkBusy, setNetworkBusy] = useState<NetworkAction | null>(null)
  const [networkMessage, setNetworkMessage] = useState<{
    kind: 'ok' | 'error'
    text: string
  } | null>(null)
  const [nodeDraft, setNodeDraft] = useState<string | null>(null)
  const [networkChecked, setNetworkChecked] = useState(false)
  const [networkPhase, setNetworkPhase] = useState<'testing' | 'sync' | null>(null)
  const [busySeconds, setBusySeconds] = useState(0)
  // A5: /app/network governs which node this program may talk to.
  // With the network off — or not yet known — only this computer's
  // own node is ever contacted, whatever remote address Advanced
  // remembers; the banner below says so permanently while that
  // address differs. No request leaves before the first answer.
  const localNodeUrl = defaultNodeUrl()
  const effectiveNodeUrl =
    !networkChecked || (network !== null && !network.enabled)
      ? localNodeUrl
      : nodeUrl
  const localOnlyWarning =
    network !== null && !network.enabled && nodeUrl !== localNodeUrl
  useEffect(() => {
    if (!networkBusy) return
    setBusySeconds(0)
    const started = Date.now()
    const timer = setInterval(
      () => setBusySeconds(Math.floor((Date.now() - started) / 1000)),
      500,
    )
    return () => clearInterval(timer)
  }, [networkBusy, networkPhase])
  // Toasts leave on their own (~4s); anything a person must act on
  // lives beside the button that caused it, never only up here.
  useEffect(() => {
    if (!notice) return
    const timer = setTimeout(() => setNotice(null), 4500)
    return () => clearTimeout(timer)
  }, [notice])
  useEffect(() => {
    let cancelled = false
    void fetchNetwork().then((status) => {
      if (cancelled) return
      if (status) setNetwork(status)
      setNetworkChecked(true)
    })
    return () => {
      cancelled = true
    }
  }, [])
  // Entering the network page re-reads the truth: posts published
  // since the program opened, peers synced in the background, and
  // errors that happened meanwhile must not be shown stale.
  useEffect(() => {
    if (tab !== 'network') return
    let cancelled = false
    void fetchNetwork().then((status) => {
      if (!cancelled && status) setNetwork(status)
    })
    return () => {
      cancelled = true
    }
  }, [tab])

  // Writer state. The unpublished draft autosaves to this browser
  // (lib/draft.ts), bound to the author's key, so a reload or a
  // killed mobile tab no longer erases it — and the encrypt
  // toggle below is restored with it, so a locked-intended draft
  // cannot come back silently set to publish in the clear.
  const [restoredDraft] = useState(() =>
    identity ? loadDraft(localStorage, identity.publicKeyHex) : null,
  )
  const [draftRestored, setDraftRestored] = useState(restoredDraft !== null)
  // True while autosave is refusing the non-empty draft on screen
  // (too large, or storage full or blocked): the stored copy is
  // then an older draft, and the writer must say so in the open.
  const [draftSaveFailed, setDraftSaveFailed] = useState(false)
  const [title, setTitle] = useState(restoredDraft?.title ?? '')
  const [body, setBody] = useState(restoredDraft?.body ?? '')
  const [tags, setTags] = useState(restoredDraft?.tags ?? '')
  const [publishing, setPublishing] = useState(false)
  // Encrypted-post state (v0.4): when on, the body is encrypted with
  // a fresh random key before publishing. The key is shown once, to
  // the author, and never sent to the node — the author sells or
  // shares it through their own channel.
  const [encryptPost, setEncryptPost] = useState(restoredDraft?.encrypt ?? false)
  const [publishedKey, setPublishedKey] = useState<string | null>(null)
  const [keyCopied, setKeyCopied] = useState(false)

  // Autosave the draft on every change. An empty draft clears
  // this author's stored one, so a confirmed publish (which
  // empties the fields) and hand-emptying both forget it; another
  // author's stored draft is never cleared from under them. A
  // refused save (draft over the byte cap, storage full or
  // blocked) is never silent: ignoring it let an older stored
  // draft — encrypt toggle and all — quietly come back on reload
  // in place of the text on screen, so the writer warns until a
  // save succeeds again. An empty draft needs no warning: nothing
  // on screen can be lost, and false there can just mean another
  // author's draft was left alone.
  useEffect(() => {
    if (!identity) return
    const saved = saveDraft(localStorage, {
      author: identity.publicKeyHex,
      title,
      body,
      tags,
      encrypt: encryptPost,
    })
    setDraftSaveFailed(!saved && !isEmptyDraft({ title, body, tags }))
  }, [identity, title, body, tags, encryptPost])

  // On an identity switch, show that author's stored draft (or
  // empty fields) — never the previous author's text, which could
  // otherwise be published under the new pseudonym by accident.
  // The previous author's stored draft stays stored.
  const applyDraftFor = (author: string | null) => {
    const draft = author ? loadDraft(localStorage, author) : null
    setTitle(draft?.title ?? '')
    setBody(draft?.body ?? '')
    setTags(draft?.tags ?? '')
    setEncryptPost(draft?.encrypt ?? false)
    setDraftRestored(draft !== null)
  }

  // Tip-address state (v0.4): the author's own payment addresses,
  // published as one signed profile — at most 8, at most 2 per network.
  const [tipNetwork, setTipNetwork] = useState<string>('bitcoin')
  const [tipAddress, setTipAddress] = useState('')
  const [tipLabel, setTipLabel] = useState('')
  const [tipList, setTipList] = useState<TipAddress[]>([])
  const [publishingTips, setPublishingTips] = useState(false)
  // Retracting every tip address publishes a signed empty profile;
  // two clicks, because readers who see it will stop tipping.
  const [retractTipsArmed, setRetractTipsArmed] = useState(false)

  // Revocation/rotation state: the successor's PUBLIC key (never a
  // private key), the next sequence number, and a two-step confirm
  // for revoking — a revoke is terminal and cannot be undone.
  const [successorKey, setSuccessorKey] = useState('')
  const [revocationSeq, setRevocationSeq] = useState('1')
  const [publishingRevocation, setPublishingRevocation] = useState(false)
  const [revokeArmed, setRevokeArmed] = useState(false)

  // Retract state: the CID whose retract button is armed (first
  // click arms, second signs and publishes — a tombstone cannot be
  // unsigned) and the CID currently being retracted.
  const [retractArmedCid, setRetractArmedCid] = useState<string | null>(null)
  const [retractingCid, setRetractingCid] = useState<string | null>(null)

  // Identity import state. Forgetting the current identity and
  // importing over it are both one-way doors when the private key
  // was never backed up, so both take two clicks: the first arms
  // and states the consequence, the second does it.
  const [importKey, setImportKey] = useState('')
  const [forgetArmed, setForgetArmed] = useState(false)
  const [pendingImport, setPendingImport] = useState<{
    identity: Identity
    checked: boolean
  } | null>(null)
  const [importError, setImportError] = useState<string | null>(null)
  const [showKey, setShowKey] = useState(false)
  const [workMessage, setWorkMessage] = useState<string | null>(null)
  // An import in flight: how many texts have settled of how many,
  // so a large file shows it is working instead of a mute screen,
  // and the file door stays shut until it finishes.
  const [workImporting, setWorkImporting] = useState<{
    done: number
    total: number
  } | null>(null)
  // A verified work file waiting for an explicit yes: it carries
  // another author's texts, or more than the bounded offline
  // cache holds, so merging it could push the oldest texts kept
  // here out and offers everything in it to the node. Nothing is
  // merged, saved or published while it waits; cancelling drops
  // it and changes nothing (same pattern as pendingImport above).
  const [pendingWorkImport, setPendingWorkImport] = useState<{
    kept: Post[]
    keptLocked: EncryptedPost[]
    refused: number
    authors: number
  } | null>(null)
  const [publishMessage, setPublishMessage] = useState<string | null>(null)
  const [inviteCopied, setInviteCopied] = useState(false)
  const bodyRef = useRef<HTMLTextAreaElement | null>(null)
  const titleRef = useRef<HTMLInputElement | null>(null)
  useEffect(() => {
    if (tab === 'write') titleRef.current?.focus({ preventScroll: true })
  }, [tab])

  // Stamp first sightings (never refreshed), persist the record, and
  // order by effective time. Returns the ordered posts.
  const applyPosts = useCallback(
    (incoming: Post[]): Post[] => {
      const record = observePosts(firstSeen, incoming)
      if (record !== firstSeen) {
        setFirstSeen(record)
        saveFirstSeen(localStorage, record)
      }
      const ordered = sortByEffectiveTime(incoming, record)
      feedWrittenRef.current.posts = true
      setPosts(ordered)
      return ordered
    },
    [firstSeen],
  )

  // Every authoritative envelope write goes through here, so the
  // verified-cache seed knows that half of the feed is taken.
  const applyEncryptedPosts = useCallback((next: EncryptedPost[]) => {
    feedWrittenRef.current.locked = true
    setEncryptedPosts(next)
  }, [])

  // Seed the feed from the offline caches, verified: only posts
  // and envelopes whose CID and signature verify in this browser
  // (loadVerifiedCachedPosts / loadVerifiedCachedEncryptedPosts,
  // lib/offline.ts), filtered through the remembered tombstones
  // re-verified against each document — so a forged legacy entry
  // (cached by a build that trusted a node unverified, or written
  // into storage some other way) and content its author later
  // retracted are never on screen, not even for the first moments
  // and not badged invalid under the victim's key. Each half
  // applies only while nothing authoritative has written it, and
  // the tombstones are read after verification, so a load that
  // landed meanwhile — and any retraction it learned — is never
  // undone here. Storage is not rewritten on a failed verdict
  // (lib/offline.ts: verification is clock-dependent); the next
  // save from verified lists purges the forgery from disk.
  useEffect(() => {
    let cancelled = false
    void (async () => {
      const [cached, cachedLocked] = await Promise.all([
        loadVerifiedCachedPosts(localStorage, verifyPost, firstSeen),
        loadVerifiedCachedEncryptedPosts(
          localStorage,
          verifyEncryptedPost,
          firstSeen,
        ),
      ])
      if (cancelled) return
      const tombstones =
        loadCachedRetracts(localStorage)?.statements ?? []
      if (cached && !feedWrittenRef.current.posts) {
        const { visible } = await withoutRetracted(
          cached.posts,
          tombstones,
        )
        if (!cancelled && !feedWrittenRef.current.posts && visible.length > 0) {
          setPosts(visible)
          setVerified(new Map(visible.map((post) => [post.cid, true])))
        }
      }
      if (cachedLocked && !feedWrittenRef.current.locked) {
        const { visible } = await withoutRetracted(
          cachedLocked.posts,
          tombstones,
        )
        if (!cancelled && !feedWrittenRef.current.locked && visible.length > 0) {
          setEncryptedPosts(visible)
          setEncryptedVerified(
            new Map(visible.map((post) => [post.cid, true])),
          )
        }
      }
    })()
    return () => {
      cancelled = true
    }
    // Mount only: `firstSeen` here is the initial record this seed
    // orders the cache by.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // Merge resolved statuses into the map without ever downgrading
  // one already shown (preferKeyStatus): a stale node answer, an
  // emptied cache, or an overlapping load finishing out of order
  // must not take a banner away.
  const applyKeyStatuses = useCallback(
    (entries: Iterable<readonly [string, KeyStatus]>) => {
      setKeyStatuses((prev) => {
        let next = prev
        for (const [author, status] of entries) {
          const chosen = preferKeyStatus(next.get(author), status)
          if (chosen !== next.get(author)) {
            if (next === prev) next = new Map(prev)
            next.set(author, chosen)
          }
        }
        return next
      })
    },
    [],
  )

  // Merge verified tip profiles into the map without ever
  // downgrading one already shown (preferTipProfile): a stale
  // node answer, an emptied cache, or an overlapping load
  // finishing out of order must not resurrect retracted
  // addresses over a verified newer retraction.
  const applyTipProfiles = useCallback(
    (entries: Iterable<readonly [string, TipProfile]>) => {
      setTipProfiles((prev) => {
        let next = prev
        for (const [author, profile] of entries) {
          const chosen = preferTipProfile(next.get(author), profile)
          if (chosen !== next.get(author)) {
            if (next === prev) next = new Map(prev)
            next.set(author, chosen)
          }
        }
        return next
      })
    },
    [],
  )

  const loadPosts = useCallback(async () => {
    if (!networkChecked) return
    const client = new NodeClient(effectiveNodeUrl)
    try {
      // fetchAllPosts is the trust boundary for fresh content
      // (lib/api.ts): it returns only posts whose CID is the one
      // listed and whose signature verifies here, so everything
      // below — tombstones, fetchedCids, the union, the cache
      // save — only ever sees verified posts. A lying node
      // serving a forged title or body under a genuine CID gets
      // that document dropped before it can be shown, cached, or
      // displace the genuine cached copy, which then survives as
      // cache-only below. fetchAllEncrypted holds envelopes to
      // the same rule.
      //
      // What this browser already holds verified — the offline
      // cache, verified on load just below, and the feed on
      // screen — goes in as known, so only CIDs held nowhere here
      // are fetched, a few at a time: reopening the program used
      // to re-ask the node for every text already on this
      // computer, one request after another. A known CID the node
      // no longer lists still survives as cache-only below, and
      // forged bytes under a known CID are never even read.
      const cachedPosts =
        (await loadVerifiedCachedPosts(localStorage, verifyPost, firstSeen))
          ?.posts ?? []
      const fetched = await client.fetchAllPosts([
        ...cachedPosts,
        ...feedRef.current.posts,
      ])
      // Honour author tombstones locally too: a node may still
      // serve a post its author retracted (an older node, or one
      // that refuses tombstones), and the offline cache may hold
      // it. The /retracts listing alone proves nothing — a lying
      // node can name any CID — so each listed post on screen is
      // hidden only when the fetched statement verifies and is
      // signed by that post's own author key. A failed listing
      // leaves coverage unknown, never proof nothing was
      // retracted, and never blocks the feed.
      //
      // Tombstones verified on earlier loads are remembered in
      // the retract cache and consulted first, re-verified
      // against each post: a listing that fails today, or an
      // older node still serving the post, cannot resurrect a
      // retraction this browser already verified. Newly verified
      // tombstones join that cache — but only ones verified
      // against a post this browser actually holds (fetched, or
      // in the post cache below): a stranger's tombstone hides
      // nothing and is not remembered, and a lying node cannot
      // fill the bounded cache with statements for posts nobody
      // here has.
      const remembered =
        loadCachedRetracts(localStorage)?.statements ?? []
      const retractedCids = new Set(
        await client.listRetractedCids().catch(() => [] as string[]),
      )
      const learned: RetractStatement[] = []
      const visible: Post[] = []
      for (const post of fetched) {
        if (await postIsRetracted(post, remembered)) continue
        if (retractedCids.has(post.cid)) {
          const statement = await client
            .fetchRetract(post.cid)
            .catch(() => null)
          if (statement && (await statementRetractsPost(statement, post))) {
            learned.push(statement)
            continue
          }
        }
        visible.push(post)
      }
      // A listed CID this browser holds only in its post cache
      // (the node no longer serves it, or never did): fetch and
      // verify its tombstone too, so the retraction is remembered
      // before some other node serves the post again. Bounded by
      // the post cache, whatever the listing claims.
      const fetchedCids = new Set(fetched.map((p) => p.cid))
      // cachedPosts above verified on load, like everything
      // displayed: a forged legacy entry neither triggers a
      // tombstone fetch nor reaches the union or the save below.
      for (const post of cachedPosts) {
        if (fetchedCids.has(post.cid) || !retractedCids.has(post.cid)) {
          continue
        }
        if (await postIsRetracted(post, remembered)) continue
        const statement = await client
          .fetchRetract(post.cid)
          .catch(() => null)
        if (statement && (await statementRetractsPost(statement, post))) {
          learned.push(statement)
        }
      }
      if (learned.length > 0) {
        rememberCachedRetracts(localStorage, learned)
      }
      // Cache-only posts survive a successful fetch, exactly like
      // cache-only envelopes below: this node may have pruned a
      // post, never held it, or be censoring it, and its listing
      // is not proof the post is gone — replacing the feed and
      // the cache with only what this node served would let one
      // empty or censoring node wipe the reader's offline copies.
      // A cache-only post is kept only when no remembered or
      // newly learned tombstone retracts it; it already verified
      // on load above, so a forged entry already in the cache is
      // dropped (and purged by the save below) instead of
      // persisting across every later node.
      const knownTombstones = [...remembered, ...learned]
      const cacheOnlyKept: Post[] = []
      for (const post of cachedPosts) {
        if (fetchedCids.has(post.cid)) continue
        if (await postIsRetracted(post, knownTombstones)) continue
        cacheOnlyKept.push(post)
      }
      const union = unionPosts(cacheOnlyKept, visible, firstSeen)
      const ordered = applyPosts(union)
      saveCachedPosts(localStorage, ordered, observePosts(firstSeen, union))
      // Encrypted envelopes ride along, verified like posts, and
      // join their offline cache — envelope only: ciphertext and
      // teaser, never a key, never a decrypted body. Fresh copies
      // win on the same CID; cache-only envelopes survive a node
      // that pruned them. A failed listing is unknown coverage, not
      // proof the node holds none, so the cached envelopes stay.
      // The cached side verifies on load exactly like posts: this
      // merge used to be the one place a forged legacy envelope
      // was never judged, so it merged and re-saved unverified and
      // survived every later node under the victim's key.
      const cachedLocked =
        (
          await loadVerifiedCachedEncryptedPosts(
            localStorage,
            verifyEncryptedPost,
            firstSeen,
          )
        )?.posts ?? []
      const fetchedLocked = await client
        .fetchAllEncrypted([...cachedLocked, ...feedRef.current.locked])
        .catch(() => null)
      const locked =
        fetchedLocked === null
          ? cachedLocked
          : mergeEncryptedPosts(cachedLocked, fetchedLocked, firstSeen)
      // Envelopes honour tombstones exactly like plain posts: a
      // remembered or newly fetched tombstone hides an envelope
      // only when it verifies against that envelope and is signed
      // by its own author key — the listing alone, or a stranger's
      // tombstone, hides nothing — and hidden envelopes are
      // purged from the encrypted offline cache below. This covers
      // cache-only envelopes too (the merged list), so a
      // retraction is learned before another node serves the
      // envelope again; bounded by what this browser holds,
      // whatever the listing claims.
      const learnedLocked: RetractStatement[] = []
      const visibleLocked: EncryptedPost[] = []
      for (const envelope of locked) {
        if (await postIsRetracted(envelope, knownTombstones)) continue
        if (retractedCids.has(envelope.cid)) {
          const statement = await client
            .fetchRetract(envelope.cid)
            .catch(() => null)
          if (
            statement &&
            (await statementRetractsPost(statement, envelope))
          ) {
            learnedLocked.push(statement)
            continue
          }
        }
        visibleLocked.push(envelope)
      }
      if (learnedLocked.length > 0) {
        rememberCachedRetracts(localStorage, learnedLocked)
      }
      // One record for both kinds: applyPosts already observed the
      // open posts into it, so envelopes join that record instead
      // of overwriting it with a posts-free one.
      const lockedRecord = observePosts(
        observePosts(firstSeen, union),
        visibleLocked,
      )
      if (lockedRecord !== firstSeen) {
        setFirstSeen(lockedRecord)
        saveFirstSeen(localStorage, lockedRecord)
      }
      const orderedLocked = mergeEncryptedPosts(
        [],
        visibleLocked,
        lockedRecord,
      )
      applyEncryptedPosts(orderedLocked)
      if (fetchedLocked !== null || visibleLocked.length !== locked.length) {
        saveCachedEncryptedPosts(localStorage, orderedLocked, lockedRecord)
      }
      // Say whose posts these are: cache-only posts this node did
      // not serve are shown from this browser's cache, and the
      // status must not credit them to the node.
      const cacheOnlyShown =
        union.length - new Set(visible.map((p) => p.cid)).size
      setNodeOk(true)
      setNodeStatus(
        t('status.connected', { n: visible.length }) +
          (cacheOnlyShown > 0
            ? t('status.cacheExtra', { n: cacheOnlyShown })
            : '') +
          (orderedLocked.length > 0
            ? t('status.locked', { n: orderedLocked.length })
            : ''),
      )
    } catch {
      setNodeOk(false)
      // No node reachable: fall back to posts this browser already
      // fetched, clearly labelled with their age. Cached posts and
      // envelopes verify on load before display, like fresh ones
      // (a forged legacy entry is dropped, not shown badged
      // invalid, and a cache holding nothing that verifies falls
      // through to the demo) — and still filtered through remembered
      // tombstones, so going offline cannot resurrect retracted
      // content from either cache. Hidden items are purged from
      // their cache; the age shown stays the original cache's,
      // not the purge's.
      const [cached, cachedLocked] = await Promise.all([
        loadVerifiedCachedPosts(localStorage, verifyPost, firstSeen),
        loadVerifiedCachedEncryptedPosts(
          localStorage,
          verifyEncryptedPost,
          firstSeen,
        ),
      ])
      const tombstones =
        loadCachedRetracts(localStorage)?.statements ?? []
      const lockedSplit = cachedLocked
        ? await withoutRetracted(cachedLocked.posts, tombstones)
        : null
      if (cachedLocked && lockedSplit) {
        applyEncryptedPosts(lockedSplit.visible)
        if (lockedSplit.hidden.length > 0) {
          saveCachedEncryptedPosts(
            localStorage,
            lockedSplit.visible,
            firstSeen,
          )
        }
      }
      if (cached) {
        const { visible, hidden } = await withoutRetracted(
          cached.posts,
          tombstones,
        )
        if (hidden.length > 0) {
          saveCachedPosts(localStorage, visible, firstSeen)
        }
        const hiddenCount =
          hidden.length + (lockedSplit?.hidden.length ?? 0)
        applyPosts(visible)
        setNodeStatus(
          t('status.offline', {
            n: visible.length,
            date: formatDate(lang, cached.savedAt / 1000),
          }) +
            (lockedSplit && lockedSplit.visible.length > 0
              ? t('status.offlineLocked', { n: lockedSplit.visible.length })
              : '') +
            (hiddenCount > 0 ? t('status.hidden', { n: hiddenCount }) : ''),
        )
      } else if (cachedLocked && lockedSplit) {
        const demo = await buildDemoPosts(lang).catch(() => [])
        applyPosts(demo)
        setNodeStatus(
          t('status.offlineDemo', {
            n: lockedSplit.visible.length,
            date: formatDate(lang, cachedLocked.savedAt / 1000),
          }) +
            (lockedSplit.hidden.length > 0
              ? t('status.hidden', { n: lockedSplit.hidden.length })
              : ''),
        )
      } else {
        const demo = await buildDemoPosts(lang).catch(() => [])
        applyPosts(demo)
        setNodeStatus(t('status.demo'))
      }
    }
  }, [effectiveNodeUrl, networkChecked, applyPosts, applyEncryptedPosts, firstSeen, lang, t])

  useEffect(() => {
    void loadPosts()
  }, [loadPosts])

  useEffect(() => {
    let cancelled = false
    void (async () => {
      const map = new Map<string, boolean>()
      for (const post of posts) {
        map.set(post.cid, await verifyPost(post))
      }
      if (!cancelled) setVerified(map)
    })()
    return () => {
      cancelled = true
    }
  }, [posts])

  useEffect(() => {
    let cancelled = false
    void (async () => {
      const map = new Map<string, boolean>()
      for (const post of encryptedPosts) {
        map.set(post.cid, await verifyEncryptedPost(post))
      }
      if (!cancelled) setEncryptedVerified(map)
    })()
    return () => {
      cancelled = true
    }
  }, [encryptedPosts])

  // Key status for the distinct authors on screen (plus your own
  // key, so the Write tab keeps showing its remembered status),
  // bounded and best-effort, never blocking the feed. First seed
  // from the revocation cache — statements this browser verified
  // on earlier loads, re-verified now — so authors who appear only
  // from the offline post/envelope caches keep their banner
  // before, and without, any node answer. Then ask the node:
  // verified statements join the cache and the status resolves
  // from the remembered+fresh merged set, so a failed or empty
  // fetch erases nothing and a node that has not seen the newest
  // statement cannot downgrade a remembered newer one. No banner
  // means no verified statement seen here, never proof the key is
  // active. Keyed on the posts, not the node URL, so typing a
  // node address does not refetch per keystroke; a refresh reloads
  // the posts and this runs again against the new node.
  useEffect(() => {
    let cancelled = false
    void (async () => {
      const authors = [
        ...new Set([...posts, ...encryptedPosts].map((p) => p.author)),
      ].slice(0, 50)
      if (identity && !authors.includes(identity.publicKeyHex)) {
        authors.push(identity.publicKeyHex)
      }
      if (authors.length === 0) return
      const remembered =
        loadCachedRevocations(localStorage)?.statements ?? []
      const seeded = await Promise.all(
        authors.map(async (author) => {
          const status = await rememberedKeyStatus(author, remembered)
          return status ? ([author, status] as const) : null
        }),
      )
      if (cancelled) return
      applyKeyStatuses(
        seeded.filter(
          (entry): entry is readonly [string, KeyStatus] => entry !== null,
        ),
      )
      if (!networkChecked) return
      const client = new NodeClient(effectiveNodeUrl)
      const entries = await Promise.all(
        authors.map(async (author) => {
          try {
            const statements = await client.fetchRevocation(author)
            if (!statements || statements.length === 0) return null
            const status = await learnedKeyStatus(
              author,
              statements,
              remembered,
            )
            return status ? ([author, status] as const) : null
          } catch {
            return null
          }
        }),
      )
      if (cancelled) return
      applyKeyStatuses(
        entries.filter(
          (entry): entry is readonly [string, KeyStatus] => entry !== null,
        ),
      )
    })()
    return () => {
      cancelled = true
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [posts, encryptedPosts, identity?.publicKeyHex, networkChecked, effectiveNodeUrl])

  // Seed the tip profiles of the distinct authors on screen
  // (plus your own key) from the tip cache — profiles this
  // browser verified on earlier loads, re-verified now — so
  // authors who appear only from the offline post/envelope caches
  // keep their "tip author" panel (or their retraction warning)
  // before, and without, any node answer. Live answers are merged
  // when a panel is opened (PostMeta) and when you publish your
  // own profile, through the same no-downgrade rule, so a failed
  // or empty fetch erases nothing and a stale node cannot
  // resurrect retracted addresses. No panel content means no
  // verified profile seen here, never proof the author published
  // none.
  useEffect(() => {
    let cancelled = false
    void (async () => {
      const authors = [
        ...new Set([...posts, ...encryptedPosts].map((p) => p.author)),
      ].slice(0, 50)
      if (identity && !authors.includes(identity.publicKeyHex)) {
        authors.push(identity.publicKeyHex)
      }
      if (authors.length === 0) return
      const remembered =
        loadCachedTipProfiles(localStorage)?.profiles ?? []
      if (remembered.length === 0) return
      const seeded = await Promise.all(
        authors.map(async (author) => {
          const profile = await rememberedTipProfile(author, remembered)
          return profile ? ([author, profile] as const) : null
        }),
      )
      if (cancelled) return
      applyTipProfiles(
        seeded.filter(
          (entry): entry is readonly [string, TipProfile] => entry !== null,
        ),
      )
    })()
    return () => {
      cancelled = true
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [posts, encryptedPosts, identity?.publicKeyHex])

  const visiblePosts = useMemo(() => {
    return posts.filter((p) => {
      if (blocked.has(p.author)) return false
      if (showFollowedOnly && !follows.has(p.author)) return false
      return true
    })
  }, [posts, blocked, follows, showFollowedOnly])

  // Full-text search runs locally, over the posts already fetched — no
  // server is asked. An empty query shows the feed as usual.
  const searchedPosts = useMemo(() => {
    if (!activeQuery.trim()) return visiblePosts
    // Score ties break by effective time from the reader's local
    // first-seen record, so a future-dated post cannot win a
    // search tie over earlier arrivals (docs/RELIABLE_TIME.md).
    return searchPosts(visiblePosts, activeQuery, undefined, firstSeen).map(
      (r) => r.post,
    )
  }, [visiblePosts, activeQuery, firstSeen])

  // Locked posts are listed separately, below the feed. Search never
  // touches a ciphertext: it matches the plaintext title and tags
  // only, in this browser, with the same query language and ranking
  // as open posts (accent-insensitive terms, quoted phrases, prefix
  // terms) — one search box, one meaning.
  const visibleLocked = useMemo(() => {
    const eligible = encryptedPosts.filter((p) => {
      if (blocked.has(p.author)) return false
      if (showFollowedOnly && !follows.has(p.author)) return false
      return true
    })
    if (!activeQuery.trim()) return eligible
    return searchEncryptedPosts(eligible, activeQuery, undefined, firstSeen).map(
      (r) => r.post,
    )
  }, [encryptedPosts, blocked, follows, showFollowedOnly, activeQuery, firstSeen])

  const toggleFollow = (author: string) => {
    setFollows((prev) => {
      const next = new Set(prev)
      if (next.has(author)) next.delete(author)
      else next.add(author)
      saveAuthorSet(localStorage, FOLLOWS_KEY, next)
      return next
    })
  }

  const toggleBlock = (author: string) => {
    setBlocked((prev) => {
      const next = new Set(prev)
      if (next.has(author)) next.delete(author)
      else next.add(author)
      saveAuthorSet(localStorage, BLOCKED_KEY, next)
      return next
    })
  }

  const handleCreateIdentity = () => {
    const created = generateIdentity()
    const saved = saveIdentity(localStorage, created)
    setIdentity(created)
    setRecoveryCopied(false)
    applyDraftFor(created.publicKeyHex)
    setNotice(saved ? t('notice.idCreated') : t('notice.idSession'))
  }

  const handleForgetIdentity = () => {
    // Two-step confirm: forgetting is irreversible in this browser,
    // and without an offline backup the pseudonym is gone for good.
    if (!forgetArmed) {
      setForgetArmed(true)
      return
    }
    if (!forgetIdentity(localStorage)) {
      setForgetArmed(false)
      setNotice(t('notice.forgetFailed'))
      return
    }
    setIdentity(null)
    applyDraftFor(null)
    setForgetArmed(false)
    setNotice(t('notice.forgotten'))
  }

  // A typed key is never adopted silently. The CS1 form's checker
  // refuses a wrong character outright; an old raw key has no
  // checker, so the person is asked "this key opens anon-XXXX —
  // is that you?" first. Replacing a loaded identity is stated in
  // the same confirmation.
  const handleImportIdentity = () => {
    setImportError(null)
    try {
      setPendingImport(parseRecoveryKey(importKey))
    } catch (error) {
      setPendingImport(null)
      setImportError(
        t(
          error instanceof RecoveryKeyError && error.reason === 'checksum'
            ? 'identity.keyChecksum'
            : 'identity.keyShape',
        ),
      )
    }
  }

  const confirmPendingImport = () => {
    if (!pendingImport) return
    const imported = pendingImport.identity
    const saved = saveIdentity(localStorage, imported)
    setIdentity(imported)
    applyDraftFor(imported.publicKeyHex)
    setImportKey('')
    setPendingImport(null)
    setForgetArmed(false)
    setShowKey(false)
    setNotice(
      saved
        ? t('notice.imported', { pseudonym: imported.pseudonym })
        : t('notice.importedSession', { pseudonym: imported.pseudonym }),
    )
  }

  const handlePublish = async () => {
    if (!identity) {
      setPublishMessage(t('notice.needIdentity'))
      return
    }
    if (!title.trim() || !body.trim()) {
      setPublishMessage(t('notice.needTitleBody'))
      return
    }
    // Protocol limits are checked here, in the open, before signing —
    // never discovered as a silent refusal after the draft is gone.
    const tagList = tags.split(',').map((t) => t.trim()).filter(Boolean)
    const bodyBytes = new TextEncoder().encode(body).length
    const bodyLimit = encryptPost ? MAX_CIPHERTEXT_BYTES : MAX_BODY_BYTES
    if (title.trim().length > MAX_TITLE_CHARS) {
      setPublishMessage(t('notice.titleLimit', { n: title.trim().length, max: MAX_TITLE_CHARS }))
      return
    }
    if (bodyBytes > bodyLimit) {
      setPublishMessage(
        t('notice.bodyLimit', {
          n: bodyBytes.toLocaleString(localeOf(lang)),
          max: bodyLimit.toLocaleString(localeOf(lang)),
          kind: t(encryptPost ? 'write.bodyKindEncrypted' : 'write.bodyKind'),
        }),
      )
      return
    }
    if (tagList.length > MAX_TAGS || tagList.some((t) => t.length > MAX_TAG_CHARS)) {
      setPublishMessage(t('notice.tagsLimit', { max: MAX_TAGS, chars: MAX_TAG_CHARS }))
      return
    }
    if (new Set(tagList).size !== tagList.length) {
      setPublishMessage(t('notice.tagsDup'))
      return
    }
    setPublishMessage(null)
    setPublishing(true)
    try {
      if (encryptPost) {
        // The body is encrypted locally with a fresh random key; only
        // the signed envelope travels to the node. The key is shown
        // once below — save it now, it is never stored or sent.
        const { post, key } = await createEncryptedPost(identity, title, body, tagList)
        const client = new NodeClient(effectiveNodeUrl)
        // Confirmed means read back from the node: a node answers
        // "stored" even when its quota silently drops the envelope,
        // so anything less than a read-back keeps the draft.
        const result = await client.publishEncrypted(post)
        // The key is shown either way — it is the only copy, and the
        // envelope may exist on the node even when confirmation
        // failed on the way back.
        setPublishedKey(keyToHex(key))
        setKeyCopied(false)
        if (result.confirmed) {
          // Your own confirmed envelope joins the offline cache too
          // (ciphertext only — the key below is still shown once
          // and stored nowhere), so it stays unlockable here offline.
          const nextLocked = mergeEncryptedPosts(encryptedPosts, [post], firstSeen)
          applyEncryptedPosts(nextLocked)
          saveCachedEncryptedPosts(localStorage, nextLocked, firstSeen)
          setEncryptedVerified((prev) => new Map(prev).set(post.cid, true))
          setTitle('')
          setBody('')
          setTags('')
          setDraftRestored(false)
          setPublishMessage(t('notice.encPublished'))
        } else if (result.status === null) {
          setPublishMessage(t('notice.encNoNode'))
        } else if (result.error) {
          setPublishMessage(t('notice.encRefused', { error: plainNodeError(t, result.status, result.error) }))
        } else {
          setPublishMessage(t('notice.encNotHeld'))
        }
        // Stay on the Write tab: the key box below is the only copy.
        return
      }
      const post = await createPost(
        identity,
        title,
        body,
        tagList,
      )
      const client = new NodeClient(effectiveNodeUrl)
      // Confirmed means read back from the node. A node answers
      // "stored" even when its anti-spam quota silently drops the
      // post, so the draft is cleared — and "published" claimed —
      // only when the node provably holds the exact signed post.
      const result = await client.publish(post)
      if (!result.confirmed) {
        if (result.status === null) {
          setPublishMessage(t('notice.pubNoNode'))
        } else if (result.error) {
          setPublishMessage(t('notice.pubRefused', { error: plainNodeError(t, result.status, result.error) }))
        } else {
          setPublishMessage(t('notice.pubNotHeld'))
        }
        return
      }
      const next = applyPosts([post, ...posts])
      // Your own confirmed post joins the offline cache too, so it
      // stays readable here even if the node later goes away.
      saveCachedPosts(localStorage, next, observePosts(firstSeen, next))
      setVerified((prev) => new Map(prev).set(post.cid, true))
      setTitle('')
      setBody('')
      setTags('')
      setDraftRestored(false)
      setNotice(t('notice.published'))
      setTab('read')
    } catch (error) {
      // Signing/encryption itself failed (for example a body that
      // seals past the ciphertext cap): say so, keep the draft.
      setPublishMessage(
        t('notice.publishFailed', {
          error: error instanceof Error ? error.message : t('notice.signFailed'),
        }),
      )
    } finally {
      setPublishing(false)
    }
  }

  const handleAddTipAddress = () => {
    const candidate: TipAddress[] = [
      ...tipList,
      {
        network: tipNetwork,
        address: tipAddress,
        ...(tipLabel.trim() ? { label: tipLabel.trim() } : {}),
      },
    ]
    const error = validateTipAddresses(candidate)
    if (error) {
      setNotice(t('notice.tipRejected', { error }))
      return
    }
    setTipList(candidate)
    setTipAddress('')
    setTipLabel('')
  }

  const handleRemoveTipAddress = (index: number) => {
    setTipList((prev) => prev.filter((_, i) => i !== index))
  }

  // The node answers every valid profile alike (no oracle for a
  // deletion or for the stored profile's age), so "published" is
  // only claimed after reading the exact signed profile back —
  // publishTips does that read-back whatever the POST answered,
  // so a retraction that landed before its answer was lost
  // still confirms instead of falsely reporting the old
  // addresses as still served. That read-back is also the only
  // path that remembers your own profile (or retraction) in
  // the tip cache: signing locally is never remembered on its
  // own, only the exact profile a node served back and this
  // browser verified — the same rule as your own revocation
  // statement and retract tombstone. So an unaccepted
  // retraction never hides your old addresses here while nodes
  // still serve them.
  const publishTipsConfirmed = async (profile: TipProfile): Promise<boolean> => {
    const client = new NodeClient(effectiveNodeUrl)
    const verified = await client.publishTips(profile).catch(() => null)
    if (verified === null) return false
    rememberCachedTipProfiles(localStorage, [verified])
    applyTipProfiles([[profile.author, verified] as const])
    return true
  }

  const handlePublishTips = async () => {
    if (!identity) {
      setNotice(t('notice.needIdentity'))
      return
    }
    if (tipList.length === 0) return
    setPublishingTips(true)
    try {
      const profile = await createTipProfile(identity, tipList)
      const confirmed = await publishTipsConfirmed(profile)
      setNotice(
        confirmed
          ? t('notice.tipsPublished', { pseudonym: identity.pseudonym })
          : t('notice.tipsUnconfirmed'),
      )
    } finally {
      setPublishingTips(false)
    }
  }

  const handleRetractTips = async () => {
    if (!identity) {
      setNotice(t('notice.needIdentity'))
      return
    }
    if (!retractTipsArmed) {
      setRetractTipsArmed(true)
      return
    }
    setRetractTipsArmed(false)
    setPublishingTips(true)
    try {
      // An empty signed profile, newer than the one it replaces:
      // nodes that store it stop serving the old addresses, and
      // replaying the old profile cannot resurrect them there.
      const profile = await createTipProfile(identity, [])
      const confirmed = await publishTipsConfirmed(profile)
      if (confirmed) setTipList([])
      setNotice(confirmed ? t('notice.tipsRetracted') : t('notice.tipsRetractUnconfirmed'))
    } finally {
      setPublishingTips(false)
    }
  }

  // After publishing a statement, re-read our own status from the
  // node and resolve it locally, so the banner state shown here is
  // the verified one. This read-back is also the only path that
  // remembers our own commitment/revoke in the revocation cache:
  // signing locally is never remembered on its own, only what a
  // node accepted and this browser read back and verified — the
  // same rule as your own retract tombstone. Best-effort: a
  // failure or an empty answer leaves the old state standing.
  const refreshOwnKeyStatus = async (author: string) => {
    try {
      const client = new NodeClient(effectiveNodeUrl)
      const statements = await client.fetchRevocation(author)
      if (statements && statements.length > 0) {
        const remembered =
          loadCachedRevocations(localStorage)?.statements ?? []
        const status = await learnedKeyStatus(
          author,
          statements,
          remembered,
        )
        if (status) applyKeyStatuses([[author, status] as const])
      }
    } catch {
      // The statement may still be replicating; the next feed load
      // checks again.
    }
  }

  const parseRevocationSeq = (): number | null => {
    const seq = Number(revocationSeq)
    if (!Number.isSafeInteger(seq) || seq < 1) {
      setNotice(t('notice.seqInvalid'))
      return null
    }
    return seq
  }

  const handlePublishCommitment = async () => {
    if (!identity) {
      setNotice(t('notice.needIdentity'))
      return
    }
    const seq = parseRevocationSeq()
    if (seq === null) return
    setPublishingRevocation(true)
    try {
      const statement = await createCommitStatement(identity, successorKey, seq)
      const client = new NodeClient(effectiveNodeUrl)
      const ok = await client.publishRevocation(statement).catch(() => false)
      if (ok) await refreshOwnKeyStatus(identity.publicKeyHex)
      setNotice(ok ? t('notice.commitOk', { seq }) : t('notice.statementUnconfirmed'))
    } catch (error) {
      setNotice(t('notice.commitRejected', { error: error instanceof Error ? error.message : t('notice.invalidInput') }))
    } finally {
      setPublishingRevocation(false)
    }
  }

  const handleRevokeKey = async () => {
    if (!identity) {
      setNotice(t('notice.needIdentity'))
      return
    }
    // Two-step confirm: the first click arms, the second signs and
    // publishes. A revoke is terminal — no statement can undo it.
    if (!revokeArmed) {
      setRevokeArmed(true)
      return
    }
    const seq = parseRevocationSeq()
    if (seq === null) return
    setPublishingRevocation(true)
    try {
      const successor = successorKey.trim() ? successorKey : null
      const statement = await createRevokeStatement(identity, successor, seq)
      const client = new NodeClient(effectiveNodeUrl)
      const ok = await client.publishRevocation(statement).catch(() => false)
      if (ok) await refreshOwnKeyStatus(identity.publicKeyHex)
      setNotice(
        ok
          ? successor
            ? t('notice.revokedRotated', { seq })
            : t('notice.revoked', { seq })
          : t('notice.statementUnconfirmed'),
      )
    } catch (error) {
      setNotice(t('notice.revokeRejected', { error: error instanceof Error ? error.message : t('notice.invalidInput') }))
    } finally {
      setPublishingRevocation(false)
      setRevokeArmed(false)
    }
  }

  const handleRetract = async (post: { cid: string; author: string }) => {
    if (!identity || identity.publicKeyHex !== post.author) return
    const locked = post.cid.startsWith('cs1-enc-')
    // Two-step confirm: the first click arms, the second signs and
    // publishes. A tombstone cannot be unsigned, even though it
    // cannot erase copies already downloaded either.
    if (retractArmedCid !== post.cid) {
      setRetractArmedCid(post.cid)
      return
    }
    setRetractingCid(post.cid)
    try {
      const statement = await createRetractStatement(identity, post.cid)
      const client = new NodeClient(effectiveNodeUrl)
      const ok = await client.publishRetract(statement).catch(() => false)
      if (ok) {
        // Remember your own tombstone too, so this browser keeps
        // hiding the post even if a later node still serves it.
        // Only after a node confirms holding an author-signed
        // tombstone for this CID (publishRetract reads it back —
        // a 200 alone can mean the node holds only a stranger's
        // pre-tombstone): caching an unconfirmed tombstone would
        // hide the post here on the next load — and with it the
        // retract control needed to retry publishing — while
        // claiming nothing about the network.
        rememberCachedRetracts(localStorage, [statement])
        if (locked) {
          const remainingLocked = encryptedPosts.filter(
            (p) => p.cid !== post.cid,
          )
          applyEncryptedPosts(remainingLocked)
          saveCachedEncryptedPosts(
            localStorage,
            remainingLocked,
            firstSeen,
          )
        } else {
          const remaining = posts.filter((p) => p.cid !== post.cid)
          const ordered = applyPosts(remaining)
          saveCachedPosts(
            localStorage,
            ordered,
            observePosts(firstSeen, ordered),
          )
          if (selected?.cid === post.cid) setSelected(null)
        }
        setNotice(locked ? t('notice.retractOkLocked') : t('notice.retractOk'))
        // The counter on screen must not keep counting the text
        // that just left: re-read the truth.
        void loadPosts()
      } else {
        setNotice(t('notice.retractUnconfirmed'))
      }
    } catch (error) {
      setNotice(t('notice.retractRejected', { error: error instanceof Error ? error.message : t('notice.invalidInput') }))
    } finally {
      setRetractingCid(null)
      setRetractArmedCid(null)
    }
  }


  // One act in the network panel. The backend answers with the
  // whole status or a named error code; every code becomes a
  // sentence a person can act on (lib/i18n.ts), never a raw code
  // on screen. Adding a node tests it at once (sync_now) and a
  // sync reports each node as it really answered — a failure is
  // never announced in green, and an unanswered node is never
  // called connected. The /app/network contract is unchanged.
  const runNetwork = async (
    action: NetworkAction,
    url: string | undefined,
    successKey?: MessageKey,
  ): Promise<NetworkStatus | null> => {
    setNetworkBusy(action)
    setNetworkMessage(null)
    try {
      const result = await postNetwork(action, url)
      if (result.ok) {
        setNetwork(result.status)
        if (successKey) setNetworkMessage({ kind: 'ok', text: t(successKey) })
        return result.status
      }
      setNetworkMessage({
        kind: 'error',
        text: t(`network.error.${result.errorCode}` as MessageKey),
      })
      const fresh = await fetchNetwork()
      if (fresh) setNetwork(fresh)
      return null
    } finally {
      setNetworkBusy(null)
    }
  }

  const peerAnswered = (peer: NetworkStatus['peers'][number]) =>
    Boolean(peer.last_sync) && !peer.last_error

  const reportSync = (status: NetworkStatus) => {
    const bad = status.peers.filter((peer) => !peerAnswered(peer))
    if (status.peers.length > 0 && bad.length === 0) {
      setNetworkMessage({
        kind: 'ok',
        text: t('network.syncAllOk', { n: status.peers.length }),
      })
      return
    }
    const lines = status.peers.map((peer) =>
      peerAnswered(peer)
        ? t('network.lineOk', { url: peer.url })
        : peer.last_error
          ? t('network.lineBad', {
              url: peer.url,
              error: peerProblem(t, peer.last_error),
            })
          : t('network.lineNever', { url: peer.url }),
    )
    setNetworkMessage({
      kind: 'error',
      text: [t('network.syncProblems'), ...lines].join('\n'),
    })
  }

  const syncNow = async () => {
    setNetworkPhase('sync')
    const status = await runNetwork('sync_now', undefined)
    setNetworkPhase(null)
    if (status) {
      reportSync(status)
      void loadPosts()
    }
  }

  const addPeer = async () => {
    const raw = peerUrl.trim()
    if (!raw) return
    // A missing scheme is completed out loud, never silently:
    // https for a public name, http only for this machine / a LAN.
    let candidate = raw
    let note = ''
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
      const local = /^(localhost|127\.|192\.168\.|10\.|\[::1\])([:/]|$)/i.test(raw)
      candidate = `${local ? 'http' : 'https'}://${raw}`
    }
    const normalized = normalizeNodeUrl(candidate)
    if (normalized === null) {
      setNetworkMessage({ kind: 'error', text: t('network.error.invalid_url') })
      return
    }
    if (candidate !== raw) note = t('network.schemeAdded', { url: normalized })
    setPeerUrl(normalized)
    const added = await runNetwork('add_peer', normalized)
    if (!added) return
    setPeerUrl('')
    setNetworkPhase('testing')
    const synced = await runNetwork('sync_now', undefined)
    setNetworkPhase(null)
    const status = synced ?? added
    const peer =
      status.peers.find((x) => normalizeNodeUrl(x.url) === normalized) ??
      status.peers[status.peers.length - 1]
    if (peer && peerAnswered(peer)) {
      setNetworkMessage({
        kind: 'ok',
        text: note + t('network.addedOk', { url: normalized }),
      })
    } else if (peer?.last_error) {
      setNetworkMessage({
        kind: 'error',
        text:
          note +
          t('network.addedBad', {
            url: normalized,
            error: peerProblem(t, peer.last_error),
          }),
      })
    } else {
      setNetworkMessage({
        kind: 'error',
        text: note + t('network.addedUnknown', { url: normalized }),
      })
    }
    void loadPosts()
  }

  const copyRecoveryKey = () => {
    if (!identity) return
    void navigator.clipboard
      .writeText(formatRecoveryKey(identity))
      .then(() => setRecoveryCopied(true))
      .catch(() => setNotice(t('notice.copyKeyFailed')))
  }

  const downloadText = (name: string, text: string, type: string) => {
    const url = URL.createObjectURL(new Blob([text], { type }))
    const a = document.createElement('a')
    a.href = url
    a.download = name
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  const keyFileText = () =>
    identity
      ? t('key.file', {
          pseudonym: identity.pseudonym,
          key: formatRecoveryKey(identity),
        })
      : ''

  const downloadRecoveryKey = () => {
    if (identity)
      downloadText(
        `cypherstack-chave-${identity.pseudonym}.txt`,
        keyFileText(),
        'text/plain;charset=utf-8',
      )
  }

  const printRecoveryKey = () => {
    if (!identity) return
    const win = window.open('', '_blank')
    if (!win) {
      setNotice(t('key.printBlocked'))
      return
    }
    // Only our own hex/pseudonym and fixed copy reach this page.
    const esc = keyFileText()
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
    win.document.write(
      `<!doctype html><title>CypherStack</title><pre style="font:16px/1.7 ui-monospace,Consolas,monospace;white-space:pre-wrap;max-width:42rem;margin:3rem auto">${esc}</pre>`,
    )
    win.document.close()
    win.focus()
    win.print()
  }

  const copyInvite = () => {
    if (!identity) return
    void navigator.clipboard
      .writeText(t('bridge.inviteText', { pseudonym: identity.pseudonym }))
      .then(() => setInviteCopied(true))
      .catch(() => setNotice(t('notice.copyKeyFailed')))
  }

  const exportWork = () => {
    if (!identity) return
    // Parts, never one unbounded file: each part stays inside both
    // import limits (lib/archive.ts), so the program can always
    // restore what it exported, and the compact serialization is
    // the one those limits were measured against — indentation
    // must not decide whether a backup fits.
    const parts = buildArchiveParts(identity, posts, encryptedPosts)
    const total = parts.reduce(
      (n, part) => n + part.posts.length + part.encrypted_posts.length,
      0,
    )
    if (total === 0) {
      setWorkMessage(t('work.none'))
      return
    }
    parts.forEach((part, index) => {
      const suffix =
        parts.length > 1 ? `-parte-${index + 1}-de-${parts.length}` : ''
      downloadText(
        `cypherstack-obra-${identity.pseudonym}${suffix}.json`,
        serializeArchive(part),
        'application/json',
      )
    })
    // Several downloads at once may need the person's permission,
    // so say how many files to expect and to check they all landed.
    setWorkMessage(
      parts.length > 1 ? t('work.exportedParts', { n: parts.length }) : null,
    )
  }

  // Import verifies every signature (lib/archive.ts) and honors
  // remembered tombstones — but a verified signature proves
  // authorship, not welcome. A file carrying anyone else's texts,
  // or more than the bounded offline cache holds, waits for an
  // explicit yes first: merging it can push the oldest texts kept
  // here out of the cache (a few hundred genuinely signed spam
  // texts once replaced the whole cache), and everything in it is
  // offered to the node this program uses. Only the person's own
  // texts, within the caps, import straight away.
  const importWork = async (file: File) => {
    // A newly chosen file supersedes one still waiting for a yes.
    setPendingWorkImport(null)
    // Busy from the first moment: checking a large file's
    // signatures takes a while, and a mute screen reads as stuck.
    setWorkImporting({ done: 0, total: 0 })
    setWorkMessage(null)
    try {
      if (file.size > MAX_ARCHIVE_BYTES) throw new Error('too large')
      const work = await parseArchive(await file.text())
      const tombstones = loadCachedRetracts(localStorage)?.statements ?? []
      const kept = (await withoutRetracted(work.posts, tombstones)).visible
      const keptLocked = (
        await withoutRetracted(work.encryptedPosts, tombstones)
      ).visible
      const authors = new Set(
        [...kept, ...keptLocked].map((post) => post.author),
      )
      const postTotal = new Set(
        [...posts, ...kept].map((post) => post.cid),
      ).size
      const lockedTotal = new Set(
        [...encryptedPosts, ...keptLocked].map((post) => post.cid),
      ).size
      const needsConfirmation =
        kept.length + keptLocked.length > 0 &&
        ([...authors].some((author) => author !== identity?.publicKeyHex) ||
          postTotal > MAX_CACHED_POSTS ||
          lockedTotal > MAX_CACHED_ENCRYPTED)
      if (needsConfirmation) {
        setWorkMessage(null)
        setWorkImporting(null)
        setPendingWorkImport({
          kept,
          keptLocked,
          refused: work.refused,
          authors: authors.size,
        })
        return
      }
      await applyWorkImport(kept, keptLocked, work.refused)
    } catch {
      setWorkImporting(null)
      setWorkMessage(t('work.failed'))
    }
  }

  // The merging half of an import, reached only straight away for
  // the person's own texts within the caps, or after the explicit
  // yes above. Keeps the texts here whatever the node says, and
  // offers them to the node counted (lib/workImport.ts): this
  // program's own import door when the node is this computer's,
  // which answers new / already there / refused per text instead
  // of dropping a restore at the public anti-spam quota in
  // silence, and the public publish door with its read-back
  // counted anywhere else. The message says how many of how many
  // the node actually holds; a text it did not keep lives only in
  // this browser's bounded cache and syncs nowhere, and calling
  // that "imported" was the lie this replaced. A cache save that
  // fails (quota, blocked storage) is said in the open too: the
  // texts show now, but may not survive closing the program.
  const applyWorkImport = async (
    kept: Post[],
    keptLocked: EncryptedPost[],
    refused: number,
  ) => {
    const merged = unionPosts(posts, kept, firstSeen)
    const ordered = applyPosts(merged)
    const postsSaved = saveCachedPosts(
      localStorage,
      ordered,
      observePosts(firstSeen, merged),
    )
    const locked = mergeEncryptedPosts(encryptedPosts, keptLocked, firstSeen)
    applyEncryptedPosts(locked)
    const lockedSaved = saveCachedEncryptedPosts(localStorage, locked, firstSeen)
    const total = kept.length + keptLocked.length
    setWorkImporting({ done: 0, total })
    try {
      const outcome = await sendWorkImport(
        new NodeClient(effectiveNodeUrl),
        kept,
        keptLocked,
        {
          ownOrigin: isOwnOriginNode(effectiveNodeUrl),
          onProgress: (done) => setWorkImporting({ done, total }),
        },
      )
      setWorkMessage(
        (total === 0
          ? t('work.imported', { n: 0 })
          : t('work.importedNode', { n: outcome.kept, total }) +
            (outcome.alreadyPresent > 0
              ? t('work.alreadyPresent', { n: outcome.alreadyPresent })
              : '') +
            (outcome.notKept > 0
              ? t('work.notKept', { n: outcome.notKept })
              : t('work.importedDone'))) +
          (refused > 0 ? t('work.refused', { n: refused }) : '') +
          (!postsSaved || !lockedSaved ? t('work.cacheFailed') : ''),
      )
    } finally {
      setWorkImporting(null)
    }
  }

  // Advanced only: point the reader at another node, or come back
  // to this computer's own. Only a well-formed address is ever
  // persisted (lib/nodeUrl.ts); an invalid edit changes nothing.
  const applyNodeDraft = () => {
    const normalized = normalizeNodeUrl(nodeDraft ?? nodeUrl)
    if (normalized === null) {
      setNotice(t('advanced.nodeInvalid'))
      return
    }
    setNodeUrl(normalized)
    setNodeDraft(null)
    saveNodeUrl(localStorage, normalized)
    setNotice(t('advanced.nodeSaved'))
  }

  const resetNode = () => {
    const own = defaultNodeUrl()
    setNodeUrl(own)
    setNodeDraft(null)
    // Forget the explicit choice rather than persisting today's
    // origin: the default must stay "wherever this program is
    // served from", even if that changes.
    try {
      localStorage.removeItem(NODE_URL_KEY)
    } catch {
      // Blocked storage: this session still uses the own node.
    }
    setNotice(t('advanced.nodeSaved'))
  }

  const go = (next: Tab) => {
    setSelected(null)
    setNotice(null)
    setTab(next)
  }

  // Draft size against the protocol limits, shown live under the
  // form so a limit is never discovered by silent refusal.
  const draftTagList = tags.split(',').map((t) => t.trim()).filter(Boolean)
  const draftBodyBytes = new TextEncoder().encode(body).length
  const draftBodyLimit = encryptPost ? MAX_CIPHERTEXT_BYTES : MAX_BODY_BYTES
  const draftOverLimit =
    title.trim().length > MAX_TITLE_CHARS ||
    draftBodyBytes > draftBodyLimit ||
    draftTagList.length > MAX_TAGS ||
    draftTagList.some((t) => t.length > MAX_TAG_CHARS) ||
    new Set(draftTagList).size !== draftTagList.length

  const feedTab = tab === 'read' || tab === 'following' || tab === 'search'
  const navItems: Array<{ tab: Tab; label: MessageKey; icon: IconName }> = [
    { tab: 'read', label: 'nav.read', icon: 'book' },
    { tab: 'following', label: 'nav.following', icon: 'people' },
    { tab: 'search', label: 'nav.search', icon: 'search' },
    { tab: 'write', label: 'nav.write', icon: 'pen' },
    // The network panel exists only where the embedded backend
    // answers /app/network; elsewhere it is not a dead door.
    ...(network
      ? [{ tab: 'network' as Tab, label: 'nav.network' as MessageKey, icon: 'network' as IconName }]
      : []),
    { tab: 'identity', label: 'nav.identity', icon: 'key' },
  ]

  const keyActions = (
    <div className="actions">
      <button className="btn" onClick={copyRecoveryKey}>
        {recoveryCopied ? t('welcome.keyCopied') : t('welcome.copyKey')}
      </button>
      <button className="btn" onClick={downloadRecoveryKey}>
        {t('key.download')}
      </button>
      <button className="btn" onClick={printRecoveryKey}>
        {t('key.print')}
      </button>
    </div>
  )

  // The bridge to a reader, with real doors only: the node guide,
  // the public Discussions, the site, and an invitation a person
  // can paste anywhere. No live network is claimed.
  const bridgeSection = (
    <section className="bridge">
      <h2>{t('bridge.title')}</h2>
      <p className="hint">{t('bridge.body')}</p>
      <ol className="bridge-steps">
        <li>{t('bridge.step1')}</li>
        <li>{t('bridge.step2')}</li>
        <li>{t('bridge.step3')}</li>
      </ol>
      <div className="actions">
        <a className="btn" href={NODE_GUIDE_URL} target="_blank" rel="noreferrer">
          {t('bridge.guide')}
        </a>
        <a className="btn" href={DISCUSSIONS_URL} target="_blank" rel="noreferrer">
          {t('bridge.discussions')}
        </a>
        <a className="btn ghost" href={SITE_URL} target="_blank" rel="noreferrer">
          {t('bridge.site')}
        </a>
      </div>
      {identity ? (
        <div className="actions">
          <button className="btn primary" onClick={copyInvite}>
            {inviteCopied ? t('bridge.inviteCopied') : t('bridge.invite')}
          </button>
          <span className="muted-small">{identity.pseudonym}</span>
        </div>
      ) : (
        <p className="hint">{t('bridge.noIdentity')}</p>
      )}
    </section>
  )

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <img className="brand-logo" src={logoUrl} alt="" />
          <div>
            <span className="brand-name">CypherStack</span>
            <span className="brand-tagline">{t('brand.tagline')}</span>
          </div>
        </div>
        <nav className="nav" aria-label="CypherStack">
          {navItems.map((item) => (
            <button
              key={item.tab}
              className={tab === item.tab ? 'active' : ''}
              aria-current={tab === item.tab ? 'page' : undefined}
              onClick={() => go(item.tab)}
            >
              <Icon name={item.icon} />
              <span>{t(item.label)}</span>
              {item.tab === 'network' && network?.enabled && (
                <span className="nav-dot" aria-hidden="true" />
              )}
            </button>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="sidebar-you">
            <span className="sidebar-you-label">{t('nav.you')}</span>
            {identity ? (
              <button className="sidebar-pseudonym" onClick={() => go('identity')}>
                {identity.pseudonym}
              </button>
            ) : (
              <>
                <span className="sidebar-none">{t('nav.noIdentity')}</span>
                <button
                  className="btn primary small"
                  onClick={() => {
                    setWelcomeDone(false)
                    go('welcome')
                  }}
                >
                  {t('nav.createIdentity')}
                </button>
              </>
            )}
          </div>
          <div className="lang-switch" role="group" aria-label={t('lang.label')}>
            <button
              className={lang === 'pt' ? 'active' : ''}
              aria-pressed={lang === 'pt'}
              onClick={() => changeLang('pt')}
            >
              Português
            </button>
            <button
              className={lang === 'en' ? 'active' : ''}
              aria-pressed={lang === 'en'}
              onClick={() => changeLang('en')}
            >
              English
            </button>
          </div>
        </div>
      </aside>

      <div className="main-col">
        {notice && (
          <div className="notice" role="status">
            <p>{notice}</p>
            <button
              className="notice-close"
              aria-label={t('common.close')}
              onClick={() => setNotice(null)}
            >
              ×
            </button>
          </div>
        )}

        {localOnlyWarning && (
          <p className="local-only" role="status">
            {t('network.localOnly', { url: nodeUrl })}
          </p>
        )}

        {tab === 'welcome' && (
          <main className="welcome">
            {welcomeDone && identity ? (
              <>
                <p className="eyebrow">{t('welcome.eyebrow')}</p>
                <h1>{t('welcome.doneTitle', { pseudonym: identity.pseudonym })}</h1>
                <p className="lede">{t('welcome.doneBody')}</p>
                <p className="hint">{t('identity.penName')}</p>
                <section className="key-card">
                  <h2>{t('welcome.backupTitle')}</h2>
                  <p>
                    {t('welcome.backupBody', { pseudonym: identity.pseudonym })}
                  </p>
                  <textarea
                    readOnly
                    rows={2}
                    value={formatRecoveryKey(identity)}
                    onFocus={(e) => e.target.select()}
                    aria-label={t('welcome.backupTitle')}
                  />
                  {keyActions}
                  <p className="muted-small">{t('welcome.savedNote')}</p>
                </section>
                <div className="actions welcome-actions">
                  <button
                    className="btn primary large"
                    onClick={() => finishWelcome('write')}
                  >
                    {t('welcome.writeFirst')}
                  </button>
                  <button className="btn large" onClick={() => finishWelcome('read')}>
                    {t('welcome.read')}
                  </button>
                </div>
              </>
            ) : (
              <>
                <p className="eyebrow">{t('welcome.eyebrow')}</p>
                <h1>{t('welcome.title')}</h1>
                <p className="lede">{t('welcome.body')}</p>
                <div className="actions welcome-actions">
                  <button
                    className="btn primary large"
                    autoFocus
                    onClick={() => {
                      if (!identity) handleCreateIdentity()
                      setWelcomeDone(true)
                    }}
                  >
                    {t('welcome.create')}
                  </button>
                  <span className="muted-small">{t('welcome.createHint')}</span>
                </div>
                <div className="actions">
                  <button className="btn ghost" onClick={() => finishWelcome('read')}>
                    {t('welcome.justRead')}
                  </button>
                  <button
                    className="btn ghost"
                    onClick={() => finishWelcome('identity')}
                  >
                    {t('welcome.haveBackup')}
                  </button>
                </div>
                <p className="honest">{t('welcome.honest')}</p>
                <div className="welcome-points">
                  {(['point1', 'point2', 'point3'] as const).map((point) => (
                    <section key={point}>
                      <h2>{t(`welcome.${point}.title` as MessageKey)}</h2>
                      <p>{t(`welcome.${point}.body` as MessageKey)}</p>
                    </section>
                  ))}
                </div>
              </>
            )}
          </main>
        )}

        {feedTab && (
          <main>
            <header className="page-head">
              <h1>
                {t(
                  tab === 'following'
                    ? 'following.title'
                    : tab === 'search'
                      ? 'search.title'
                      : 'read.title',
                )}
              </h1>
              <p>
                {t(
                  tab === 'following'
                    ? 'following.sub'
                    : tab === 'search'
                      ? 'search.sub'
                      : 'read.sub',
                )}
              </p>
              <div className="status-row">
                <span className={`status ${nodeOk ? 'ok' : 'off'}`}>
                  <span className="status-dot" aria-hidden="true" />
                  {nodeStatus ?? t('status.connecting')}
                </span>
                <button className="btn small ghost" onClick={() => void loadPosts()}>
                  {t('common.refresh')}
                </button>
              </div>
            </header>

            {tab === 'search' && !selected && (
              <div className="search-box">
                <Icon name="search" />
                <input
                  autoFocus
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={t('search.placeholder')}
                  aria-label={t('search.label')}
                  spellCheck={false}
                />
                {query.trim() && (
                  <button className="btn small ghost" onClick={() => setQuery('')}>
                    ×
                  </button>
                )}
              </div>
            )}
            {!selected && tab === 'search' && query.trim() && (
              <p className="counts">
                {t('search.results', {
                  n: searchedPosts.length + visibleLocked.length,
                  query: query.trim(),
                })}
              </p>
            )}

            {selected ? (
              <article className="post-full">
                <button className="btn small ghost" onClick={() => setSelected(null)}>
                  {t('read.back')}
                </button>
                <h1>{selected.title}</h1>
                <PostMeta
                  t={t}
                  lang={lang}
                  post={selected}
                  verified={verified.get(selected.cid)}
                  follows={follows}
                  onFollow={toggleFollow}
                  onBlock={toggleBlock}
                  nodeUrl={effectiveNodeUrl}
                  own={identity?.publicKeyHex === selected.author}
                  tipProfile={tipProfiles.get(selected.author)}
                  onTipProfile={applyTipProfiles}
                />
                <RevocationBanner
                  t={t}
                  status={keyStatuses.get(selected.author)}
                  follows={follows}
                  onFollow={toggleFollow}
                />
                <div
                  className="post-body"
                  dangerouslySetInnerHTML={{ __html: renderMarkdown(selected.body) }}
                />
                {selected.tags.length > 0 && (
                  <div className="tags">
                    {selected.tags.map((tag) => (
                      <span key={tag} className="tag">#{tag}</span>
                    ))}
                  </div>
                )}
                <details className="cid">
                  <summary>{t('post.technical')}</summary>
                  <code>{selected.cid}</code>
                </details>
                {identity && identity.publicKeyHex === selected.author && (
                  <RetractButton
                    t={t}
                    post={selected}
                    armed={retractArmedCid === selected.cid}
                    busy={retractingCid === selected.cid}
                    onRetract={handleRetract}
                    onCancel={() => setRetractArmedCid(null)}
                  />
                )}
              </article>
            ) : nodeStatus === null ? null : tab === 'search' && !query.trim() ? (
              <EmptyState
                title={t('empty.searchStartTitle')}
                body={t('empty.searchStartBody')}
              />
            ) : searchedPosts.length === 0 && visibleLocked.length === 0 ? (
              tab === 'search' && !query.trim() ? (
                <EmptyState
                  title={t('empty.searchStartTitle')}
                  body={t('empty.searchStartBody')}
                />
              ) : tab === 'search' ? (
                <EmptyState
                  title={t('empty.searchTitle', { query: query.trim() })}
                  body={t('empty.searchBody')}
                  action={t('empty.searchClear')}
                  onAction={() => setQuery('')}
                />
              ) : tab === 'following' ? (
                <EmptyState
                  title={t('empty.followingTitle')}
                  body={t('empty.followingBody')}
                  action={t('empty.followingAction')}
                  onAction={() => go('read')}
                />
              ) : (
                <EmptyState
                  title={t('empty.readTitle')}
                  body={t('empty.readBody')}
                  action={t('empty.readWrite')}
                  onAction={() => go(identity ? 'write' : 'welcome')}
                  secondAction={network ? t('empty.readNetwork') : undefined}
                  onSecondAction={() => go('network')}
                />
              )
            ) : (
              <ul className="feed">
                {searchedPosts.map((post) => (
                  <li key={post.cid}>
                    <article className="card" onClick={() => setSelected(post)}>
                      <h2>
                        <button
                          className="title-button"
                          onClick={(e) => {
                            e.stopPropagation()
                            setSelected(post)
                          }}
                        >
                          {post.title}
                        </button>
                      </h2>
                      <p className="excerpt">
                        {excerptOf(post.body)}
                      </p>
                      <PostMeta
                        t={t}
                        lang={lang}
                        post={post}
                        verified={verified.get(post.cid)}
                        follows={follows}
                        onFollow={toggleFollow}
                        onBlock={toggleBlock}
                        nodeUrl={effectiveNodeUrl}
                        own={identity?.publicKeyHex === post.author}
                        tipProfile={tipProfiles.get(post.author)}
                        onTipProfile={applyTipProfiles}
                      />
                      <RevocationBanner
                        t={t}
                        status={keyStatuses.get(post.author)}
                        follows={follows}
                        onFollow={toggleFollow}
                      />
                      {post.tags.length > 0 && (
                        <div className="tags">
                          {post.tags.map((tag) => (
                            <span key={tag} className="tag">#{tag}</span>
                          ))}
                        </div>
                      )}
                      {identity && identity.publicKeyHex === post.author && (
                        <RetractButton
                          t={t}
                          post={post}
                          armed={retractArmedCid === post.cid}
                          busy={retractingCid === post.cid}
                          onRetract={handleRetract}
                    onCancel={() => setRetractArmedCid(null)}
                        />
                      )}
                    </article>
                  </li>
                ))}
              </ul>
            )}
            {!selected && visibleLocked.length > 0 && searchedPosts.length > 0 && (
              <section className="locked-section">
                <h2>{t('locked.title')}</h2>
                <p className="hint">{t('locked.sub')}</p>
              </section>
            )}
            {!selected && !(tab === 'search' && !query.trim()) && visibleLocked.length > 0 && (
              <ul className="feed">
                {visibleLocked.map((post) => (
                  <LockedPostCard
                    key={post.cid}
                    t={t}
                    lang={lang}
                    post={post}
                    verified={encryptedVerified.get(post.cid)}
                    follows={follows}
                    onFollow={toggleFollow}
                    onBlock={toggleBlock}
                    status={keyStatuses.get(post.author)}
                    own={identity?.publicKeyHex === post.author}
                    retractArmed={retractArmedCid === post.cid}
                    retracting={retractingCid === post.cid}
                    onRetract={handleRetract}
                    onCancel={() => setRetractArmedCid(null)}
                  />
                ))}
              </ul>
            )}
          </main>
        )}

        {tab === 'write' && (
          <main
            className="writer"
            onKeyDown={(e) => {
              if ((e.ctrlKey || e.metaKey) && e.key === 'Enter' && identity && title.trim() && body.trim() && !publishing && !draftOverLimit) {
                e.preventDefault()
                void handlePublish()
              }
            }}
          >
            <header className="page-head">
              <h1>{t('write.title')}</h1>
              <p>{t('write.sub')}</p>
            </header>
            {!identity ? (
              <EmptyState
                title={t('write.noIdentityTitle')}
                body={t('write.noIdentityBody')}
                action={t('welcome.create')}
                onAction={() => {
                  setWelcomeDone(false)
                  go('welcome')
                }}
              />
            ) : (
              <>
                <label className="field field-title">
                  <span>{t('write.titleLabel')}</span>
                  <input
                    ref={titleRef}
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault()
                        bodyRef.current?.focus()
                      }
                    }}
                    placeholder={t('write.titlePlaceholder')}
                  />
                </label>
                <p className={`field-note ${title.trim().length > MAX_TITLE_CHARS ? 'over' : ''}`}>
                  {t('write.titleCount', { n: title.trim().length, max: MAX_TITLE_CHARS })}
                  {title.trim().length > MAX_TITLE_CHARS ? t('write.titleOver') : ''}
                </p>
                <label className="field field-body">
                  <span>
                    {t('write.bodyLabel')}{' '}
                    <small>{t('write.bodyHint')}</small>
                  </span>
                  <textarea
                    ref={bodyRef}
                    value={body}
                    onChange={(e) => setBody(e.target.value)}
                    rows={14}
                    placeholder={t('write.bodyPlaceholder')}
                  />
                </label>
                <p className={`field-note ${draftBodyBytes > draftBodyLimit ? 'over' : ''}`}>
                  {t('write.bodyCountHuman', {
                    n: body.trim() ? body.trim().split(/\s+/).length : 0,
                    pct: Math.min(999, Math.round((draftBodyBytes / draftBodyLimit) * 100)),
                  })}
                  {draftBodyBytes > draftBodyLimit ? t('write.bodyOver') : ''}
                </p>
                <label className="field">
                  <span>
                    {t('write.tagsLabel')} <small>{t('write.tagsHint')}</small>
                  </span>
                  <input
                    value={tags}
                    onChange={(e) => setTags(e.target.value)}
                    placeholder={t('write.tagsPlaceholder')}
                  />
                </label>
                <p className="field-note">
                  {t('write.tagsCount', {
                    n: draftTagList.length,
                    max: MAX_TAGS,
                    chars: MAX_TAG_CHARS,
                  })}
                  {draftTagList.length > MAX_TAGS ||
                  draftTagList.some((tag) => tag.length > MAX_TAG_CHARS)
                    ? t('write.tagsOver')
                    : new Set(draftTagList).size !== draftTagList.length
                      ? t('write.tagsDup')
                      : ''}
                </p>
                <label className="check">
                  <input
                    type="checkbox"
                    checked={encryptPost}
                    onChange={(e) => setEncryptPost(e.target.checked)}
                  />
                  <span>{t('write.encrypt')}</span>
                </label>
                {encryptPost && <p className="hint">{t('write.encryptBody')}</p>}
                {draftSaveFailed ? (
                  <p className="warn-box" role="alert">
                    {t('write.draftSaveFailed')}
                  </p>
                ) : (
                  <p className="hint">
                    {draftRestored ? t('write.draftRestored') : ''}
                    {t('write.draft')}
                  </p>
                )}
                <div className="publish-bar">
                  <div className="publish-bar-inner">
                    <div className="publish-bar-text">
                      {publishMessage ? (
                        <p className="publish-message" role="alert">{publishMessage}</p>
                      ) : (
                        <>
                          <p className="muted-small">
                            {draftOverLimit
                              ? t('write.overLimit')
                              : !title.trim()
                                ? t('write.needTitle')
                                : !body.trim()
                                  ? t('write.needBody')
                                  : `${t('write.ready')} · ${t('write.as', { pseudonym: identity.pseudonym })}`}
                          </p>
                          <p className="muted-small">{t('write.noEdit')}</p>
                        </>
                      )}
                    </div>
                    <button
                      className="btn primary large"
                      onClick={() => void handlePublish()}
                      disabled={publishing || draftOverLimit || !title.trim() || !body.trim()}
                    >
                      {publishing ? t('write.publishing') : t('write.publish')}
                    </button>
                  </div>
                </div>
                {publishedKey && (
                  <section className="key-card">
                    <h2>{t('write.keyTitle')}</h2>
                    <p>{t('write.keyBody')}</p>
                    <textarea
                      readOnly
                      rows={2}
                      value={publishedKey}
                      onFocus={(e) => e.target.select()}
                      aria-label={t('write.keyTitle')}
                    />
                    <div className="actions">
                      <button
                        className="btn"
                        onClick={() => {
                          void navigator.clipboard
                            .writeText(publishedKey)
                            .then(() => setKeyCopied(true))
                            .catch(() => setNotice(t('notice.copyKeyFailed')))
                        }}
                      >
                        {keyCopied ? t('write.keyCopied') : t('write.copyKey')}
                      </button>
                      <button className="btn ghost" onClick={() => setPublishedKey(null)}>
                        {t('write.hideKey')}
                      </button>
                    </div>
                  </section>
                )}
                {body && (
                  <section className="preview">
                    <h2>{t('write.preview')}</h2>
                    {title.trim() && <h3 className="preview-title">{title}</h3>}
                    <div
                      className="post-body"
                      dangerouslySetInnerHTML={{ __html: renderMarkdown(body) }}
                    />
                  </section>
                )}

                <details className="panel">
                  <summary>{t('tipsForm.title')}</summary>
                  <p className="hint">{t('tipsForm.body')}</p>
                  {tipList.length > 0 && (
                    <div className="tips-list">
                      {tipList.map((a, i) => (
                        <p key={a.address}>
                          <strong>{a.network}:</strong> <code>{a.address}</code>
                          {a.label ? ` (${a.label})` : ''}{' '}
                          <button className="btn tiny" onClick={() => handleRemoveTipAddress(i)}>
                            {t('common.remove')}
                          </button>
                        </p>
                      ))}
                    </div>
                  )}
                  <div className="inline-form">
                    <select
                      value={tipNetwork}
                      onChange={(e) => setTipNetwork(e.target.value)}
                      aria-label={t('tipsForm.address')}
                    >
                      {SUPPORTED_NETWORKS.map((n) => (
                        <option key={n} value={n}>{n}</option>
                      ))}
                    </select>
                    <input
                      value={tipAddress}
                      onChange={(e) => setTipAddress(e.target.value)}
                      placeholder={t('tipsForm.address')}
                      spellCheck={false}
                    />
                    <input
                      value={tipLabel}
                      onChange={(e) => setTipLabel(e.target.value)}
                      placeholder={t('tipsForm.label')}
                      spellCheck={false}
                    />
                    <button
                      className="btn small"
                      onClick={handleAddTipAddress}
                      disabled={tipList.length >= 8 || !tipAddress.trim()}
                    >
                      {t('tipsForm.add')}
                    </button>
                  </div>
                  <div className="actions">
                    <button
                      className="btn"
                      onClick={() => void handlePublishTips()}
                      disabled={publishingTips || tipList.length === 0}
                    >
                      {publishingTips ? t('tipsForm.publishing') : t('tipsForm.publish')}
                    </button>
                    {tipList.length > 0 && (
                      <span className="muted-small">
                        {t('tipsForm.count', { n: tipList.length })}
                      </span>
                    )}
                    <button
                      className="btn danger"
                      onClick={() => void handleRetractTips()}
                      disabled={publishingTips}
                    >
                      {retractTipsArmed ? t('tipsForm.retractConfirm') : t('tipsForm.retract')}
                    </button>
                    {retractTipsArmed && (
                      <button className="btn ghost" onClick={() => setRetractTipsArmed(false)}>
                        {t('common.cancel')}
                      </button>
                    )}
                  </div>
                  {retractTipsArmed && (
                    <p className="warn-box">
                      <strong>{t('tipsForm.retractWarningTitle')}</strong>{' '}
                      {t('tipsForm.retractWarning')}
                    </p>
                  )}
                </details>

                <details className="panel">
                  <summary>{t('revoke.title')}</summary>
                  <p className="hint">{t('revoke.body')}</p>
                  {keyStatuses.get(identity.publicKeyHex) && (
                    <p className="hint">
                      {t('revoke.current', {
                        state: t(
                          `state.${keyStatuses.get(identity.publicKeyHex)?.state}` as MessageKey,
                        ),
                        seq:
                          keyStatuses.get(identity.publicKeyHex)?.seq != null
                            ? t('revoke.seqSuffix', {
                                seq: keyStatuses.get(identity.publicKeyHex)?.seq ?? '',
                              })
                            : '',
                      })}
                    </p>
                  )}
                  <div className="inline-form">
                    <input
                      value={successorKey}
                      onChange={(e) => {
                        setSuccessorKey(e.target.value)
                        setRevokeArmed(false)
                      }}
                      placeholder={t('revoke.successorPlaceholder')}
                      spellCheck={false}
                      style={{ flex: '1 1 320px' }}
                    />
                    <label className="seq-field">
                      {t('revoke.seq')}
                      <input
                        value={revocationSeq}
                        onChange={(e) => {
                          setRevocationSeq(e.target.value)
                          setRevokeArmed(false)
                        }}
                        inputMode="numeric"
                        spellCheck={false}
                      />
                    </label>
                  </div>
                  <p className="hint">{t('revoke.hint')}</p>
                  <div className="actions">
                    <button
                      className="btn"
                      onClick={() => void handlePublishCommitment()}
                      disabled={publishingRevocation || !successorKey.trim()}
                    >
                      {publishingRevocation ? t('tipsForm.publishing') : t('revoke.commit')}
                    </button>
                    <button
                      className="btn danger"
                      onClick={() => void handleRevokeKey()}
                      disabled={publishingRevocation}
                    >
                      {publishingRevocation
                        ? t('tipsForm.publishing')
                        : revokeArmed
                          ? successorKey.trim()
                            ? t('revoke.rotateConfirm')
                            : t('revoke.retireConfirm')
                          : successorKey.trim()
                            ? t('revoke.rotate')
                            : t('revoke.retire')}
                    </button>
                    {revokeArmed && (
                      <button className="btn ghost" onClick={() => setRevokeArmed(false)}>
                        {t('common.cancel')}
                      </button>
                    )}
                  </div>
                  {revokeArmed && (
                    <p className="warn-box">
                      <strong>{t('revoke.warningTitle')}</strong> {t('revoke.warning')}
                    </p>
                  )}
                </details>
              </>
            )}
          </main>
        )}

        {tab === 'network' && network && (
          <main className="network">
            <header className="page-head">
              <h1>{t('network.title')}</h1>
              <p>{t('network.sub')}</p>
            </header>

            <section className={`network-switch ${network.enabled ? 'on' : ''}`}>
              <div>
                <h2>{network.enabled ? t('network.on') : t('network.off')}</h2>
                <p>{network.enabled ? t('network.onBody') : t('network.offBody')}</p>
                <p className="muted-small">
                  {t('network.thisNode')} ·{' '}
                  {t('network.postsHere', { n: network.post_count })}
                </p>
              </div>
              <button
                className="switch"
                role="switch"
                aria-checked={network.enabled}
                aria-label={t('network.switchLabel')}
                disabled={networkBusy !== null}
                onClick={() =>
                  void runNetwork(
                    network.enabled ? 'disable' : 'enable',
                    undefined,
                    network.enabled ? 'network.disabled' : 'network.enabled',
                  )
                }
              >
                <span className="switch-knob" />
              </button>
            </section>

            {!network.enabled && (
              <section className="warn-box network-warning">
                <h2>{t('network.warningTitle')}</h2>
                <p>{t('network.warning')}</p>
                <button
                  className="btn primary"
                  disabled={networkBusy !== null}
                  onClick={() => void runNetwork('enable', undefined, 'network.enabled')}
                >
                  {networkBusy === 'enable' ? t('network.busy') : t('network.turnOn')}
                </button>
              </section>
            )}

            {networkMessage && (
              <p
                className={networkMessage.kind === 'error' ? 'message error' : 'message ok'}
                role={networkMessage.kind === 'error' ? 'alert' : 'status'}
              >
                {networkMessage.text}
              </p>
            )}

            {networkBusy && (networkPhase || networkBusy === 'sync_now') && (
              <p className="message progress" role="status" aria-live="polite">
                {t(networkPhase === 'testing' ? 'network.testing' : 'network.progress', { s: busySeconds })}
              </p>
            )}

            <section className="network-add">
              <h2>{t('network.addTitle')}</h2>
              <p className="hint">
                {network.enabled ? t('network.addBody') : t('network.addOff')}
              </p>
              <div className="inline-form">
                <input
                  value={peerUrl}
                  onChange={(e) => setPeerUrl(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && network.enabled && peerUrl.trim()) {
                      void addPeer()
                    }
                  }}
                  placeholder={t('network.addPlaceholder')}
                  aria-label={t('network.addTitle')}
                  disabled={!network.enabled}
                  spellCheck={false}
                />
                <button
                  className="btn primary"
                  disabled={!network.enabled || !peerUrl.trim() || networkBusy !== null}
                  onClick={() =>
                    void addPeer()
                  }
                >
                  {networkBusy === 'add_peer' ? t('network.busy') : t('network.add')}
                </button>
              </div>
            </section>

            <section className="network-peers">
              <div className="peers-head">
                <h2>{t('network.peersTitle')}</h2>
                {network.enabled && network.peers.length > 0 && (
                  <button
                    className="btn"
                    disabled={networkBusy !== null}
                    onClick={() => void syncNow()}
                  >
                    {networkBusy === 'sync_now' ? t('network.syncing') : t('network.syncNow')}
                  </button>
                )}
              </div>
              {network.peers.length === 0 ? (
                <EmptyState
                  title={t('network.noPeersTitle')}
                  body={t('network.noPeersBody')}
                />
              ) : (
                <ul className="peer-list">
                  {network.peers.map((peer) => (
                    <li key={peer.url} className="peer">
                      <div className="peer-main">
                        <span
                          className={`peer-dot ${peer.last_error ? 'bad' : peer.last_sync ? 'ok' : ''}`}
                          aria-hidden="true"
                        />
                        <div>
                          <p className="peer-url">{peer.url}</p>
                          <p className="muted-small">
                            <strong>
                              {t(peer.last_error ? 'network.stateBad' : peer.last_sync ? 'network.stateOk' : 'network.stateNever')}
                            </strong>{' · '}
                            {peer.last_sync
                              ? t('network.lastSync', {
                                  when: formatSync(lang, peer.last_sync),
                                })
                              : t('network.neverSynced')}{' '}
                            · {t('network.received', { n: peer.posts_received })}
                          </p>
                          {peer.last_error && (
                            <p className="peer-error">
                              {t('network.peerError', { error: peerProblem(t, peer.last_error) })}
                            </p>
                          )}
                        </div>
                      </div>
                      <button
                        className="btn small ghost"
                        disabled={networkBusy !== null}
                        onClick={() =>
                          void runNetwork('remove_peer', peer.url, 'network.removed')
                        }
                      >
                        {t('network.removePeer')}
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </section>
            {bridgeSection}
          </main>
        )}

        {tab === 'identity' && (
          <main className="identity-panel">
            <header className="page-head">
              <h1>{t('identity.title')}</h1>
              <p>{t('identity.sub')}</p>
            </header>
            {identity ? (
              <>
                <section className="id-card">
                  <span className="id-label">{t('identity.pseudonym')}</span>
                  <p className="id-pseudonym">{identity.pseudonym}</p>
                  <span className="id-label">{t('identity.fingerprint')}</span>
                  <p><code>{shortKey(identity.publicKeyHex)}</code></p>
                  <p className="id-note">{t('identity.fingerprintNote')}</p>
                </section>
                <p className="hint">{t('identity.penName')}</p>
                <section className="key-card">
                  <h2>{t('identity.backupTitle')}</h2>
                  <p>{t('identity.backupBody')}</p>
                  {showKey ? (
                    <>
                      <textarea
                        readOnly
                        rows={2}
                        value={formatRecoveryKey(identity)}
                        onFocus={(e) => e.target.select()}
                        aria-label={t('identity.backupTitle')}
                      />
                      {keyActions}
                      <button className="btn ghost" onClick={() => setShowKey(false)}>
                        {t('key.hide')}
                      </button>
                    </>
                  ) : (
                    <div className="actions">
                      <button className="btn" onClick={() => setShowKey(true)}>
                        {t('key.show')}
                      </button>
                      <span className="muted-small">{t('key.hiddenNote')}</span>
                    </div>
                  )}
                  <div className="actions forget-row">
                    <button className="btn danger" onClick={handleForgetIdentity}>
                      {forgetArmed ? t('identity.forgetConfirm') : t('identity.forget')}
                    </button>
                    {forgetArmed && (
                      <button className="btn ghost" onClick={() => setForgetArmed(false)}>
                        {t('common.cancel')}
                      </button>
                    )}
                  </div>
                  {forgetArmed && (
                    <p className="warn-box">
                      <strong>{t('identity.forgetWarningTitle')}</strong>{' '}
                      {t('identity.forgetWarning', { pseudonym: identity.pseudonym })}
                    </p>
                  )}
                </section>
              </>
            ) : (
              <EmptyState
                title={t('identity.noneTitle')}
                body={t('identity.noneBody')}
                action={t('identity.create')}
                onAction={() => {
                  handleCreateIdentity()
                  setWelcomeDone(true)
                  go('welcome')
                }}
              />
            )}

            <section className="plain-section">
              <h2>{t('identity.importTitle')}</h2>
              <p className="hint">
                {t('identity.importBody')}{' '}
                {t('identity.textsNote')}
                {identity
                  ? t('identity.importReplaces', { pseudonym: identity.pseudonym })
                  : ''}
              </p>
              <input
                value={importKey}
                onChange={(e) => {
                  setImportKey(e.target.value)
                  setPendingImport(null)
                  setImportError(null)
                }}
                placeholder={t('identity.importPlaceholder')}
                aria-label={t('identity.importTitle')}
                spellCheck={false}
                type="password"
                autoComplete="off"
              />
              {importError && (
                <p className="message error" role="alert">{importError}</p>
              )}
              {pendingImport ? (
                <div className="warn-box pending-import">
                  <p><strong>{t('identity.pending', { pseudonym: pendingImport.identity.pseudonym })}</strong></p>
                  <p>{t(pendingImport.checked ? 'identity.pendingChecked' : 'identity.pendingUnchecked')}</p>
                  {identity && identity.publicKeyHex !== pendingImport.identity.publicKeyHex && (
                    <p>{t('identity.importWarning', { pseudonym: identity.pseudonym })}</p>
                  )}
                  <div className="actions">
                    <button className="btn primary" onClick={confirmPendingImport}>
                      {t('identity.pendingYes')}
                    </button>
                    <button className="btn ghost" onClick={() => setPendingImport(null)}>
                      {t('common.cancel')}
                    </button>
                  </div>
                </div>
              ) : (
                <div className="actions">
                  <button className="btn" onClick={handleImportIdentity} disabled={!importKey.trim()}>
                    {identity ? t('identity.importReplacing') : t('identity.import')}
                  </button>
                </div>
              )}
            </section>

            <section className="plain-section">
              <h2>{t('work.title')}</h2>
              <p className="hint">{t('work.body')}</p>
              <div className="actions">
                {identity && (
                  <button className="btn" onClick={exportWork}>
                    {t('work.export', {
                      n:
                        posts.filter((x) => x.author === identity.publicKeyHex).length +
                        encryptedPosts.filter((x) => x.author === identity.publicKeyHex).length,
                    })}
                  </button>
                )}
                <label className="btn" aria-disabled={workImporting !== null}>
                  {t('work.import')}
                  <input
                    type="file"
                    accept="application/json,.json"
                    className="visually-hidden"
                    disabled={workImporting !== null}
                    onChange={(e) => {
                      const file = e.target.files?.[0]
                      e.target.value = ''
                      if (file) void importWork(file)
                    }}
                  />
                </label>
              </div>
              {pendingWorkImport && (
                <div className="warn-box pending-import">
                  <p>
                    <strong>
                      {t('work.confirm', {
                        n:
                          pendingWorkImport.kept.length +
                          pendingWorkImport.keptLocked.length,
                      })}
                      {t('work.confirmAuthors', {
                        n: pendingWorkImport.authors,
                      })}
                    </strong>
                  </p>
                  <p>{t('work.confirmBody')}</p>
                  <div className="actions">
                    <button
                      className="btn primary"
                      onClick={() => {
                        const pending = pendingWorkImport
                        setPendingWorkImport(null)
                        void applyWorkImport(
                          pending.kept,
                          pending.keptLocked,
                          pending.refused,
                        )
                      }}
                    >
                      {t('work.confirmYes')}
                    </button>
                    <button
                      className="btn ghost"
                      onClick={() => setPendingWorkImport(null)}
                    >
                      {t('common.cancel')}
                    </button>
                  </div>
                </div>
              )}
              {workImporting && (
                <p className="message progress" role="status">
                  {workImporting.total > 0
                    ? t('work.importing', {
                        done: workImporting.done,
                        total: workImporting.total,
                      })
                    : t('work.importingCheck')}
                </p>
              )}
              {workMessage && (
                <p className="message progress" role="status">{workMessage}</p>
              )}
            </section>

            <details className="panel">
              <summary>{t('advanced.title')}</summary>
              <p className="hint">{t('advanced.sub')}</p>
              <h3>{t('advanced.nodeTitle')}</h3>
              <p className="hint">{t('advanced.nodeBody')}</p>
              <div className="inline-form">
                <input
                  value={nodeDraft ?? nodeUrl}
                  onChange={(e) => setNodeDraft(e.target.value)}
                  aria-label={t('advanced.nodeLabel')}
                  spellCheck={false}
                />
                <button className="btn small" onClick={applyNodeDraft}>
                  {t('advanced.nodeSave')}
                </button>
                <button className="btn small ghost" onClick={resetNode}>
                  {t('advanced.nodeReset')}
                </button>
              </div>
              <h3>{t('advanced.techTitle')}</h3>
              <p className="hint">{t('advanced.techBody')}</p>
              {identity && (
                <p className="cid">
                  {t('advanced.publicKey')}: <code>{identity.publicKeyHex}</code>
                </p>
              )}
              {blocked.size > 0 && (
                <>
                  <h3>{t('advanced.blockedTitle')}</h3>
                  <p className="hint">{t('advanced.blockedBody', { n: blocked.size })}</p>
                  <ul className="blocked-list">
                    {[...blocked].map((author) => (
                      <li key={author}>
                        <code>anon-{author.slice(0, 12)}</code>
                        <button className="btn tiny" onClick={() => toggleBlock(author)}>
                          {t('advanced.unblock')}
                        </button>
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </details>
          </main>
        )}

        {tab === 'identity' && (
        <footer>
          <p className="footer-line">{t('brand.line')}</p>
          <p>
            {t('footer')}{' '}
            <a
              href="https://github.com/ScorpionCodeBr/cypherstack"
              target="_blank"
              rel="noreferrer"
            >
              {t('footer.contribute')}
            </a>
            .
          </p>
          <p className="hint">{t('advanced.version', { version: APP_VERSION })}</p>
        </footer>
        )}
      </div>
    </div>
  )
}

type IconName = 'book' | 'people' | 'search' | 'pen' | 'network' | 'key'

/** Small stroke icons, drawn here — no icon font, no network. */
function Icon({ name }: { name: IconName }) {
  const paths: Record<IconName, ReactNode> = {
    book: (
      <>
        <path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20" />
        <path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z" />
      </>
    ),
    people: (
      <>
        <path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2" />
        <circle cx="9" cy="7" r="4" />
        <path d="M23 21v-2a4 4 0 0 0-3-3.87" />
        <path d="M16 3.13a4 4 0 0 1 0 7.75" />
      </>
    ),
    search: (
      <>
        <circle cx="11" cy="11" r="7" />
        <path d="m21 21-4.3-4.3" />
      </>
    ),
    pen: (
      <>
        <path d="M17 3a2.8 2.8 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z" />
      </>
    ),
    network: (
      <>
        <circle cx="12" cy="5" r="2.5" />
        <circle cx="5" cy="19" r="2.5" />
        <circle cx="19" cy="19" r="2.5" />
        <path d="M10.8 7.2 6.4 16.7M13.2 7.2l4.4 9.5M7.5 19h9" />
      </>
    ),
    key: (
      <>
        <circle cx="7.5" cy="15.5" r="4.5" />
        <path d="m11 12 9.5-9.5M16 7l3 3M13 10l2 2" />
      </>
    ),
  }
  return (
    <svg
      className="icon"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {paths[name]}
    </svg>
  )
}

/** A warm empty state: what this place is, and the next step as a
 *  button — never a dead end, never an instruction to a terminal. */
function EmptyState({
  title,
  body,
  action,
  onAction,
  secondAction,
  onSecondAction,
}: {
  title: string
  body: string
  action?: string
  onAction?: () => void
  secondAction?: string
  onSecondAction?: () => void
}) {
  return (
    <section className="empty">
      <h2>{title}</h2>
      <p>{body}</p>
      {(action || secondAction) && (
        <div className="actions">
          {action && (
            <button className="btn primary" onClick={onAction}>
              {action}
            </button>
          )}
          {secondAction && (
            <button className="btn" onClick={onSecondAction}>
              {secondAction}
            </button>
          )}
        </div>
      )}
    </section>
  )
}

/** A peer's last exchange, whether the backend speaks ISO text,
 *  epoch seconds, or epoch milliseconds. */
function formatSync(lang: Lang, value: string | number): string {
  const date =
    typeof value === 'number'
      ? new Date(value > 1e12 ? value : value * 1000)
      : new Date(value)
  if (Number.isNaN(date.getTime())) return String(value)
  return date.toLocaleString(localeOf(lang), {
    day: 'numeric',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
  })
}

// Retract control, shown only on your own posts and locked
// envelopes. Two-step: the first click arms and states the limit
// plainly, the second signs and publishes the tombstone. It stops
// the click from selecting the post card underneath.
function RetractButton({
  t,
  post,
  armed,
  busy,
  onRetract,
  onCancel,
}: {
  t: Translator
  post: { cid: string; author: string }
  armed: boolean
  busy: boolean
  onRetract: (post: { cid: string; author: string }) => Promise<void>
  onCancel?: () => void
}) {
  const locked = post.cid.startsWith('cs1-enc-')
  return (
    <p className="retract-row" onClick={(e) => e.stopPropagation()}>
      <button className="btn small ghost" disabled={busy} onClick={() => void onRetract(post)}>
        {busy
          ? t('retract.busy')
          : armed
            ? t('retract.confirm')
            : locked
              ? t('retract.locked')
              : t('retract.post')}
      </button>
      {armed && !busy && onCancel && (
        <button className="btn small ghost" onClick={onCancel}>
          {t('common.cancel')}
        </button>
      )}
      {armed && !busy && (
        <span className="hint">
          {' '}
          {t('retract.warning', {
            locked: locked ? t('retract.warningLocked') : '',
          })}
        </span>
      )}
    </p>
  )
}

function RevocationBanner({
  t,
  status,
  follows,
  onFollow,
}: {
  t: Translator
  status: KeyStatus | undefined
  follows: Set<string>
  onFollow: (author: string) => void
}) {
  // The status was resolved in this browser from the author's
  // signed statements (see lib/revocation.ts) — the node's own
  // resolved status is never trusted. The wording never claims the
  // key was stolen: revocation proves a statement was signed by the
  // key, not who held it, which is why committed and uncommitted
  // rotations are labelled differently. Posts stay readable and
  // nothing is hidden or auto-followed: revocation is a warning to
  // the reader, not a takedown, and following the successor is the
  // reader's choice. A published pre-commitment (key still active)
  // gets only a small note, mirroring the publication page.
  if (!status || status.state === 'active') return null
  if (status.state === 'committed') {
    return (
      <p className="revocation-note" onClick={(e) => e.stopPropagation()}>
        {t('banner.committed')}
      </p>
    )
  }
  const successor = status.successor
  return (
    <div className="revocation-banner" onClick={(e) => e.stopPropagation()}>
      {status.state === 'rotated' && successor ? (
        <>
          <p>
            <strong>{t('banner.rotatedTitle')}</strong>{' '}
            {t('banner.rotatedBody', { successor: `anon-${successor.slice(0, 12)}` })}{' '}
            <code>{successor}</code>.
            {status.committed
              ? t('banner.committedRotation')
              : t('banner.uncommittedRotation')}
          </p>
          <p>{t('banner.staysReadable')}</p>
          <button className="btn tiny" onClick={() => onFollow(successor)}>
            {follows.has(successor)
              ? t('banner.followingSuccessor')
              : t('banner.followSuccessor')}
          </button>
        </>
      ) : (
        <p>
          <strong>{t('banner.revokedTitle')}</strong> {t('banner.revokedBody')}
        </p>
      )}
    </div>
  )
}

function LockedPostCard({
  t,
  lang,
  post,
  verified,
  follows,
  onFollow,
  onBlock,
  status,
  own,
  retractArmed,
  retracting,
  onRetract,
  onCancel,
}: {
  t: Translator
  lang: Lang
  post: EncryptedPost
  verified: boolean | undefined
  follows: Set<string>
  onFollow: (author: string) => void
  onBlock: (author: string) => void
  status: KeyStatus | undefined
  own: boolean
  retractArmed: boolean
  retracting: boolean
  onRetract: (post: { cid: string; author: string }) => Promise<void>
  onCancel?: () => void
}) {
  // Unlock state lives only in this component's memory: the decrypted
  // body is never written to localStorage, never cached, never sent
  // anywhere. Locking again drops it.
  const [keyInput, setKeyInput] = useState('')
  const [unlocked, setUnlocked] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const handleUnlock = () => {
    try {
      const key = parseKey(keyInput)
      setUnlocked(decryptBody(post.ciphertext, key))
      setError(null)
    } catch {
      setUnlocked(null)
      setError(t('locked.failed'))
    }
  }

  return (
    <li>
      <article className="card locked">
        <p className="locked-eyebrow">{t('locked.badge')}</p>
        <h2>{post.title}</h2>
        <div className="meta">
          <span className="author">anon-{post.author.slice(0, 12)}</span>
          <span className="date">{formatDate(lang, post.created_at)}</span>
          <span className={`badge ${verified === true ? 'ok' : verified === false ? 'bad' : ''}`}>
            {verified === true
              ? `✓ ${t('meta.valid')}`
              : verified === false
                ? `✗ ${t('meta.invalid')}`
                : t('meta.verifying')}
          </span>
          {own ? (
            <span className="badge">{t('meta.own')}</span>
          ) : (
            <>
              <button className="btn tiny" onClick={() => onFollow(post.author)}>
                {follows.has(post.author) ? t('meta.following') : t('meta.follow')}
              </button>
              <button className="btn tiny ghost" onClick={() => onBlock(post.author)}>
                {t('meta.block')}
              </button>
            </>
          )}
        </div>
        <RevocationBanner t={t} status={status} follows={follows} onFollow={onFollow} />
        <p className="excerpt">{t('locked.body')}</p>
        {post.tags.length > 0 && (
          <div className="tags">
            {post.tags.map((tag) => (
              <span key={tag} className="tag">#{tag}</span>
            ))}
          </div>
        )}
        {unlocked === null ? (
          <div className="unlock-form">
            <input
              value={keyInput}
              onChange={(e) => setKeyInput(e.target.value)}
              placeholder={t('locked.placeholder')}
              aria-label={t('locked.placeholder')}
              spellCheck={false}
            />
            <button className="btn small" onClick={handleUnlock} disabled={!keyInput.trim()}>
              {t('locked.unlock')}
            </button>
            {error && <span className="warn">{error}</span>}
          </div>
        ) : (
          <>
            <div
              className="post-body"
              dangerouslySetInnerHTML={{ __html: renderMarkdown(unlocked) }}
            />
            <button
              className="btn small ghost"
              onClick={() => {
                setUnlocked(null)
                setKeyInput('')
              }}
            >
              {t('locked.lockAgain')}
            </button>
          </>
        )}
        {own && (
          <RetractButton
            t={t}
            post={post}
            armed={retractArmed}
            busy={retracting}
            onRetract={onRetract}
            onCancel={onCancel}
          />
        )}
        <p className="cid">
          {t('post.technical')}: <code>{post.cid}</code>
        </p>
      </article>
    </li>
  )
}

function PostMeta({
  t,
  lang,
  post,
  verified,
  follows,
  onFollow,
  onBlock,
  nodeUrl,
  own,
  tipProfile,
  onTipProfile,
}: {
  t: Translator
  lang: Lang
  post: Post
  own: boolean
  verified: boolean | undefined
  follows: Set<string>
  onFollow: (author: string) => void
  onBlock: (author: string) => void
  nodeUrl: string
  // The newest tip profile this browser has verified for this
  // author — seeded from the tip cache on load, merged with live
  // answers without ever downgrading (see App). Undefined means
  // none verified here yet, not proof the author published none.
  tipProfile: TipProfile | undefined
  onTipProfile: (entries: Iterable<readonly [string, TipProfile]>) => void
}) {
  // Tip panel (v0.4): shows the author's signed tip profile —
  // remembered from an earlier verified load when there is one,
  // so it works with no node reachable — verifies the signature
  // in this browser before showing anything, and lists the
  // addresses as plain text with a copy button, never as links.
  // Opening the panel also asks the node once: a verified newer
  // profile (or retraction) is remembered and shown, while a
  // failed or empty fetch, an unverifiable answer, or a stale
  // node serving an older profile cannot take away or downgrade
  // the remembered one — in particular retracted addresses are
  // never resurrected by an older non-empty profile.
  // `tipsChecked` means the node was asked; with no remembered
  // profile and no verified answer the panel says so honestly
  // instead of claiming the author published nothing.
  const [tipsOpen, setTipsOpen] = useState(false)
  const [tipsChecked, setTipsChecked] = useState(false)
  const [tipsLoading, setTipsLoading] = useState(false)
  const [tipsError, setTipsError] = useState<string | null>(null)
  const [copied, setCopied] = useState<string | null>(null)
  const tips = tipProfile

  const loadTips = async () => {
    if (tipsOpen) {
      setTipsOpen(false)
      return
    }
    setTipsOpen(true)
    if (tipsChecked || tipsLoading) return
    setTipsLoading(true)
    const remembered = loadCachedTipProfiles(localStorage)?.profiles ?? []
    try {
      const client = new NodeClient(nodeUrl)
      const profile = await client.fetchTips(post.author)
      const learned = await learnedTipProfile(post.author, profile, remembered)
      if (learned) {
        onTipProfile([[post.author, learned] as const])
      } else if (profile !== null && !tips) {
        // The node answered with a profile that does not verify
        // for this author (forged, tampered, or a stranger's):
        // show nothing from it, and say why.
        setTipsError(t('tips.unverified'))
      }
      // A 404 (profile === null) with a remembered profile keeps
      // the remembered one: this node simply does not hold it.
    } catch {
      if (!tips) setTipsError(t('tips.loadFailed'))
      // With a remembered profile, an unreachable node changes
      // nothing: the verified panel stays.
    } finally {
      setTipsLoading(false)
      setTipsChecked(true)
    }
  }

  const copyAddress = async (address: string) => {
    try {
      await navigator.clipboard.writeText(address)
      setCopied(address)
    } catch {
      setTipsError(t('tips.copyFailed'))
    }
  }

  return (
    <div className="meta" onClick={(e) => e.stopPropagation()}>
      <span className="author">anon-{post.author.slice(0, 12)}</span>
      <span className="date">{formatDate(lang, post.created_at)}</span>
      <span className={`badge ${verified === true ? 'ok' : verified === false ? 'bad' : ''}`}>
        {verified === true
          ? `✓ ${t('meta.valid')}`
          : verified === false
            ? `✗ ${t('meta.invalid')}`
            : t('meta.verifying')}
      </span>
      {own ? (
        <span className="badge">{t('meta.own')}</span>
      ) : (
      <span className="meta-actions">
        <button className="btn tiny" onClick={() => onFollow(post.author)}>
          {follows.has(post.author) ? t('meta.following') : t('meta.follow')}
        </button>
        <button className="btn tiny" onClick={() => void loadTips()}>
          {tipsOpen ? t('meta.hideTips') : t('meta.tip')}
        </button>
        <button className="btn tiny ghost" onClick={() => onBlock(post.author)}>
          {t('meta.block')}
        </button>
      </span>
      )}
      {tipsOpen && (
        <div className="tips-panel">
          {tips === undefined && tipsLoading && !tipsError && <span>{t('tips.loading')}</span>}
          {tipsError && <span className="warn">{tipsError}</span>}
          {tips === undefined && tipsChecked && !tipsError && <span>{t('tips.none')}</span>}
          {tips && tips.addresses.length === 0 && <span>{t('tips.retracted')}</span>}
          {tips && tips.addresses.length > 0 && (
            <>
              <p>{t('tips.voluntary')}</p>
              <ul>
                {tips.addresses.map((a) => (
                  <li key={a.address}>
                    <strong>{a.network}:</strong> <code>{a.address}</code>
                    {a.label ? ` (${a.label})` : ''}
                    <button className="btn tiny" onClick={() => void copyAddress(a.address)}>
                      {copied === a.address ? t('common.copied') : t('common.copy')}
                    </button>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}
    </div>
  )
}
