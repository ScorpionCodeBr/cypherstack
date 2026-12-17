import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  MAX_BODY_BYTES,
  MAX_TAGS,
  MAX_TAG_CHARS,
  MAX_TITLE_CHARS,
  createPost,
  backupHex,
  forgetIdentity,
  generateIdentity,
  identityFromSecretHex,
  loadIdentity,
  saveIdentity,
  verifyPost,
  type Identity,
  type Post,
} from './lib/crypto'
import { defaultNodeUrl, NodeClient } from './lib/api'
import { buildDemoPosts } from './lib/demoPosts'
import { renderMarkdown } from './lib/markdown'
import {
  loadCachedEncryptedPosts,
  loadCachedPosts,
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
import { loadDraft, saveDraft } from './lib/draft'
import {
  BLOCKED_KEY,
  FOLLOWS_KEY,
  loadAuthorSet,
  saveAuthorSet,
} from './lib/authorSets'
import { loadNodeUrl, normalizeNodeUrl, saveNodeUrl } from './lib/nodeUrl'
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

type Tab = 'read' | 'write' | 'identity'

function formatDate(ts: number): string {
  return new Date(ts * 1000).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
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
  const [tab, setTab] = useState<Tab>('read')
  const [identity, setIdentity] = useState<Identity | null>(() => loadIdentity(localStorage))
  // Start from the offline cache, so already-fetched posts are readable
  // immediately — even before the node answers, and even with no
  // connection at all. The node refresh replaces them when it can.
  // Reader-side reliable time: when this browser first saw each post.
  // Ordering uses min(created_at, first_seen), so a future-dated post
  // cannot pin itself above earlier arrivals on this screen either
  // (docs/RELIABLE_TIME.md). Local only, never sent anywhere.
  const [firstSeen, setFirstSeen] = useState<FirstSeenRecord>(() =>
    loadFirstSeen(localStorage),
  )
  const [posts, setPosts] = useState<Post[]>(
    () => loadCachedPosts(localStorage, loadFirstSeen(localStorage))?.posts ?? [],
  )
  const [verified, setVerified] = useState<Map<string, boolean>>(new Map())
  // Encrypted envelopes (v0.4): signed, content-addressed, bodies
  // readable only by key-holders. They start from their own offline
  // cache like posts — the envelope is public ciphertext, so a
  // key-holder can still unlock with no node reachable. The key and
  // the decrypted body never enter any cache; decryption happens
  // in memory, per card.
  const [encryptedPosts, setEncryptedPosts] = useState<EncryptedPost[]>(
    () =>
      loadCachedEncryptedPosts(localStorage, loadFirstSeen(localStorage))
        ?.posts ?? [],
  )
  const [encryptedVerified, setEncryptedVerified] = useState<Map<string, boolean>>(new Map())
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
  const [nodeStatus, setNodeStatus] = useState<string>('connecting…')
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
  const [showFollowedOnly, setShowFollowedOnly] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const [query, setQuery] = useState('')

  // Writer state. The unpublished draft autosaves to this browser
  // (lib/draft.ts), bound to the author's key, so a reload or a
  // killed mobile tab no longer erases it — and the encrypt
  // toggle below is restored with it, so a locked-intended draft
  // cannot come back silently set to publish in the clear.
  const [restoredDraft] = useState(() =>
    identity ? loadDraft(localStorage, identity.publicKeyHex) : null,
  )
  const [draftRestored, setDraftRestored] = useState(restoredDraft !== null)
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
  // author's stored draft is never cleared from under them, and a
  // failing or full storage simply does not autosave.
  useEffect(() => {
    if (!identity) return
    saveDraft(localStorage, {
      author: identity.publicKeyHex,
      title,
      body,
      tags,
      encrypt: encryptPost,
    })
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
  const [importArmed, setImportArmed] = useState(false)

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
      setPosts(ordered)
      return ordered
    },
    [firstSeen],
  )

  // The feed starts from the post and envelope caches
  // synchronously, before any tombstone can be verified
  // (verification is async), so cached content its author later
  // retracted can be on screen for the first moments. Purge it as
  // soon as the remembered tombstones verify: filter the
  // *current* feed by CID (never restore the initial snapshot
  // over a fresh load that already landed), and purge each cache
  // too — but only while it still holds exactly the initial
  // snapshot, since a completed loadPosts has already saved a
  // filtered cache of its own.
  useEffect(() => {
    let cancelled = false
    void (async () => {
      const tombstones =
        loadCachedRetracts(localStorage)?.statements ?? []
      if (
        tombstones.length === 0 ||
        (posts.length === 0 && encryptedPosts.length === 0)
      ) {
        return
      }
      const { hidden } = await withoutRetracted(posts, tombstones)
      const { hidden: hiddenLocked } = await withoutRetracted(
        encryptedPosts,
        tombstones,
      )
      if (cancelled || (hidden.length === 0 && hiddenLocked.length === 0)) {
        return
      }
      const hiddenCids = new Set(hidden.map((p) => p.cid))
      setPosts((prev) => prev.filter((p) => !hiddenCids.has(p.cid)))
      const cached = loadCachedPosts(localStorage, firstSeen)
      if (
        cached &&
        cached.posts.length === posts.length &&
        cached.posts.every((p) => posts.some((q) => q.cid === p.cid))
      ) {
        saveCachedPosts(
          localStorage,
          cached.posts.filter((p) => !hiddenCids.has(p.cid)),
          firstSeen,
        )
      }
      const hiddenLockedCids = new Set(hiddenLocked.map((p) => p.cid))
      setEncryptedPosts((prev) =>
        prev.filter((p) => !hiddenLockedCids.has(p.cid)),
      )
      const cachedLocked = loadCachedEncryptedPosts(
        localStorage,
        firstSeen,
      )
      if (
        cachedLocked &&
        cachedLocked.posts.length === encryptedPosts.length &&
        cachedLocked.posts.every((p) =>
          encryptedPosts.some((q) => q.cid === p.cid),
        )
      ) {
        saveCachedEncryptedPosts(
          localStorage,
          cachedLocked.posts.filter(
            (p) => !hiddenLockedCids.has(p.cid),
          ),
          firstSeen,
        )
      }
    })()
    return () => {
      cancelled = true
    }
    // Mount only: `posts`/`encryptedPosts`/`firstSeen` here are
    // the initial cache snapshot this purge exists for.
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
    const client = new NodeClient(nodeUrl)
    try {
      const fetched = await client.fetchAllPosts()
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
      const cachedPosts =
        loadCachedPosts(localStorage, firstSeen)?.posts ?? []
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
      // newly learned tombstone retracts it and its signature
      // verifies here, so a forged entry a lying node once got
      // cached is dropped (and purged by the save below) instead
      // of persisting across every later node.
      const knownTombstones = [...remembered, ...learned]
      const cacheOnlyKept: Post[] = []
      for (const post of cachedPosts) {
        if (fetchedCids.has(post.cid)) continue
        if (await postIsRetracted(post, knownTombstones)) continue
        if (!(await verifyPost(post))) continue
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
      const fetchedLocked = await client
        .fetchAllEncrypted()
        .catch(() => null)
      const cachedLocked =
        loadCachedEncryptedPosts(localStorage, firstSeen)?.posts ?? []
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
      setEncryptedPosts(orderedLocked)
      if (fetchedLocked !== null || visibleLocked.length !== locked.length) {
        saveCachedEncryptedPosts(localStorage, orderedLocked, lockedRecord)
      }
      // Say whose posts these are: cache-only posts this node did
      // not serve are shown from this browser's cache, and the
      // status must not credit them to the node.
      const cacheOnlyShown =
        union.length - new Set(visible.map((p) => p.cid)).size
      setNodeStatus(
        `connected to node — ${visible.length} post(s)` +
          (cacheOnlyShown > 0
            ? `, ${cacheOnlyShown} more only in this browser's cache`
            : '') +
          `, ${orderedLocked.length} locked`,
      )
    } catch {
      // No node reachable: fall back to posts this browser already
      // fetched, clearly labelled with their age. Cached posts and
      // envelopes are still signature-verified before display,
      // like fresh ones — and still filtered through remembered
      // tombstones, so going offline cannot resurrect retracted
      // content from either cache. Hidden items are purged from
      // their cache; the age shown stays the original cache's,
      // not the purge's.
      const cached = loadCachedPosts(localStorage, firstSeen)
      const cachedLocked = loadCachedEncryptedPosts(localStorage, firstSeen)
      const tombstones =
        loadCachedRetracts(localStorage)?.statements ?? []
      const lockedSplit = cachedLocked
        ? await withoutRetracted(cachedLocked.posts, tombstones)
        : null
      if (cachedLocked && lockedSplit) {
        setEncryptedPosts(lockedSplit.visible)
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
          `offline — showing ${visible.length} cached post(s)${lockedSplit ? ` and ${lockedSplit.visible.length} locked` : ''} from ${formatDate(cached.savedAt / 1000)}${hiddenCount > 0 ? `; ${hiddenCount} retracted item(s) hidden by a remembered tombstone` : ''}`,
        )
      } else if (cachedLocked && lockedSplit) {
        const demo = await buildDemoPosts()
        applyPosts(demo)
        setNodeStatus(
          `offline — showing ${lockedSplit.visible.length} cached locked post(s) from ${formatDate(cachedLocked.savedAt / 1000)} (open posts: demo, run a volunteer node to go live)${lockedSplit.hidden.length > 0 ? `; ${lockedSplit.hidden.length} retracted item(s) hidden by a remembered tombstone` : ''}`,
        )
      } else {
        const demo = await buildDemoPosts()
        applyPosts(demo)
        setNodeStatus('no node reachable — showing demo posts (run a volunteer node to go live)')
      }
    }
  }, [nodeUrl, applyPosts, firstSeen])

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
      const client = new NodeClient(nodeUrl)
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
  }, [posts, encryptedPosts, identity?.publicKeyHex])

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
    if (!query.trim()) return visiblePosts
    // Score ties break by effective time from the reader's local
    // first-seen record, so a future-dated post cannot win a
    // search tie over earlier arrivals (docs/RELIABLE_TIME.md).
    return searchPosts(visiblePosts, query, undefined, firstSeen).map(
      (r) => r.post,
    )
  }, [visiblePosts, query, firstSeen])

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
    if (!query.trim()) return eligible
    return searchEncryptedPosts(eligible, query, undefined, firstSeen).map(
      (r) => r.post,
    )
  }, [encryptedPosts, blocked, follows, showFollowedOnly, query, firstSeen])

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
    applyDraftFor(created.publicKeyHex)
    setNotice(
      saved
        ? 'Identity created locally. Your private key never leaves this browser — back it up below.'
        : 'Identity created for this session only: this browser refused to store the private key (storage full or blocked), so it will not survive a reload. Back it up below right now.',
    )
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
      setNotice('Could not delete the private key from this browser (storage blocked) — it is still stored here. Clear this site\'s data in your browser settings to remove it.')
      return
    }
    setIdentity(null)
    applyDraftFor(null)
    setForgetArmed(false)
    setNotice('Identity forgotten in this browser. The key still exists wherever you backed it up.')
  }

  const handleImportIdentity = () => {
    // Importing over an existing identity replaces it in this
    // browser — the same one-way door as forgetting — so that case
    // takes a second, confirming click. With no identity loaded,
    // there is nothing to lose and one click imports.
    if (identity && !importArmed) {
      setImportArmed(true)
      return
    }
    try {
      const imported = identityFromSecretHex(importKey.trim())
      const saved = saveIdentity(localStorage, imported)
      setIdentity(imported)
      applyDraftFor(imported.publicKeyHex)
      setImportKey('')
      setImportArmed(false)
      setForgetArmed(false)
      setNotice(
        saved
          ? `Identity imported: ${imported.pseudonym}`
          : `Identity imported for this session only: ${imported.pseudonym}. This browser refused to store the private key (storage full or blocked), so it will not survive a reload — keep your backup.`,
      )
    } catch {
      setImportArmed(false)
      setNotice('Invalid key — expected 64 hex characters (32 bytes).')
    }
  }

  const handlePublish = async () => {
    if (!identity) {
      setNotice('Create an identity first (Identity tab).')
      return
    }
    if (!title.trim() || !body.trim()) {
      setNotice('A post needs a title and a body.')
      return
    }
    // Protocol limits are checked here, in the open, before signing —
    // never discovered as a silent refusal after the draft is gone.
    const tagList = tags.split(',').map((t) => t.trim()).filter(Boolean)
    const bodyBytes = new TextEncoder().encode(body).length
    const bodyLimit = encryptPost ? MAX_CIPHERTEXT_BYTES : MAX_BODY_BYTES
    if (title.trim().length > MAX_TITLE_CHARS) {
      setNotice(`Not published: the title is ${title.trim().length} characters and the protocol limit is ${MAX_TITLE_CHARS}. Shorten it — your draft is untouched.`)
      return
    }
    if (bodyBytes > bodyLimit) {
      setNotice(`Not published: the body is ${bodyBytes.toLocaleString()} bytes and the limit is ${bodyLimit.toLocaleString()} bytes${encryptPost ? ' of ciphertext (about 1 MiB of text)' : ' (256 KiB)'}. Shorten it — your draft is untouched.`)
      return
    }
    if (tagList.length > MAX_TAGS || tagList.some((t) => t.length > MAX_TAG_CHARS)) {
      setNotice(`Not published: at most ${MAX_TAGS} tags, each at most ${MAX_TAG_CHARS} characters. Fix the tags — your draft is untouched.`)
      return
    }
    if (new Set(tagList).size !== tagList.length) {
      setNotice('Not published: tags must be unique — remove the duplicate. Your draft is untouched.')
      return
    }
    setPublishing(true)
    try {
      if (encryptPost) {
        // The body is encrypted locally with a fresh random key; only
        // the signed envelope travels to the node. The key is shown
        // once below — save it now, it is never stored or sent.
        const { post, key } = await createEncryptedPost(identity, title, body, tagList)
        const client = new NodeClient(nodeUrl)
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
          setEncryptedPosts(nextLocked)
          saveCachedEncryptedPosts(localStorage, nextLocked, firstSeen)
          setEncryptedVerified((prev) => new Map(prev).set(post.cid, true))
          setTitle('')
          setBody('')
          setTags('')
          setDraftRestored(false)
          setNotice(
            `Encrypted post published and confirmed on the node. CID: ${post.cid.slice(0, 24)}… — save the key below now: it is shown once and never sent to the node.`,
          )
        } else if (result.status === null) {
          setNotice(
            `Not published: no node answered at ${nodeUrl}. Your draft is kept below — check the node address or run a volunteer node, then publish again. The key below unlocks only this unconfirmed envelope (CID ${post.cid.slice(0, 24)}…); publishing the draft again creates a fresh envelope with a fresh key.`,
          )
        } else if (result.error) {
          setNotice(
            `Not published: the node refused it (HTTP ${result.status}: ${result.error}). Your draft is kept below. The key below unlocks only this unconfirmed envelope (CID ${post.cid.slice(0, 24)}…); publishing the draft again creates a fresh envelope with a fresh key.`,
          )
        } else {
          setNotice(
            `Not published: the node answered but does not hold this envelope — it refused it under its local policy (anti-spam quota, denylist, or pruning). Your draft is kept below; try another node or wait for the quota window. The key below unlocks only this unconfirmed envelope (CID ${post.cid.slice(0, 24)}…).`,
          )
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
      const client = new NodeClient(nodeUrl)
      // Confirmed means read back from the node. A node answers
      // "stored" even when its anti-spam quota silently drops the
      // post, so the draft is cleared — and "published" claimed —
      // only when the node provably holds the exact signed post.
      const result = await client.publish(post)
      if (!result.confirmed) {
        if (result.status === null) {
          setNotice(
            `Not published: no node answered at ${nodeUrl}. Your draft is kept below — check the node address or run a volunteer node, then publish again.`,
          )
        } else if (result.error) {
          setNotice(
            `Not published: the node refused it (HTTP ${result.status}: ${result.error}). Your draft is kept below.`,
          )
        } else {
          setNotice(
            'Not published: the node answered but does not hold this post — it refused it under its local policy (anti-spam quota, denylist, or pruning). Your draft is kept below; try another node or wait for the quota window.',
          )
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
      setNotice(
        `Published and confirmed on the node. CID: ${post.cid.slice(0, 24)}… — volunteers will replicate it.`,
      )
      setTab('read')
    } catch (error) {
      // Signing/encryption itself failed (for example a body that
      // seals past the ciphertext cap): say so, keep the draft.
      setNotice(
        `Not published: ${error instanceof Error ? error.message : 'could not sign the post'}. Your draft is kept below.`,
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
      setNotice(`Tip address rejected: ${error}`)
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
    const client = new NodeClient(nodeUrl)
    const verified = await client.publishTips(profile).catch(() => null)
    if (verified === null) return false
    rememberCachedTipProfiles(localStorage, [verified])
    applyTipProfiles([[profile.author, verified] as const])
    return true
  }

  const handlePublishTips = async () => {
    if (!identity) {
      setNotice('Create an identity first (Identity tab).')
      return
    }
    if (tipList.length === 0) return
    setPublishingTips(true)
    try {
      const profile = await createTipProfile(identity, tipList)
      const confirmed = await publishTipsConfirmed(profile)
      setNotice(
        confirmed
          ? `Tip addresses published — readers can now tip ${identity.pseudonym} directly, with no platform and no cut.`
          : 'Signed locally, but the node did not confirm holding this profile (unreachable, or it already holds a newer one) — not published yet. Try again when a node answers.',
      )
    } finally {
      setPublishingTips(false)
    }
  }

  const handleRetractTips = async () => {
    if (!identity) {
      setNotice('Create an identity first (Identity tab).')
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
      setNotice(
        confirmed
          ? 'Tip addresses retracted — the node now serves your signed empty profile, so readers are told not to send to your previously published addresses. Nodes that never sync (or older nodes) may still show the old ones.'
          : 'Signed locally, but the node did not confirm holding the retraction (unreachable, an older node that rejects empty profiles, or it already holds a newer profile) — your old addresses may still be served. Try again when a current node answers.',
      )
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
      const client = new NodeClient(nodeUrl)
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
      setNotice('Sequence number must be a whole number starting at 1, higher than any you have used before for this key.')
      return null
    }
    return seq
  }

  const handlePublishCommitment = async () => {
    if (!identity) {
      setNotice('Create an identity first (Identity tab).')
      return
    }
    const seq = parseRevocationSeq()
    if (seq === null) return
    setPublishingRevocation(true)
    try {
      const statement = await createCommitStatement(identity, successorKey, seq)
      const client = new NodeClient(nodeUrl)
      const ok = await client.publishRevocation(statement).catch(() => false)
      if (ok) await refreshOwnKeyStatus(identity.publicKeyHex)
      setNotice(
        ok
          ? `Successor pre-commitment published (seq ${seq}). Only the hash of the successor key was revealed. Back up the successor private key offline — if you lose it, a later rotation points readers to a dead identity.`
          : 'Signed locally, but the node did not confirm holding this exact statement — it may be unreachable, or it may already hold a newer or different statement for this key. Check the sequence number is higher than any you used before, then try again when a node answers.',
      )
    } catch (error) {
      setNotice(`Pre-commitment rejected: ${error instanceof Error ? error.message : 'invalid input'}`)
    } finally {
      setPublishingRevocation(false)
    }
  }

  const handleRevokeKey = async () => {
    if (!identity) {
      setNotice('Create an identity first (Identity tab).')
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
      const client = new NodeClient(nodeUrl)
      const ok = await client.publishRevocation(statement).catch(() => false)
      if (ok) await refreshOwnKeyStatus(identity.publicKeyHex)
      setNotice(
        ok
          ? successor
            ? `Key revoked and rotated (seq ${seq}). Readers will see the banner and may choose to follow the successor — followers do not transfer automatically. Publish under the successor key from now on (import it in the Identity tab).`
            : `Key revoked with no successor (seq ${seq}). Readers will see this key as retired. This cannot be undone.`
          : 'Signed locally, but the node did not confirm holding this exact statement — it may be unreachable, or it may already hold a newer or different statement for this key. Check the sequence number is higher than any you used before, then try again when a node answers.',
      )
    } catch (error) {
      setNotice(`Revocation rejected: ${error instanceof Error ? error.message : 'invalid input'}`)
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
      const client = new NodeClient(nodeUrl)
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
          setEncryptedPosts(remainingLocked)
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
        setNotice(
          locked
            ? 'Retract tombstone published and confirmed on the node. Nodes that verify it stop serving the locked post and pass the tombstone on — but copies already downloaded are not erased, a key already sold or shared still opens them, and an older node may keep serving the envelope.'
            : 'Retract tombstone published and confirmed on the node. Nodes that verify it stop serving the post and pass the tombstone on — but copies already downloaded or archived are not erased, and a node may refuse tombstones.',
        )
      } else {
        setNotice(
          `Signed locally, but the node did not confirm holding your tombstone — it may be unreachable, an older node that rejects this tombstone, or it may already hold a stranger's pre-tombstone for this ${locked ? 'locked post' : 'post'}, which retracts nothing. The ${locked ? 'locked post' : 'post'} may still be served; try another node.`,
        )
      }
    } catch (error) {
      setNotice(`Retract rejected: ${error instanceof Error ? error.message : 'invalid input'}`)
    } finally {
      setRetractingCid(null)
      setRetractArmedCid(null)
    }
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

  return (
    <div className="app">
      <header className="header">
        <div className="brand">
          <span className="logo">▚ CYPHERSTACK</span>
          <span className="tagline">the uncensorable substack</span>
        </div>
        <p className="manifesto-line">
          Ideas are not crimes. No accounts. No takedowns. Keys, hashes, and volunteers.
        </p>
      </header>

      <nav className="tabs">
        <button className={tab === 'read' ? 'active' : ''} onClick={() => setTab('read')}>
          ▤ Read
        </button>
        <button className={tab === 'write' ? 'active' : ''} onClick={() => setTab('write')}>
          ✎ Write
        </button>
        <button className={tab === 'identity' ? 'active' : ''} onClick={() => setTab('identity')}>
          ⚿ Identity {identity ? `(${identity.pseudonym})` : '(none)'}
        </button>
      </nav>

      {notice && (
        <div className="notice" onClick={() => setNotice(null)}>
          {notice} <span className="dismiss">×</span>
        </div>
      )}

      {tab === 'read' && (
        <main>
          <div className="toolbar">
            <span className={`status ${nodeStatus.startsWith('connected') ? 'ok' : 'warn'}`}>
              ● {nodeStatus}
            </span>
            <label className="node-url">
              node:
              <input
                value={nodeUrl}
                onChange={(e) => setNodeUrl(e.target.value)}
                onBlur={() => {
                  // Persist only a well-formed address,
                  // normalized; an invalid edit applies to
                  // nothing and never clobbers the stored one.
                  const normalized = normalizeNodeUrl(nodeUrl)
                  if (normalized !== null) {
                    setNodeUrl(normalized)
                    saveNodeUrl(localStorage, normalized)
                  }
                  void loadPosts()
                }}
                spellCheck={false}
              />
            </label>
            <button className="btn small" onClick={() => void loadPosts()}>
              ↻ refresh
            </button>
            <label className="toggle">
              <input
                type="checkbox"
                checked={showFollowedOnly}
                onChange={(e) => setShowFollowedOnly(e.target.checked)}
              />
              followed only
            </label>
            <label className="node-url">
              search:
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="words, &quot;exact phrase&quot;, prefix*"
                spellCheck={false}
              />
            </label>
            <span className="count">
              {query.trim()
                ? `${searchedPosts.length} match(es) for “${query.trim()}” · `
                : ''}
              {visiblePosts.length} post(s) · {visibleLocked.length} locked · {follows.size} followed · {blocked.size} blocked
            </span>
          </div>

          {selected ? (
            <article className="post-full">
              <button className="btn small" onClick={() => setSelected(null)}>
                ← back to feed
              </button>
              <h1>{selected.title}</h1>
              <PostMeta
                post={selected}
                verified={verified.get(selected.cid)}
                follows={follows}
                onFollow={toggleFollow}
                onBlock={toggleBlock}
                nodeUrl={nodeUrl}
                tipProfile={tipProfiles.get(selected.author)}
                onTipProfile={applyTipProfiles}
              />
              <RevocationBanner
                status={keyStatuses.get(selected.author)}
                follows={follows}
                onFollow={toggleFollow}
              />
              <div
                className="post-body"
                dangerouslySetInnerHTML={{ __html: renderMarkdown(selected.body) }}
              />
              <p className="cid">CID: <code>{selected.cid}</code></p>
              {identity && identity.publicKeyHex === selected.author && (
                <RetractButton
                  post={selected}
                  armed={retractArmedCid === selected.cid}
                  busy={retractingCid === selected.cid}
                  onRetract={handleRetract}
                />
              )}
            </article>
          ) : searchedPosts.length === 0 ? (
            <p className="empty">
              {query.trim()
                ? `No posts match “${query.trim()}”. Search only covers posts this browser already fetched — try fewer words, or “exact phrase”, or a prefix like mesh*.`
                : 'Nothing here yet. '}
              {!query.trim() && (showFollowedOnly ? 'Follow a publication, or turn off “followed only”.' : 'Run a volunteer node and publish the first post.')}
            </p>
          ) : (
            <ul className="feed">
              {searchedPosts.map((post) => (
                <li key={post.cid} className="card" onClick={() => setSelected(post)}>
                  <h2>{post.title}</h2>
                  <PostMeta
                    post={post}
                    verified={verified.get(post.cid)}
                    follows={follows}
                    onFollow={toggleFollow}
                    onBlock={toggleBlock}
                    nodeUrl={nodeUrl}
                    tipProfile={tipProfiles.get(post.author)}
                    onTipProfile={applyTipProfiles}
                  />
                  <RevocationBanner
                    status={keyStatuses.get(post.author)}
                    follows={follows}
                    onFollow={toggleFollow}
                  />
                  <p className="excerpt">{post.body.slice(0, 200)}{post.body.length > 200 ? '…' : ''}</p>
                  <div className="tags">
                    {post.tags.map((t) => (
                      <span key={t} className="tag">#{t}</span>
                    ))}
                  </div>
                  {identity && identity.publicKeyHex === post.author && (
                    <RetractButton
                      post={post}
                      armed={retractArmedCid === post.cid}
                      busy={retractingCid === post.cid}
                      onRetract={handleRetract}
                    />
                  )}
                </li>
              ))}
            </ul>
          )}
          {!selected && visibleLocked.length > 0 && (
            <section className="locked-section">
              <h2>🔒 Locked posts — encrypted, key required</h2>
              <p className="hint">
                These bodies are encrypted: the node hosts only the envelope, and the author sells
                or shares the key through their own channel. Unlocking happens here, in this
                browser — the key is never sent anywhere.
              </p>
              <ul className="feed">
                {visibleLocked.map((post) => (
                  <LockedPostCard
                    key={post.cid}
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
                  />
                ))}
              </ul>
            </section>
          )}
        </main>
      )}

      {tab === 'write' && (
        <main className="writer">
          <h1>Write &amp; publish</h1>
          <p className="hint">
            Your post is signed locally with your key and sent to a volunteer node as a signed,
            content-addressed document. The node can verify it — it cannot edit it. Other nodes
            replicate it. There is no editor, no review queue, no delete button that works
            across the network.
          </p>
          <p className="hint">
            {draftRestored
              ? 'Restored your unsaved draft from this browser. '
              : ''}
            Your draft autosaves in this browser only — never sent anywhere — and survives a
            reload. It is forgotten when publishing is confirmed or you empty the fields;
            clearing site data forgets it too.
          </p>
          {!identity && (
            <p className="warn-box">
              You have no identity yet. Go to the <strong>Identity</strong> tab and create one —
              it takes one click and asks for nothing about you.
            </p>
          )}
          <label>
            Title
            <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Ideas are not crimes" />
          </label>
          <p className="hint">
            {title.trim().length} / {MAX_TITLE_CHARS} characters
            {title.trim().length > MAX_TITLE_CHARS ? ' — over the protocol limit; shorten the title to publish.' : ''}
          </p>
          <label>
            Body (Markdown)
            <textarea
              value={body}
              onChange={(e) => setBody(e.target.value)}
              rows={12}
              placeholder={'Write freely.\n\nYour key is your byline. The network is your publisher.'}
            />
          </label>
          <p className="hint">
            {draftBodyBytes.toLocaleString()} / {draftBodyLimit.toLocaleString()} bytes
            {encryptPost ? ' of ciphertext (about 1 MiB of text)' : ' (256 KiB)'}
            {draftBodyBytes > draftBodyLimit ? ' — over the protocol limit; shorten the body to publish.' : ''}
          </p>
          <label>
            Tags (comma-separated)
            <input value={tags} onChange={(e) => setTags(e.target.value)} placeholder="freedom, essay" />
          </label>
          <p className="hint">
            {draftTagList.length} / {MAX_TAGS} tags, each at most {MAX_TAG_CHARS} characters, no duplicates
            {draftTagList.length > MAX_TAGS || draftTagList.some((t) => t.length > MAX_TAG_CHARS)
              ? ' — over the protocol limit; fix the tags to publish.'
              : new Set(draftTagList).size !== draftTagList.length
                ? ' — a tag is duplicated; remove it to publish.'
                : ''}
          </p>
          <label className="toggle">
            <input
              type="checkbox"
              checked={encryptPost}
              onChange={(e) => setEncryptPost(e.target.checked)}
            />
            Encrypt this post — only readers with the key can read it
          </label>
          {encryptPost && (
            <p className="hint">
              The body is encrypted in this browser with a fresh random key before anything is
              sent. The title and tags stay public, as a teaser. The key is shown once after
              publishing — save it, then sell or share it through your own channel. The protocol
              never enforces a paywall and never sees the key; lose the key and the body is
              unreadable forever.
            </p>
          )}
          <div className="writer-actions">
            <button className="btn primary" onClick={() => void handlePublish()} disabled={publishing || !identity || draftOverLimit}>
              {publishing ? 'Signing, publishing & confirming…' : 'Sign locally & publish'}
            </button>
            {draftOverLimit && <span className="as">over a protocol limit above — nothing will be sent until it fits</span>}
            {identity && <span className="as">as {identity.pseudonym}</span>}
          </div>
          {publishedKey && (
            <div className="warn-box">
              <p><strong>Save this decryption key now — it is shown once.</strong></p>
              <p>
                This is the only copy. It was never sent to the node and is not stored anywhere.
                Share or sell it through your own channel; anyone with it can read the post, and
                anyone without it cannot — not even the node that hosts it.
              </p>
              <textarea readOnly rows={2} value={publishedKey} onFocus={(e) => e.target.select()} />
              <div className="writer-actions">
                <button
                  className="btn"
                  onClick={() => {
                    void navigator.clipboard.writeText(publishedKey).then(() => setKeyCopied(true)).catch(() => setNotice('Copy failed — select the key manually.'))
                  }}
                >
                  {keyCopied ? 'Key copied' : 'Copy key'}
                </button>
                <button className="btn" onClick={() => setPublishedKey(null)}>
                  I saved it — hide the key
                </button>
              </div>
            </div>
          )}

          <h2>Your tip addresses</h2>
          <p className="hint">
            Optional. Publish the payment addresses readers can tip you at — signed with your key,
            served by the node, no processor and no cut. The signature proves these addresses came
            from your key; it does not prove you control the payment address, and readers are warned
            to verify the full address before sending anything. Publishing replaces your previous
            profile. To stop receiving tips entirely, retract: that publishes a signed empty
            profile, and readers who fetch it are told not to send to your previously
            published addresses.
          </p>
          {tipList.length > 0 && (
            <div className="tips-list">
              {tipList.map((a, i) => (
                <p key={a.address}>
                  <strong>{a.network}:</strong> <code>{a.address}</code>
                  {a.label ? ` (${a.label})` : ''}{' '}
                  <button className="btn tiny" onClick={() => handleRemoveTipAddress(i)}>
                    remove
                  </button>
                </p>
              ))}
            </div>
          )}
          <div className="tips-form">
            <select value={tipNetwork} onChange={(e) => setTipNetwork(e.target.value)}>
              {SUPPORTED_NETWORKS.map((n) => (
                <option key={n} value={n}>{n}</option>
              ))}
            </select>
            <input
              value={tipAddress}
              onChange={(e) => setTipAddress(e.target.value)}
              placeholder="payment address"
              spellCheck={false}
            />
            <input
              value={tipLabel}
              onChange={(e) => setTipLabel(e.target.value)}
              placeholder="label (optional)"
              spellCheck={false}
            />
            <button className="btn small" onClick={handleAddTipAddress} disabled={tipList.length >= 8 || !tipAddress.trim()}>
              Add address
            </button>
          </div>
          <div className="writer-actions">
            <button className="btn" onClick={() => void handlePublishTips()} disabled={publishingTips || !identity || tipList.length === 0}>
              {publishingTips ? 'Signing & publishing…' : 'Sign & publish tip addresses'}
            </button>
            {tipList.length > 0 && <span className="as">{tipList.length} address(es)</span>}
            <button
              className="btn danger"
              onClick={() => void handleRetractTips()}
              disabled={publishingTips || !identity}
            >
              {retractTipsArmed
                ? 'Confirm: retract all tip addresses'
                : 'Retract all tip addresses…'}
            </button>
            {retractTipsArmed && (
              <button className="btn" onClick={() => setRetractTipsArmed(false)}>
                Cancel
              </button>
            )}
          </div>
          {retractTipsArmed && (
            <p className="warn-box">
              <strong>This publishes a signed empty profile.</strong> Nodes that store it stop
              serving your old addresses and tell readers not to send to them. You can publish
              new addresses later; nodes that never sync may keep showing the old ones.
            </p>
          )}
          <h2>Key revocation &amp; rotation</h2>
          <p className="hint">
            If this key is ever lost or stolen, a signed revocation is how you tell readers
            &ldquo;that key is no longer me&rdquo;. The strong form is planned ahead: generate a
            successor identity offline, back up its private key, and publish a{' '}
            <strong>pre-commitment</strong> now — only the hash of the successor public key is
            revealed. A later rotation to that successor is then a <em>committed</em> rotation.
            Without a pre-commitment, a rotation is <em>uncommitted</em>: anyone holding this key
            could have signed it, and readers are told to verify the successor out-of-band.
            Revoking is <strong>irreversible</strong> — no statement can un-revoke a key — and it
            is not a takedown: your posts stay readable, with a banner. Followers, tip profiles,
            and reputation do not transfer to the successor automatically.
          </p>
          {identity && keyStatuses.get(identity.publicKeyHex) && (
            <p className="hint">
              This key&rsquo;s current status on the node:{' '}
              <strong>{keyStatuses.get(identity.publicKeyHex)?.state}</strong>
              {keyStatuses.get(identity.publicKeyHex)?.seq != null
                ? ` (seq ${keyStatuses.get(identity.publicKeyHex)?.seq})`
                : ''}
              . Your next statement needs a higher sequence number.
            </p>
          )}
          <div className="tips-form">
            <input
              value={successorKey}
              onChange={(e) => {
                setSuccessorKey(e.target.value)
                setRevokeArmed(false)
              }}
              placeholder="successor PUBLIC key (64 hex chars) — never a private key"
              spellCheck={false}
              style={{ flex: '1 1 320px' }}
            />
            <label className="node-url">
              seq:
              <input
                value={revocationSeq}
                onChange={(e) => {
                  setRevocationSeq(e.target.value)
                  setRevokeArmed(false)
                }}
                inputMode="numeric"
                spellCheck={false}
                style={{ width: '70px' }}
              />
            </label>
          </div>
          <p className="hint">
            The sequence number must increase with every statement for this key (first statement:
            1; pre-commitment first, then a higher number to revoke). Paste only the
            successor&rsquo;s <strong>public</strong> key here. For a plain retirement with no
            successor, leave the successor field empty and revoke.
          </p>
          <div className="writer-actions">
            <button
              className="btn"
              onClick={() => void handlePublishCommitment()}
              disabled={publishingRevocation || !identity || !successorKey.trim()}
            >
              {publishingRevocation ? 'Signing & publishing…' : 'Sign & publish pre-commitment'}
            </button>
            <button
              className="btn danger"
              onClick={() => void handleRevokeKey()}
              disabled={publishingRevocation || !identity}
            >
              {publishingRevocation
                ? 'Signing & publishing…'
                : revokeArmed
                  ? successorKey.trim()
                    ? 'Confirm: revoke this key and rotate — irreversible'
                    : 'Confirm: revoke this key with no successor — irreversible'
                  : successorKey.trim()
                    ? 'Revoke this key & rotate to successor…'
                    : 'Revoke this key (retire, no successor)…'}
            </button>
            {revokeArmed && (
              <button className="btn" onClick={() => setRevokeArmed(false)}>
                Cancel
              </button>
            )}
          </div>
          {revokeArmed && (
            <p className="warn-box">
              <strong>Last check before this becomes permanent.</strong> Make sure the successor
              private key is backed up offline and that you can import it — rotating to a key
              whose backup is lost points readers to a dead identity. After revoking, publish
              under the successor key; this key stays retired forever, and anyone holding it can
              still sign posts that readers will see under the revoked banner.
            </p>
          )}
          {body && (
            <div className="preview">
              <h3>Preview</h3>
              <div dangerouslySetInnerHTML={{ __html: renderMarkdown(body) }} />
            </div>
          )}
        </main>
      )}

      {tab === 'identity' && (
        <main className="identity-panel">
          <h1>Your identity</h1>
          <p className="hint">
            An identity is an Ed25519 keypair generated in this browser. The public key is your
            pseudonym — the byline readers follow. The private key never leaves this device.
            There is no account to suspend because there is no account.
          </p>
          {identity ? (
            <>
              <div className="id-card">
                <p><strong>Pseudonym:</strong> {identity.pseudonym}</p>
                <p><strong>Public key:</strong> <code>{identity.publicKeyHex}</code></p>
                <p><strong>Fingerprint:</strong> <code>{shortKey(identity.publicKeyHex)}</code></p>
              </div>
              <h2>Back up your private key</h2>
              <p className="hint">
                Anyone with this key can publish as you. Store it offline — on paper, in a password
                manager, anywhere except a chat message. Lose it and the pseudonym is gone: there is
                no password reset, because there is nobody to reset it with.
              </p>
              <textarea readOnly rows={2} value={backupHex(identity)} onFocus={(e) => e.target.select()} />
              <div className="writer-actions">
                <button className="btn danger" onClick={handleForgetIdentity}>
                  {forgetArmed
                    ? 'Confirm: forget this identity — irreversible without a backup'
                    : 'Forget this identity in this browser…'}
                </button>
                {forgetArmed && (
                  <button className="btn" onClick={() => setForgetArmed(false)}>
                    Cancel
                  </button>
                )}
              </div>
              {forgetArmed && (
                <p className="warn-box">
                  <strong>Last check.</strong> This deletes the private key from this browser.
                  If you have not backed it up offline, the pseudonym {identity.pseudonym} is
                  gone forever — there is no password reset, because there is nobody to reset
                  it with. Your published posts stay on the network either way.
                </p>
              )}
            </>
          ) : (
            <div className="writer-actions">
              <button className="btn primary" onClick={handleCreateIdentity}>
                Generate my anonymous identity
              </button>
            </div>
          )}
          <h2>Import an existing identity</h2>
          <p className="hint">
            Paste the 64-hex-character private key from a backup (a legacy 128-hex-character backup is also accepted).
            {identity
              ? ` Importing replaces ${identity.pseudonym} in this browser — back up its private key above first if you ever want it back.`
              : ''}
          </p>
          <input
            value={importKey}
            onChange={(e) => {
              setImportKey(e.target.value)
              setImportArmed(false)
            }}
            placeholder="64 hex characters…"
            spellCheck={false}
          />
          <div className="writer-actions">
            <button className="btn" onClick={handleImportIdentity} disabled={!importKey.trim()}>
              {identity && importArmed
                ? `Confirm: replace ${identity.pseudonym} with the imported identity`
                : identity
                  ? 'Import identity (replaces current)…'
                  : 'Import identity'}
            </button>
            {identity && importArmed && (
              <button className="btn" onClick={() => setImportArmed(false)}>
                Cancel
              </button>
            )}
          </div>
          {identity && importArmed && (
            <p className="warn-box">
              <strong>Last check.</strong> The current private key will be overwritten in this
              browser. Without an offline backup of it, {identity.pseudonym} cannot be
              recovered here. Published posts stay on the network either way.
            </p>
          )}
        </main>
      )}

      <footer>
        <p>
          CypherStack v0.1 — an open protocol, not a company. No central server, no accounts,
          no logs, no global takedown. Moderation is yours: follow and block locally.
          Voluntary tips are live: authors publish signed payment addresses and readers tip them
          directly — no processor, no cut. Encrypted posts are live too: an author can lock a
          post's body behind a key they sell or share through their own channel, while the title
          stays public. Key revocation is live too: authors can pre-commit to a successor key
          and later revoke or rotate, and readers see a verified banner on posts from a retired
          key — a warning, never a takedown. Author retract is live too: you can sign a
          tombstone for your own post or locked envelope and nodes that verify it stop
          serving it — copies already downloaded are not erased, and a key already
          shared still opens them. <a href="https://github.com/ScorpionCodeBr/cypherstack" target="_blank" rel="noreferrer">Contribute on GitHub</a>.
        </p>
      </footer>
    </div>
  )
}

// Retract control, shown only on your own posts and locked
// envelopes. Two-step: the first click arms and states the limit
// plainly, the second signs and publishes the tombstone. It stops
// the click from selecting the post card underneath.
function RetractButton({
  post,
  armed,
  busy,
  onRetract,
}: {
  post: { cid: string; author: string }
  armed: boolean
  busy: boolean
  onRetract: (post: { cid: string; author: string }) => Promise<void>
}) {
  const locked = post.cid.startsWith('cs1-enc-')
  return (
    <p className="retract-row" onClick={(e) => e.stopPropagation()}>
      <button
        className="btn small"
        disabled={busy}
        onClick={() => void onRetract(post)}
      >
        {busy
          ? 'signing & publishing…'
          : armed
            ? 'sign & publish retract tombstone'
            : locked
              ? 'retract this locked post'
              : 'retract this post'}
      </button>
      {armed && !busy && (
        <span className="hint">
          {' '}
          Nodes that verify it stop serving this{' '}
          {locked ? 'locked post' : 'post'} and pass the tombstone
          on. Copies already downloaded or archived are not erased
          {locked
            ? ', and a key already sold or shared still opens them'
            : ''}
          , and this cannot be unsigned.
        </span>
      )}
    </p>
  )
}

function RevocationBanner({
  status,
  follows,
  onFollow,
}: {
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
        Key pre-commitment published: this author has committed to a successor key (hash only;
        the successor is not yet revealed). The key itself is not revoked.
      </p>
    )
  }
  const successor = status.successor
  return (
    <div className="revocation-banner" onClick={(e) => e.stopPropagation()}>
      {status.state === 'rotated' && successor ? (
        <>
          <p>
            <strong>This key has been revoked and rotated.</strong> The author key is retired;
            the successor key is <span className="author">anon-{successor.slice(0, 12)}</span>{' '}
            (<code>{successor}</code>).{' '}
            {status.committed
              ? 'This rotation matches a successor commitment the author published with an earlier sequence number — a committed rotation.'
              : 'This rotation does not match any earlier successor commitment — an uncommitted rotation. Anyone holding this key could have signed it, so verify the successor out-of-band before trusting it.'}
          </p>
          <p>
            Posts from the old key remain readable: revocation is not a takedown, and post
            timestamps are author-asserted. Following the successor is your choice — nothing
            transfers automatically.
          </p>
          <button className="btn tiny" onClick={() => onFollow(successor)}>
            {follows.has(successor) ? '✓ following successor' : '+ follow successor'}
          </button>
        </>
      ) : (
        <p>
          <strong>This key has been revoked.</strong> The author key is retired with no successor
          named. Anyone holding the key could have signed the revocation, so treat new posts
          from this key with suspicion. Posts remain readable: revocation is not a takedown, and
          post timestamps are author-asserted.
        </p>
      )}
    </div>
  )
}

function LockedPostCard({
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
}: {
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
      setError('Decryption failed — wrong key, or the envelope was tampered with.')
    }
  }

  return (
    <li className="card locked">
      <h2>{post.title}</h2>
      <div className="meta">
        <span className="author">anon-{post.author.slice(0, 12)}</span>
        <span className="date">{formatDate(post.created_at)}</span>
        <span className={`badge ${verified === true ? 'ok' : verified === false ? 'bad' : ''}`}>
          {verified === true ? '✓ signature valid' : verified === false ? '✗ signature INVALID' : '… verifying'}
        </span>
        <span className="badge">🔒 encrypted</span>
        <button className="btn tiny" onClick={() => onFollow(post.author)}>
          {follows.has(post.author) ? '✓ following' : '+ follow'}
        </button>
        <button className="btn tiny" onClick={() => onBlock(post.author)}>
          block author
        </button>
      </div>
      <RevocationBanner status={status} follows={follows} onFollow={onFollow} />
      <p className="excerpt">
        This post is encrypted — only readers with the decryption key can read it. The author
        sells or shares the key through their own channel; the node hosts only the envelope.
      </p>
      <div className="tags">
        {post.tags.map((t) => (
          <span key={t} className="tag">#{t}</span>
        ))}
      </div>
      {unlocked === null ? (
        <div className="unlock-form">
          <input
            value={keyInput}
            onChange={(e) => setKeyInput(e.target.value)}
            placeholder="paste the 64-hex-character key…"
            spellCheck={false}
          />
          <button className="btn small" onClick={handleUnlock} disabled={!keyInput.trim()}>
            Unlock locally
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
            className="btn small"
            onClick={() => {
              setUnlocked(null)
              setKeyInput('')
            }}
          >
            Lock again
          </button>
        </>
      )}
      {own && (
        <RetractButton
          post={post}
          armed={retractArmed}
          busy={retracting}
          onRetract={onRetract}
        />
      )}
      <p className="cid">CID: <code>{post.cid}</code></p>
    </li>
  )
}

function PostMeta({
  post,
  verified,
  follows,
  onFollow,
  onBlock,
  nodeUrl,
  tipProfile,
  onTipProfile,
}: {
  post: Post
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
    const remembered =
      loadCachedTipProfiles(localStorage)?.profiles ?? []
    try {
      const client = new NodeClient(nodeUrl)
      const profile = await client.fetchTips(post.author)
      const learned = await learnedTipProfile(
        post.author,
        profile,
        remembered,
      )
      if (learned) {
        onTipProfile([[post.author, learned] as const])
      } else if (profile !== null && !tips) {
        // The node answered with a profile that does not verify
        // for this author (forged, tampered, or a stranger's):
        // show nothing from it, and say why.
        setTipsError(
          'This node returned a tip profile that does not verify for this author — nothing is shown from it.',
        )
      }
      // A 404 (profile === null) with a remembered profile keeps
      // the remembered one: this node simply does not hold it.
    } catch {
      if (!tips) {
        setTipsError('Could not load tip addresses from this node.')
      }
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
      setTipsError('Copy failed — select the address manually.')
    }
  }

  return (
    <div className="meta" onClick={(e) => e.stopPropagation()}>
      <span className="author">anon-{post.author.slice(0, 12)}</span>
      <span className="date">{formatDate(post.created_at)}</span>
      <span className={`badge ${verified === true ? 'ok' : verified === false ? 'bad' : ''}`}>
        {verified === true ? '✓ signature valid' : verified === false ? '✗ signature INVALID' : '… verifying'}
      </span>
      <button className="btn tiny" onClick={() => onFollow(post.author)}>
        {follows.has(post.author) ? '✓ following' : '+ follow'}
      </button>
      <button className="btn tiny" onClick={() => onBlock(post.author)}>
        block author
      </button>
      <button className="btn tiny" onClick={() => void loadTips()}>
        {tipsOpen ? 'hide tips' : 'tip author'}
      </button>
      {tipsOpen && (
        <div className="tips-panel">
          {tips === undefined && tipsLoading && !tipsError && (
            <span>loading…</span>
          )}
          {tipsError && <span className="warn">{tipsError}</span>}
          {tips === undefined && tipsChecked && !tipsError && (
            <span>This author has not published tip addresses on this node.</span>
          )}
          {tips && tips.addresses.length === 0 && (
            <span>
              This author has retracted their tip addresses — do not send to any address they
              published before.
            </span>
          )}
          {tips && tips.addresses.length > 0 && (
            <>
              <p>
                Voluntary tips — no platform, no cut. Verify the full address before sending
                anything: a payment sent to a wrong address cannot be reversed.
              </p>
              <ul>
                {tips.addresses.map((a) => (
                  <li key={a.address}>
                    <strong>{a.network}:</strong> <code>{a.address}</code>
                    {a.label ? ` (${a.label})` : ''}
                    <button className="btn tiny" onClick={() => void copyAddress(a.address)}>
                      {copied === a.address ? 'copied' : 'copy'}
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
