import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  createPost,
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
import { loadCachedPosts, saveCachedPosts } from './lib/offline'
import { searchPosts } from './lib/search'
import {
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

type Tab = 'read' | 'write' | 'identity'

const FOLLOWS_KEY = 'cypherstack.follows'
const BLOCKED_KEY = 'cypherstack.blocked'

function loadSet(key: string): Set<string> {
  try {
    return new Set(JSON.parse(localStorage.getItem(key) ?? '[]') as string[])
  } catch {
    return new Set()
  }
}

function saveSet(key: string, set: Set<string>): void {
  localStorage.setItem(key, JSON.stringify([...set]))
}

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

export default function App() {
  const [tab, setTab] = useState<Tab>('read')
  const [identity, setIdentity] = useState<Identity | null>(() => loadIdentity())
  // Start from the offline cache, so already-fetched posts are readable
  // immediately — even before the node answers, and even with no
  // connection at all. The node refresh replaces them when it can.
  const [posts, setPosts] = useState<Post[]>(() => loadCachedPosts(localStorage)?.posts ?? [])
  const [verified, setVerified] = useState<Map<string, boolean>>(new Map())
  // Encrypted envelopes (v0.4): signed, content-addressed, bodies
  // readable only by key-holders. They are fetched from the node like
  // posts, but never enter the offline cache and never carry a
  // decrypted body — decryption happens in memory, per card.
  const [encryptedPosts, setEncryptedPosts] = useState<EncryptedPost[]>([])
  const [encryptedVerified, setEncryptedVerified] = useState<Map<string, boolean>>(new Map())
  const [nodeStatus, setNodeStatus] = useState<string>('connecting…')
  const [nodeUrl, setNodeUrl] = useState<string>(defaultNodeUrl())
  const [selected, setSelected] = useState<Post | null>(null)
  const [follows, setFollows] = useState<Set<string>>(() => loadSet(FOLLOWS_KEY))
  const [blocked, setBlocked] = useState<Set<string>>(() => loadSet(BLOCKED_KEY))
  const [showFollowedOnly, setShowFollowedOnly] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const [query, setQuery] = useState('')

  // Writer state
  const [title, setTitle] = useState('')
  const [body, setBody] = useState('')
  const [tags, setTags] = useState('')
  const [publishing, setPublishing] = useState(false)
  // Encrypted-post state (v0.4): when on, the body is encrypted with
  // a fresh random key before publishing. The key is shown once, to
  // the author, and never sent to the node — the author sells or
  // shares it through their own channel.
  const [encryptPost, setEncryptPost] = useState(false)
  const [publishedKey, setPublishedKey] = useState<string | null>(null)
  const [keyCopied, setKeyCopied] = useState(false)

  // Tip-address state (v0.4): the author's own payment addresses,
  // published as one signed profile — at most 8, at most 2 per network.
  const [tipNetwork, setTipNetwork] = useState<string>('bitcoin')
  const [tipAddress, setTipAddress] = useState('')
  const [tipLabel, setTipLabel] = useState('')
  const [tipList, setTipList] = useState<TipAddress[]>([])
  const [publishingTips, setPublishingTips] = useState(false)

  // Identity import state
  const [importKey, setImportKey] = useState('')

  const loadPosts = useCallback(async () => {
    const client = new NodeClient(nodeUrl)
    try {
      const fetched = await client.fetchAllPosts()
      setPosts(fetched)
      saveCachedPosts(localStorage, fetched)
      // Encrypted envelopes ride along, verified like posts. They are
      // not cached offline: a locked post needs the node, and a
      // decrypted body must never be written to disk by the reader.
      const locked = await client.fetchAllEncrypted().catch(() => [])
      setEncryptedPosts(locked)
      setNodeStatus(`connected to node — ${fetched.length} post(s), ${locked.length} locked`)
    } catch {
      // No node reachable: fall back to posts this browser already
      // fetched, clearly labelled with their age. Cached posts are
      // still signature-verified before display, like fresh ones.
      const cached = loadCachedPosts(localStorage)
      if (cached) {
        setPosts(cached.posts)
        setNodeStatus(
          `offline — showing ${cached.posts.length} cached post(s) from ${formatDate(cached.savedAt / 1000)}`,
        )
      } else {
        const demo = await buildDemoPosts()
        setPosts(demo)
        setNodeStatus('no node reachable — showing demo posts (run a volunteer node to go live)')
      }
    }
  }, [nodeUrl])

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
    return searchPosts(visiblePosts, query).map((r) => r.post)
  }, [visiblePosts, query])

  // Locked posts are listed separately, below the feed. Search never
  // touches a ciphertext: it matches the plaintext title and tags
  // only, in this browser.
  const visibleLocked = useMemo(() => {
    const q = query.trim().toLowerCase()
    return encryptedPosts.filter((p) => {
      if (blocked.has(p.author)) return false
      if (showFollowedOnly && !follows.has(p.author)) return false
      if (!q) return true
      const haystack = `${p.title} ${p.tags.join(' ')}`.toLowerCase()
      return q.split(/\s+/).every((word) => haystack.includes(word))
    })
  }, [encryptedPosts, blocked, follows, showFollowedOnly, query])

  const toggleFollow = (author: string) => {
    setFollows((prev) => {
      const next = new Set(prev)
      if (next.has(author)) next.delete(author)
      else next.add(author)
      saveSet(FOLLOWS_KEY, next)
      return next
    })
  }

  const toggleBlock = (author: string) => {
    setBlocked((prev) => {
      const next = new Set(prev)
      if (next.has(author)) next.delete(author)
      else next.add(author)
      saveSet(BLOCKED_KEY, next)
      return next
    })
  }

  const handleCreateIdentity = () => {
    const created = generateIdentity()
    saveIdentity(created)
    setIdentity(created)
    setNotice('Identity created locally. Your private key never leaves this browser — back it up below.')
  }

  const handleImportIdentity = () => {
    try {
      const imported = identityFromSecretHex(importKey.trim())
      saveIdentity(imported)
      setIdentity(imported)
      setImportKey('')
      setNotice(`Identity imported: ${imported.pseudonym}`)
    } catch {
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
    setPublishing(true)
    try {
      const tagList = tags.split(',').map((t) => t.trim()).filter(Boolean)
      if (encryptPost) {
        // The body is encrypted locally with a fresh random key; only
        // the signed envelope travels to the node. The key is shown
        // once below — save it now, it is never stored or sent.
        const { post, key } = await createEncryptedPost(identity, title, body, tagList)
        const client = new NodeClient(nodeUrl)
        const ok = await client.publishEncrypted(post).catch(() => false)
        setEncryptedPosts((prev) => [post, ...prev])
        setEncryptedVerified((prev) => new Map(prev).set(post.cid, true))
        setPublishedKey(keyToHex(key))
        setKeyCopied(false)
        setTitle('')
        setBody('')
        setTags('')
        setNotice(
          ok
            ? `Encrypted post published. CID: ${post.cid.slice(0, 24)}… — save the key below now: it is shown once and never sent to the node.`
            : `Encrypted locally (CID ${post.cid.slice(0, 24)}…), but no node was reachable — save the key below now, then publish again when a node answers.`,
        )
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
      const ok = await client.publish(post).catch(() => false)
      const next = [post, ...posts]
      setPosts(next)
      // Your own post joins the offline cache too, so it stays readable
      // here even if the node never answers.
      saveCachedPosts(localStorage, next)
      setVerified((prev) => new Map(prev).set(post.cid, true))
      setTitle('')
      setBody('')
      setTags('')
      setNotice(
        ok
          ? `Published to the node. CID: ${post.cid.slice(0, 24)}… — volunteers will replicate it.`
          : `Signed locally (CID ${post.cid.slice(0, 24)}…), but no node was reachable — the post is kept in this feed only. Run a volunteer node and publish again to spread it.`,
      )
      setTab('read')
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

  const handlePublishTips = async () => {
    if (!identity) {
      setNotice('Create an identity first (Identity tab).')
      return
    }
    if (tipList.length === 0) return
    setPublishingTips(true)
    try {
      const profile = await createTipProfile(identity, tipList)
      const client = new NodeClient(nodeUrl)
      const ok = await client.publishTips(profile).catch(() => false)
      setNotice(
        ok
          ? `Tip addresses published — readers can now tip ${identity.pseudonym} directly, with no platform and no cut.`
          : 'Signed locally, but no node was reachable — the profile is not published yet. Try again when a node answers.',
      )
    } finally {
      setPublishingTips(false)
    }
  }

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
                onBlur={() => void loadPosts()}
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
              />
              <div
                className="post-body"
                dangerouslySetInnerHTML={{ __html: renderMarkdown(selected.body) }}
              />
              <p className="cid">CID: <code>{selected.cid}</code></p>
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
                  />
                  <p className="excerpt">{post.body.slice(0, 200)}{post.body.length > 200 ? '…' : ''}</p>
                  <div className="tags">
                    {post.tags.map((t) => (
                      <span key={t} className="tag">#{t}</span>
                    ))}
                  </div>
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
          <label>
            Body (Markdown)
            <textarea
              value={body}
              onChange={(e) => setBody(e.target.value)}
              rows={12}
              placeholder={'Write freely.\n\nYour key is your byline. The network is your publisher.'}
            />
          </label>
          <label>
            Tags (comma-separated)
            <input value={tags} onChange={(e) => setTags(e.target.value)} placeholder="freedom, essay" />
          </label>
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
            <button className="btn primary" onClick={() => void handlePublish()} disabled={publishing || !identity}>
              {publishing ? 'Signing & publishing…' : 'Sign locally & publish'}
            </button>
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
            profile. Note: a profile always carries at least one address — there is no way to
            publish an empty one yet, so the last address can only be replaced, not removed.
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
          </div>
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
              <textarea readOnly rows={2} value={identity.secretKeyHex} onFocus={(e) => e.target.select()} />
              <div className="writer-actions">
                <button className="btn danger" onClick={() => { forgetIdentity(); setIdentity(null); setNotice('Identity forgotten in this browser. The key still exists wherever you backed it up.') }}>
                  Forget this identity in this browser
                </button>
              </div>
            </>
          ) : (
            <div className="writer-actions">
              <button className="btn primary" onClick={handleCreateIdentity}>
                Generate my anonymous identity
              </button>
            </div>
          )}
          <h2>Import an existing identity</h2>
          <p className="hint">Paste the 64-hex-character private key from a backup.</p>
          <input
            value={importKey}
            onChange={(e) => setImportKey(e.target.value)}
            placeholder="64 hex characters…"
            spellCheck={false}
          />
          <div className="writer-actions">
            <button className="btn" onClick={handleImportIdentity} disabled={!importKey.trim()}>
              Import identity
            </button>
          </div>
        </main>
      )}

      <footer>
        <p>
          CypherStack v0.1 — an open protocol, not a company. No central server, no accounts,
          no logs, no global takedown. Moderation is yours: follow and block locally.
          Voluntary tips are live: authors publish signed payment addresses and readers tip them
          directly — no processor, no cut. Encrypted posts are live too: an author can lock a
          post's body behind a key they sell or share through their own channel, while the title
          stays public. <a href="https://github.com/ScorpionCodeBr/cypherstack-uncensorable-substack" target="_blank" rel="noreferrer">Contribute on GitHub</a>.
        </p>
      </footer>
    </div>
  )
}

function LockedPostCard({
  post,
  verified,
  follows,
  onFollow,
  onBlock,
}: {
  post: EncryptedPost
  verified: boolean | undefined
  follows: Set<string>
  onFollow: (author: string) => void
  onBlock: (author: string) => void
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
}: {
  post: Post
  verified: boolean | undefined
  follows: Set<string>
  onFollow: (author: string) => void
  onBlock: (author: string) => void
  nodeUrl: string
}) {
  // Tip panel (v0.4): fetches the author's signed tip profile from the
  // node on demand, verifies the signature in this browser, and shows
  // the addresses as plain text with a copy button — never as links.
  // `tips === undefined` means not loaded yet; `null` means the author
  // has no profile on this node.
  const [tipsOpen, setTipsOpen] = useState(false)
  const [tips, setTips] = useState<TipProfile | null | undefined>(undefined)
  const [tipsError, setTipsError] = useState<string | null>(null)
  const [copied, setCopied] = useState<string | null>(null)

  const loadTips = async () => {
    if (tips !== undefined || tipsError) {
      setTipsOpen((open) => !open)
      return
    }
    setTipsOpen(true)
    try {
      const client = new NodeClient(nodeUrl)
      const profile = await client.fetchTips(post.author)
      if (profile && (await verifyTipProfile(profile))) {
        setTips(profile)
      } else {
        setTips(null)
      }
    } catch {
      setTipsError('Could not load tip addresses from this node.')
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
          {tips === undefined && !tipsError && <span>loading…</span>}
          {tipsError && <span className="warn">{tipsError}</span>}
          {tips === null && <span>This author has not published tip addresses.</span>}
          {tips && (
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
