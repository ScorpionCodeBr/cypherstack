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
import { searchPosts } from './lib/search'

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
  const [posts, setPosts] = useState<Post[]>([])
  const [verified, setVerified] = useState<Map<string, boolean>>(new Map())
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

  // Identity import state
  const [importKey, setImportKey] = useState('')

  const loadPosts = useCallback(async () => {
    const client = new NodeClient(nodeUrl)
    try {
      const fetched = await client.fetchAllPosts()
      setPosts(fetched)
      setNodeStatus(`connected to node — ${fetched.length} post(s)`)
    } catch {
      const demo = await buildDemoPosts()
      setPosts(demo)
      setNodeStatus('no node reachable — showing demo posts (run a volunteer node to go live)')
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
      const post = await createPost(
        identity,
        title,
        body,
        tags.split(',').map((t) => t.trim()).filter(Boolean),
      )
      const client = new NodeClient(nodeUrl)
      const ok = await client.publish(post).catch(() => false)
      setPosts((prev) => [post, ...prev])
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
              {visiblePosts.length} post(s) · {follows.size} followed · {blocked.size} blocked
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
          <div className="writer-actions">
            <button className="btn primary" onClick={() => void handlePublish()} disabled={publishing || !identity}>
              {publishing ? 'Signing & publishing…' : 'Sign locally & publish'}
            </button>
            {identity && <span className="as">as {identity.pseudonym}</span>}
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
          Paid subscriptions are out of scope for v0.1; voluntary tips may come later, without a
          central payment processor. <a href="https://github.com/ScorpionCodeBr/cypherstack-uncensorable-substack" target="_blank" rel="noreferrer">Contribute on GitHub</a>.
        </p>
      </footer>
    </div>
  )
}

function PostMeta({
  post,
  verified,
  follows,
  onFollow,
  onBlock,
}: {
  post: Post
  verified: boolean | undefined
  follows: Set<string>
  onFollow: (author: string) => void
  onBlock: (author: string) => void
}) {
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
    </div>
  )
}
