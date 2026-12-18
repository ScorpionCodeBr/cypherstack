"""Forged legacy-cache regression tests (reader offline cache).

Fresh documents verify at the client boundary, but a cache written
by an older build that trusted a node unverified — or edited in
storage some other way — can already hold a forged title, body or
ciphertext under a genuine CID and signature. Before the fix the
reader loaded that cache shape-only: the forgery started on screen
unverified, stayed displayed badged invalid under the victim's key
offline, and a cache-only forged envelope was never judged by a
successful node load either, so it merged, re-saved and survived
every later node. Deduplication also ran before any verdict, so a
forgery stored beside the genuine envelope could be the copy that
survived.

These tests compile the real TypeScript modules
(``frontend/src/lib/offline.ts`` with the real ``verifyPost`` /
``verifyEncryptedPost``) and drive the verified loaders the reader
displays from, in Node against a fake storage seeded with that
legacy cache — the same pattern as the offline and publish checks.
The documents are real signed documents made by the Python library.
A second test pins the wiring the harness cannot run: the reader
component imports no shape-only document loader at all.

Run with:  .venv/bin/python -m pytest tests/test_legacy_cache.py -v
"""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "frontend"
sys.path.insert(0, str(ROOT))

from cypherstack.encrypted import EncryptedPost  # noqa: E402
from cypherstack.identity import Identity  # noqa: E402
from cypherstack.post import Post  # noqa: E402

CREATED_AT = 1700000000

HARNESS = r"""
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
const dir = process.argv[2]
const off = await import(pathToFileURL(dir + '/offline.js').href)
const { verifyPost } = await import(pathToFileURL(dir + '/crypto.js').href)
const { verifyEncryptedPost, decryptBody, parseKey } =
  await import(pathToFileURL(dir + '/encrypted.js').href)
const f = JSON.parse(readFileSync(dir + '/fixture.json', 'utf8'))
const { post, post2, envelope, envelopeKey } = f

let assertions = 0
function check(condition, label) {
  assertions += 1
  if (!condition) {
    console.log(JSON.stringify({ ok: false, error: label, assertions }))
    process.exit(1)
  }
  console.log(`  [ok] ${label}`)
}
function storage() {
  const map = new Map()
  return {
    getItem: (k) => map.get(k) ?? null,
    setItem: (k, v) => map.set(k, v),
    removeItem: (k) => map.delete(k),
  }
}
const SAVED_AT = 1700000000000
const seed = (s, key, posts) =>
  s.setItem(key, JSON.stringify({ version: 1, savedAt: SAVED_AT, posts }))
const titles = (loaded) => (loaded?.posts ?? []).map((p) => p.title)

// The legacy attack, as an unverified build could have cached it
// from a lying node: forged words under the genuine CID+signature.
const forgedPost = { ...post, title: 'FORGED', body: 'forged body' }
const badSigPost = { ...post2, signature: '00'.repeat(64) }
const wrongCidPost = { ...post2, cid: `cs1-${'00'.repeat(32)}` }
const forgedEnv = { ...envelope, title: 'FORGED LOCKED' }
const flipped = envelope.ciphertext[0] === 'A' ? 'B' : 'A'
const forgedCipher = {
  ...envelope,
  ciphertext: flipped + envelope.ciphertext.slice(1),
}

// Posts: forgery beside both genuine copies, in either order.
for (const stored of [[forgedPost, post, post2], [post2, post, forgedPost]]) {
  const s = storage(); seed(s, off.OFFLINE_CACHE_KEY, stored)
  const loaded = await off.loadVerifiedCachedPosts(s, verifyPost)
  check(JSON.stringify(titles(loaded).sort()) ===
        JSON.stringify([post.title, post2.title].sort()),
    'same-CID forged cached post dropped, genuine copies kept')
  check(loaded.posts.find((p) => p.cid === post.cid).body === post.body,
    'genuine cached body survives beside the forgery')
  check(loaded.savedAt === SAVED_AT, 'cache age is the original save')
}
let s = storage(); seed(s, off.OFFLINE_CACHE_KEY, [badSigPost, wrongCidPost, post])
check(JSON.stringify(titles(await off.loadVerifiedCachedPosts(s, verifyPost)))
      === JSON.stringify([post.title]),
  'tampered signature and CID mismatch dropped')
s = storage(); seed(s, off.OFFLINE_CACHE_KEY, [forgedPost])
const rawBefore = s.getItem(off.OFFLINE_CACHE_KEY)
check(await off.loadVerifiedCachedPosts(s, verifyPost) === null,
  'forged-only post cache loads null (demo, not a forgery)')
check(s.getItem(off.OFFLINE_CACHE_KEY) === rawBefore,
  'loader rewrites no storage on a failed verdict (wrong clock)')

// Envelopes: duplicate CID used to lose the genuine copy to dedup.
for (const stored of [[envelope, forgedEnv], [forgedEnv, envelope],
                      [forgedCipher, envelope]]) {
  const st = storage(); seed(st, off.ENCRYPTED_CACHE_KEY, stored)
  const loaded =
    await off.loadVerifiedCachedEncryptedPosts(st, verifyEncryptedPost)
  check(loaded.posts.length === 1 && loaded.posts[0].title === envelope.title
        && loaded.posts[0].ciphertext === envelope.ciphertext,
    'forged cached envelope dropped, genuine copy kept')
}
s = storage(); seed(s, off.ENCRYPTED_CACHE_KEY, [forgedEnv])
check(await off.loadVerifiedCachedEncryptedPosts(s, verifyEncryptedPost) === null,
  'forged-only envelope cache loads null')

// Genuine offline reading is unharmed: the envelope still unlocks.
s = storage(); seed(s, off.ENCRYPTED_CACHE_KEY, [forgedEnv, envelope])
let loaded = await off.loadVerifiedCachedEncryptedPosts(s, verifyEncryptedPost)
check(decryptBody(loaded.posts[0].ciphertext, parseKey(envelopeKey))
      === 'the secret body',
  'genuine cached envelope still unlocks offline')

// A successful node load serving no envelope: merge the verified
// cached side and save, exactly as the reader does — the forgery
// that used to persist forever is purged from disk by that save.
const merged = off.mergeEncryptedPosts(loaded.posts, [])
off.saveCachedEncryptedPosts(s, merged)
check(!s.getItem(off.ENCRYPTED_CACHE_KEY).includes('FORGED'),
  'next save from verified lists purges the forgery from disk')
loaded = await off.loadVerifiedCachedEncryptedPosts(s, verifyEncryptedPost)
check(loaded.posts.length === 1 && loaded.posts[0].title === envelope.title,
  'genuine envelope survives the purge')

// A verifier that throws refuses that document, never the cache.
s = storage(); seed(s, off.OFFLINE_CACHE_KEY, [post, post2])
loaded = await off.loadVerifiedCachedPosts(s, async (p) => {
  if (p.cid === post.cid) throw new Error('boom')
  return verifyPost(p)
})
check(JSON.stringify(titles(loaded)) === JSON.stringify([post2.title]),
  'throwing verifier drops one post, not the cache')

// Bounded work: a hand-stuffed entry cannot make startup verify
// thousands of signatures (at most twice the 200-post cap).
const stuffed = Array.from({ length: 900 }, (_, i) => ({
  ...forgedPost,
  cid: `cs1-${i.toString(16).padStart(64, '0')}`,
  created_at: post.created_at + i,
}))
s = storage(); seed(s, off.OFFLINE_CACHE_KEY, stuffed)
let calls = 0
await off.loadVerifiedCachedPosts(s, async (p) => { calls += 1; return verifyPost(p) })
check(calls > 0 && calls <= off.MAX_CACHED_POSTS * 2,
  `verification work bounded (${calls} of 900 stored)`)

console.log(JSON.stringify({ ok: true, assertions }))
"""


def _fixture() -> dict:
    author = Identity.from_seed(bytes.fromhex("11" * 32))
    post = Post.create(author, "Genuine", "genuine body",
                       created_at=CREATED_AT)
    post2 = Post.create(author, "Second", "second body",
                        created_at=CREATED_AT + 60)
    envelope, key = EncryptedPost.create(
        author, "Genuine locked", "the secret body",
        created_at=CREATED_AT)
    return {
        "post": post.to_dict(),
        "post2": post2.to_dict(),
        "envelope": envelope.to_dict(),
        "envelopeKey": key.hex(),
    }


def test_forged_legacy_cache_is_never_displayed():
    if shutil.which("node") is None:
        pytest.skip("node is not on PATH")
    tsc = FRONTEND / "node_modules" / ".bin" / "tsc"
    if not tsc.exists():
        pytest.skip("frontend dependencies not installed "
                    "(run `npm ci` in frontend/)")
    # Inside frontend/ so Node resolves the compiled modules'
    # imports (tweetnacl), as in scripts/publish_check.py.
    tmpdir = Path(tempfile.mkdtemp(prefix="cypherstack-legacy-",
                                   dir=FRONTEND))
    try:
        compile_result = subprocess.run(
            [str(tsc), "--ignoreConfig",
             "src/lib/offline.ts", "src/lib/crypto.ts",
             "src/lib/encrypted.ts",
             "--outDir", str(tmpdir), "--module", "esnext",
             "--target", "es2022", "--moduleResolution", "bundler",
             "--lib", "es2022,dom", "--skipLibCheck"],
            cwd=FRONTEND, capture_output=True, text=True)
        assert compile_result.returncode == 0, (
            compile_result.stdout + compile_result.stderr)
        (tmpdir / "fixture.json").write_text(
            json.dumps(_fixture()), encoding="utf-8")
        (tmpdir / "harness.mjs").write_text(HARNESS, encoding="utf-8")
        result = subprocess.run(
            ["node", str(tmpdir / "harness.mjs"), str(tmpdir)],
            capture_output=True, text=True, timeout=120)
        assert result.returncode == 0, result.stdout + result.stderr
        summary = json.loads(result.stdout.strip().splitlines()[-1])
        assert summary["ok"] is True and summary["assertions"] >= 15
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_reader_imports_no_shape_only_document_loader():
    """The wiring half: every cache read the reader can display
    from — mount seed, node load, offline fallback — goes through
    the verified loaders. The shape-only loaders stay exported for
    the cache module's own bookkeeping, so this fails if the
    component ever imports one again."""
    app = (FRONTEND / "src" / "App.tsx").read_text(encoding="utf-8")
    assert "loadCachedPosts" not in app.replace(
        "loadVerifiedCachedPosts", "")
    assert "loadCachedEncryptedPosts" not in app.replace(
        "loadVerifiedCachedEncryptedPosts", "")
    # Mount seed, online merge and offline fallback, both kinds.
    assert app.count("loadVerifiedCachedPosts(") >= 3
    assert app.count("loadVerifiedCachedEncryptedPosts(") >= 3
