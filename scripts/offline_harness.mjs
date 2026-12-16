/**
 * Node side of the offline-cache check.
 *
 * Run by scripts/offline_check.py (do not run by hand unless you have
 * already compiled frontend/src/lib/offline.ts next to this file):
 *
 *   node offline_harness.mjs <compiled-offline.js>
 *
 * It exercises the real TypeScript cache module against a fake
 * in-memory storage: save/load round-trip, corrupt and stale entries,
 * merge rules, the count and byte caps, and a storage that throws —
 * for plain posts, for locked envelopes (ciphertext only: an
 * envelope carrying a key or a plaintext body is refused/dropped),
 * and for retract tombstones (exact six-field shape only: signature
 * verification lives in App.tsx/lib/retract.ts, not in this cache
 * layer, so the fixtures here are shape-valid, not signed).
 * Prints one JSON summary line to stdout and exits non-zero on any
 * failure.
 */

import { pathToFileURL } from 'node:url'

const [offlinePath] = process.argv.slice(2)
if (!offlinePath) {
  console.error('usage: node offline_harness.mjs <offline.js>')
  process.exit(2)
}

const offline = await import(pathToFileURL(offlinePath).href)
const {
  OFFLINE_CACHE_KEY,
  ENCRYPTED_CACHE_KEY,
  RETRACT_CACHE_KEY,
  CACHE_VERSION,
  MAX_CACHED_POSTS,
  MAX_CACHED_ENCRYPTED,
  MAX_CACHE_BYTES,
  MAX_CACHED_RETRACTS,
  MAX_RETRACT_CACHE_BYTES,
  clearCachedEncryptedPosts,
  clearCachedPosts,
  clearCachedRetracts,
  isValidEncryptedPost,
  isValidPost,
  isValidRetractStatementShape,
  loadCachedEncryptedPosts,
  loadCachedPosts,
  loadCachedRetracts,
  mergeEncryptedPosts,
  mergePosts,
  mergeRetracts,
  rememberCachedRetracts,
  saveCachedEncryptedPosts,
  saveCachedPosts,
  saveCachedRetracts,
  trimEncryptedForCache,
  trimForCache,
  trimRetractsForCache,
} = offline

function fail(message, extra = {}) {
  console.log(JSON.stringify({ ok: false, error: message, ...extra }))
  process.exit(1)
}

function check(condition, label) {
  if (!condition) fail(label)
  console.log(`  [ok] ${label}`)
}

/** In-memory stand-in for localStorage. */
function makeStorage() {
  const map = new Map()
  return {
    getItem: (key) => (map.has(key) ? map.get(key) : null),
    setItem: (key, value) => map.set(key, value),
    removeItem: (key) => map.delete(key),
    _raw: (key) => map.get(key) ?? null,
    _setRaw: (key, value) => map.set(key, value),
  }
}

/** A storage whose writes always fail (quota exceeded, private mode). */
function makeFailingStorage() {
  return {
    getItem: () => null,
    setItem: () => {
      throw new Error('QuotaExceededError')
    },
    removeItem: () => {},
  }
}

function makePost(cid, createdAt, body = 'body') {
  return {
    version: 1,
    author: 'a'.repeat(64),
    title: `Post ${cid}`,
    body,
    tags: ['test'],
    created_at: createdAt,
    cid,
    signature: 'b'.repeat(128),
  }
}

const storage = makeStorage()
const before = Date.now()
const posts = [makePost('cs1-aaa', 1000), makePost('cs1-bbb', 2000), makePost('cs1-ccc', 3000)]

// 1. Empty storage has no cache.
check(loadCachedPosts(storage) === null, 'empty storage loads null')

// 2. Save/load round-trip, newest first, savedAt recorded.
check(saveCachedPosts(storage, posts) === true, 'save returns true')
const loaded = loadCachedPosts(storage)
check(loaded !== null, 'saved cache loads back')
check(loaded.posts.length === 3, 'round-trip keeps all 3 posts')
check(loaded.posts[0].cid === 'cs1-ccc', 'round-trip sorts newest first')
check(loaded.savedAt >= before && loaded.savedAt <= Date.now(), 'savedAt is now')
const stored = JSON.parse(storage._raw(OFFLINE_CACHE_KEY))
check(stored.version === CACHE_VERSION, 'stored payload carries the cache version')

// 3. Corrupt JSON loads null and is deleted.
storage._setRaw(OFFLINE_CACHE_KEY, '{not json')
check(loadCachedPosts(storage) === null, 'corrupt cache loads null')
check(storage._raw(OFFLINE_CACHE_KEY) === null, 'corrupt cache entry is deleted')

// 4. Wrong version and bad shapes load null.
storage._setRaw(
  OFFLINE_CACHE_KEY,
  JSON.stringify({ version: 99, savedAt: Date.now(), posts }),
)
check(loadCachedPosts(storage) === null, 'future version loads null')
storage._setRaw(
  OFFLINE_CACHE_KEY,
  JSON.stringify({ version: CACHE_VERSION, savedAt: 'yesterday', posts }),
)
check(loadCachedPosts(storage) === null, 'non-numeric savedAt loads null')

// 5. Invalid entries are filtered, valid ones survive.
const mixed = [
  makePost('cs1-good', 4000),
  { ...makePost('cs1-bad', 5000), signature: 'too-short' },
  { cid: 'cs1-broken' },
]
storage._setRaw(
  OFFLINE_CACHE_KEY,
  JSON.stringify({ version: CACHE_VERSION, savedAt: Date.now(), posts: mixed }),
)
const filtered = loadCachedPosts(storage)
check(
  filtered !== null && filtered.posts.length === 1 && filtered.posts[0].cid === 'cs1-good',
  'invalid entries are filtered, valid ones kept',
)
check(isValidPost(makePost('cs1-x', 1)) === true, 'valid post passes validation')
check(isValidPost({ cid: 'cs1-x' }) === false, 'bare cid fails validation')

// 6. Merge: fresh wins on the same CID, cache-only posts survive.
const merged = mergePosts(
  [makePost('cs1-aaa', 1000, 'old body'), makePost('cs1-old', 500)],
  [makePost('cs1-aaa', 1000, 'fresh body'), makePost('cs1-new', 4000)],
)
check(merged.length === 3, 'merge keeps the union of both sides')
check(merged[0].cid === 'cs1-new', 'merge sorts newest first')
check(
  merged.find((p) => p.cid === 'cs1-aaa').body === 'fresh body',
  'merge lets the fresh copy win on the same CID',
)

// 7. Count cap: newest 200 of 250 survive.
const many = Array.from({ length: 250 }, (_, i) => makePost(`cs1-n${i}`, i))
const trimmed = trimForCache(many)
check(trimmed.length === MAX_CACHED_POSTS, 'count cap keeps 200 posts')
check(trimmed[0].created_at === 249, 'count cap keeps the newest posts')
check(trimmed[trimmed.length - 1].created_at === 50, 'count cap drops the oldest posts')

// 8. Byte cap: oversized bodies are dropped oldest-first.
const big = Array.from({ length: 40 }, (_, i) =>
  makePost(`cs1-big${i}`, i, 'x'.repeat(40_000)),
)
const byteTrimmed = trimForCache(big)
check(byteTrimmed.length > 0, 'byte cap keeps some posts')
check(
  JSON.stringify(byteTrimmed).length <= MAX_CACHE_BYTES,
  'byte cap keeps the payload within budget',
)
check(byteTrimmed[0].created_at === 39, 'byte cap keeps the newest posts')

// 9. A single post larger than the whole budget is dropped, not kept.
const giant = [makePost('cs1-giant', 1, 'x'.repeat(MAX_CACHE_BYTES + 1000))]
check(trimForCache(giant).length === 0, 'oversized single post is dropped')

// 10. A failing storage never throws: save returns false, load null.
check(saveCachedPosts(makeFailingStorage(), posts) === false, 'failing storage: save returns false')
check(loadCachedPosts(makeFailingStorage()) === null, 'failing storage: load returns null')

// 11. Clearing removes the cache.
saveCachedPosts(storage, posts)
clearCachedPosts(storage)
check(loadCachedPosts(storage) === null, 'clear removes the cache')

// 12. Locked envelopes: ciphertext-only cache under its own key.
function makeEnvelope(n, createdAt, ciphertextBytes = 64) {
  return {
    version: 1,
    author: 'a'.repeat(64),
    title: `Locked ${n}`,
    tags: ['test'],
    algorithm: 'xsalsa20-poly1305',
    ciphertext: Buffer.alloc(ciphertextBytes, 7).toString('base64'),
    created_at: createdAt,
    cid: `cs1-enc-${n.toString(16).padStart(64, '0')}`,
    signature: 'b'.repeat(128),
  }
}
const envStorage = makeStorage()
check(loadCachedEncryptedPosts(envStorage) === null, 'empty envelope storage loads null')
const envelopes = [makeEnvelope(1, 1000), makeEnvelope(2, 2000)]
check(saveCachedEncryptedPosts(envStorage, envelopes) === true, 'envelope save returns true')
const loadedEnv = loadCachedEncryptedPosts(envStorage)
check(loadedEnv !== null && loadedEnv.posts.length === 2, 'envelope round-trip keeps both')
check(loadedEnv.posts[0].cid === envelopes[1].cid, 'envelope round-trip sorts newest first')
check(
  envStorage._raw(OFFLINE_CACHE_KEY) === null &&
    envStorage._raw(ENCRYPTED_CACHE_KEY) !== null,
  'envelopes live under their own cache key',
)
check(isValidEncryptedPost(makeEnvelope(3, 3000)) === true, 'valid envelope passes validation')
check(
  isValidEncryptedPost({ ...makeEnvelope(3, 3000), cid: 'cs1-plain' }) === false,
  'plain-post CID fails envelope validation',
)
check(
  isValidEncryptedPost({ ...makeEnvelope(3, 3000), algorithm: 'rot13' }) === false,
  'wrong algorithm fails envelope validation',
)
check(
  isValidEncryptedPost(makeEnvelope(3, 3000, 40)) === false,
  'ciphertext too short to hold a body fails validation',
)
check(
  isValidEncryptedPost({ ...makeEnvelope(3, 3000), tags: ['x', 'x'] }) === false,
  'duplicate tags fail envelope validation',
)
// A key or plaintext body attached to the object must never reach
// disk: refused on load, dropped on save.
const poisoned = { ...makeEnvelope(4, 4000), key: 'do-not-store-this-key', body: 'do-not-store-this-body' }
check(isValidEncryptedPost(poisoned) === false, 'envelope carrying a key/body is refused')
saveCachedEncryptedPosts(envStorage, [poisoned])
check(
  !envStorage._raw(ENCRYPTED_CACHE_KEY).includes('do-not-store'),
  'save drops key/body instead of writing them to disk',
)
envStorage._setRaw(
  ENCRYPTED_CACHE_KEY,
  JSON.stringify({ version: CACHE_VERSION, savedAt: Date.now(), posts: [poisoned] }),
)
check(loadCachedEncryptedPosts(envStorage) === null, 'cached key/body entry loads null')
// Merge, caps, corruption, failing storage, clear — same rules as posts.
const mergedEnv = mergeEncryptedPosts(
  [makeEnvelope(1, 1000), makeEnvelope(9, 500)],
  [{ ...makeEnvelope(1, 1000), title: 'Fresh teaser' }, makeEnvelope(2, 2000)],
)
check(mergedEnv.length === 3, 'envelope merge keeps the union of both sides')
check(
  mergedEnv.find((e) => e.cid === makeEnvelope(1, 0).cid).title === 'Fresh teaser',
  'envelope merge lets the fresh copy win on the same CID',
)
const manyEnv = Array.from({ length: 150 }, (_, i) => makeEnvelope(i + 1, i))
const trimmedEnv = trimEncryptedForCache(manyEnv)
check(trimmedEnv.length === MAX_CACHED_ENCRYPTED, 'envelope count cap keeps 100')
check(trimmedEnv[0].created_at === 149, 'envelope count cap keeps the newest')
const bigEnv = Array.from({ length: 10 }, (_, i) =>
  makeEnvelope(i + 1, i, 200_000),
)
const byteEnv = trimEncryptedForCache(bigEnv)
check(
  byteEnv.length > 0 && JSON.stringify(byteEnv).length <= MAX_CACHE_BYTES,
  'envelope byte cap keeps the payload within budget',
)
check(
  trimEncryptedForCache([makeEnvelope(1, 1, 900_000)]).length === 0,
  'oversized single envelope is dropped',
)
envStorage._setRaw(ENCRYPTED_CACHE_KEY, '{not json')
check(loadCachedEncryptedPosts(envStorage) === null, 'corrupt envelope cache loads null')
check(envStorage._raw(ENCRYPTED_CACHE_KEY) === null, 'corrupt envelope entry is deleted')
check(
  saveCachedEncryptedPosts(makeFailingStorage(), envelopes) === false,
  'failing storage: envelope save returns false',
)
check(
  loadCachedEncryptedPosts(makeFailingStorage()) === null,
  'failing storage: envelope load returns null',
)
// Effective time: a future-dated envelope first seen earlier does
// not pin itself above an envelope received after it.
const futureEnv = makeEnvelope(20, 9_999_999)
const honestEnv = makeEnvelope(21, 5000)
const orderedEnv = mergeEncryptedPosts([], [futureEnv, honestEnv], {
  [futureEnv.cid]: 4000,
  [honestEnv.cid]: 5000,
})
check(orderedEnv[0].cid === honestEnv.cid, 'future-dated envelope orders by first sighting')
saveCachedEncryptedPosts(envStorage, envelopes)
clearCachedEncryptedPosts(envStorage)
check(loadCachedEncryptedPosts(envStorage) === null, 'clear removes the envelope cache')

// 13. Retract tombstones: remembered verified retractions, exact
// six-field shape only. The fixture signature is filler — this
// layer never verifies it; App.tsx re-verifies every cached
// tombstone against its post before hiding anything.
function makeRetract(n, createdAt, author = 'a'.repeat(64)) {
  return {
    version: 1,
    author,
    cid: `cs1-${n.toString(16).padStart(64, '0')}`,
    created_at: createdAt,
    rid: `cs1-ret-${(n * 1_000_000 + createdAt).toString(16).padStart(64, '0')}`,
    signature: 'b'.repeat(128),
  }
}
const retractStorage = makeStorage()
check(loadCachedRetracts(retractStorage) === null, 'empty tombstone storage loads null')
const tombstones = [makeRetract(1, 1000), makeRetract(2, 2000)]
const beforeRetract = Date.now()
check(saveCachedRetracts(retractStorage, tombstones) === true, 'tombstone save returns true')
const loadedRetracts = loadCachedRetracts(retractStorage)
check(
  loadedRetracts !== null && loadedRetracts.statements.length === 2,
  'tombstone round-trip keeps both',
)
check(
  loadedRetracts.statements[0].cid === tombstones[1].cid,
  'tombstone round-trip sorts newest first',
)
check(
  loadedRetracts.savedAt >= beforeRetract && loadedRetracts.savedAt <= Date.now(),
  'tombstone savedAt is now',
)
check(
  retractStorage._raw(OFFLINE_CACHE_KEY) === null &&
    retractStorage._raw(ENCRYPTED_CACHE_KEY) === null &&
    JSON.parse(retractStorage._raw(RETRACT_CACHE_KEY)).version === CACHE_VERSION,
  'tombstones live under their own versioned cache key',
)
check(isValidRetractStatementShape(makeRetract(3, 3000)) === true, 'valid tombstone shape passes')
check(
  isValidRetractStatementShape({ ...makeRetract(3, 3000), note: 'extra' }) === false,
  'tombstone carrying an extra field is refused',
)
check(
  isValidRetractStatementShape({
    ...makeRetract(3, 3000),
    cid: `cs1-enc-${'0'.repeat(64)}`,
  }) === true,
  'envelope CID passes tombstone validation',
)
check(
  isValidRetractStatementShape({
    ...makeRetract(3, 3000),
    cid: `cs1-tip-${'0'.repeat(64)}`,
  }) === false,
  'tip-profile CID fails tombstone validation',
)
check(
  isValidRetractStatementShape({ ...makeRetract(3, 3000), author: 'A'.repeat(64) }) === false,
  'non-canonical author fails tombstone validation',
)
check(
  isValidRetractStatementShape(
    makeRetract(3, Math.floor(Date.now() / 1000) + 86_401),
  ) === false,
  'far-future tombstone fails validation',
)
// An extra field attached to the object must never reach disk:
// dropped on save, refused on load — same rule as envelopes.
const poisonedRetract = { ...makeRetract(4, 4000), note: 'do-not-store-this' }
saveCachedRetracts(retractStorage, [poisonedRetract])
check(
  !retractStorage._raw(RETRACT_CACHE_KEY).includes('do-not-store'),
  'tombstone save drops extra fields instead of writing them to disk',
)
retractStorage._setRaw(
  RETRACT_CACHE_KEY,
  JSON.stringify({ version: CACHE_VERSION, savedAt: Date.now(), statements: [poisonedRetract] }),
)
check(loadCachedRetracts(retractStorage) === null, 'cached extra-field tombstone loads null')
// Merge: union survives, duplicates collapse. Same RID is one
// statement; same post+author signed twice keeps the newest; a
// stranger's statement for the same CID is kept separately (this
// layer does not judge authorship — verification does).
const mergedRetracts = mergeRetracts(
  [makeRetract(1, 1000), makeRetract(9, 500)],
  [makeRetract(2, 2000)],
)
check(mergedRetracts.length === 3, 'tombstone merge keeps the union of both sides')
check(
  mergeRetracts(tombstones, [makeRetract(1, 1000)]).length === 2,
  'tombstone merge deduplicates the same RID',
)
const reSigned = mergeRetracts([makeRetract(1, 1000)], [makeRetract(1, 3000)])
check(
  reSigned.length === 1 && reSigned[0].created_at === 3000,
  'same post and author keeps only the newest tombstone',
)
check(
  mergeRetracts(
    [makeRetract(1, 1000)],
    [makeRetract(1, 1500, 'c'.repeat(64))],
  ).length === 2,
  "a stranger's tombstone for the same CID is kept separately",
)
// Caps: newest 1,000 of 1,200 survive, within the byte budget
// (the count cap binds first for fixed-size v1 statements; the
// byte cap is the backstop).
const manyRetracts = Array.from({ length: 1200 }, (_, i) => makeRetract(i + 1, i))
const trimmedRetracts = trimRetractsForCache(manyRetracts)
check(trimmedRetracts.length === MAX_CACHED_RETRACTS, 'tombstone count cap keeps 1000')
check(trimmedRetracts[0].created_at === 1199, 'tombstone count cap keeps the newest')
check(
  JSON.stringify(trimmedRetracts).length <= MAX_RETRACT_CACHE_BYTES,
  'tombstone payload stays within the byte budget',
)
retractStorage._setRaw(RETRACT_CACHE_KEY, '{not json')
check(loadCachedRetracts(retractStorage) === null, 'corrupt tombstone cache loads null')
check(retractStorage._raw(RETRACT_CACHE_KEY) === null, 'corrupt tombstone entry is deleted')
check(
  saveCachedRetracts(makeFailingStorage(), tombstones) === false,
  'failing storage: tombstone save returns false',
)
check(
  loadCachedRetracts(makeFailingStorage()) === null,
  'failing storage: tombstone load returns null',
)
// Remembering merges into what is already cached; remembering
// nothing is a no-op that keeps the cache.
saveCachedRetracts(retractStorage, [makeRetract(1, 1000)])
check(
  rememberCachedRetracts(retractStorage, [makeRetract(2, 2000)]) === true &&
    loadCachedRetracts(retractStorage).statements.length === 2,
  'remembering a tombstone merges with the cached ones',
)
check(
  rememberCachedRetracts(retractStorage, []) === true &&
    loadCachedRetracts(retractStorage).statements.length === 2,
  'remembering nothing keeps the tombstone cache',
)
// An envelope tombstone is remembered and loaded back like a
// post tombstone, so a retracted locked post stays hidden offline
// (App.tsx still re-verifies it against the envelope before
// hiding anything — shape alone hides nothing).
const envelopeTombstone = {
  ...makeRetract(7, 7000),
  cid: `cs1-enc-${'7'.repeat(64)}`,
}
check(
  rememberCachedRetracts(retractStorage, [envelopeTombstone]) === true &&
    loadCachedRetracts(retractStorage).statements.some(
      (statement) => statement.cid === envelopeTombstone.cid,
    ),
  'envelope tombstone is remembered in the cache',
)
clearCachedRetracts(retractStorage)
check(loadCachedRetracts(retractStorage) === null, 'clear removes the tombstone cache')

console.log(JSON.stringify({ ok: true, checks: 13 }))
