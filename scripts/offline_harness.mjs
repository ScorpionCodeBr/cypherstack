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
 * for retract tombstones (exact six-field shape only: signature
 * verification lives in App.tsx/lib/retract.ts, not in this cache
 * layer, so the fixtures here are shape-valid, not signed), and
 * for key-revocation statements (exact eight-field shape per kind,
 * deduplicated by author+kind at the highest seq; verification
 * lives in App.tsx/lib/revocation.ts, so these fixtures are
 * shape-valid, not signed, too), and for tip profiles (exact
 * six-field shape, deduplicated by author at the newest
 * updated_at; verification lives in App.tsx/lib/tips.ts, so
 * these fixtures are shape-valid, not signed, too).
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
  REVOCATION_CACHE_KEY,
  TIP_CACHE_KEY,
  CACHE_VERSION,
  MAX_CACHED_POSTS,
  MAX_CACHED_ENCRYPTED,
  MAX_CACHE_BYTES,
  MAX_CACHED_RETRACTS,
  MAX_RETRACT_CACHE_BYTES,
  MAX_CACHED_REVOCATIONS,
  MAX_REVOCATION_CACHE_BYTES,
  MAX_CACHED_TIP_PROFILES,
  MAX_TIP_CACHE_BYTES,
  clearCachedEncryptedPosts,
  clearCachedPosts,
  clearCachedRetracts,
  clearCachedRevocations,
  clearCachedTipProfiles,
  isValidEncryptedPost,
  isValidPost,
  isValidRetractStatementShape,
  isValidRevocationStatementShape,
  isValidTipProfileShape,
  loadCachedEncryptedPosts,
  loadCachedPosts,
  loadCachedRetracts,
  loadCachedRevocations,
  loadCachedTipProfiles,
  mergeEncryptedPosts,
  mergePosts,
  mergeRetracts,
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
  saveCachedRetracts,
  saveCachedRevocations,
  saveCachedTipProfiles,
  tipProfileForAuthor,
  trimEncryptedForCache,
  trimForCache,
  trimRetractsForCache,
  trimRevocationsForCache,
  trimTipProfilesForCache,
  unionPosts,
  verifiedRevocationsForAuthor,
  verifiedTipProfileForAuthor,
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

// 6b. Union (the display rule App.tsx applies on a successful
// fetch): cache-only posts survive even an empty fresh listing —
// an empty or censoring node must not wipe the reader's copies —
// the fresh copy wins, duplicates collapse, and the union is not
// trimmed to cache bounds (saving trims, the feed does not).
check(
  unionPosts([makePost('cs1-kept', 1000)], []).length === 1,
  'union keeps cache-only posts when the node serves none',
)
const unioned = unionPosts(
  [makePost('cs1-aaa', 1000, 'old body'), makePost('cs1-old', 500)],
  [makePost('cs1-aaa', 1000, 'fresh body'), makePost('cs1-aaa', 1000, 'fresh body')],
)
check(unioned.length === 2, 'union collapses duplicate CIDs to one post')
check(
  unioned.find((p) => p.cid === 'cs1-aaa').body === 'fresh body',
  'union lets the fresh copy win on the same CID',
)
check(
  unionPosts(
    Array.from({ length: MAX_CACHED_POSTS + 1 }, (_, i) =>
      makePost(`cs1-u${i}`, i),
    ),
    [],
  ).length ===
    MAX_CACHED_POSTS + 1,
  'union is not trimmed to cache bounds',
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


// 14. Key-revocation statements: remembered verified commit/revoke
// statements, exact eight-field shape per kind. The fixture
// signature is filler — this layer never verifies it; App.tsx
// re-verifies every cached statement (resolveKeyStatus) before
// any banner shows, so a forged entry planted here shows nothing.
function makeCommit(seq, createdAt = 1000, author = 'a'.repeat(64), ridSeed = seq) {
  return {
    version: 1,
    author,
    kind: 'commit',
    seq,
    created_at: createdAt,
    successor_commit: 'c'.repeat(64),
    rid: `cs1-rev-${ridSeed.toString(16).padStart(64, '0')}`,
    signature: 'b'.repeat(128),
  }
}
function makeRevoke(
  seq,
  createdAt = 2000,
  author = 'a'.repeat(64),
  successor = 'd'.repeat(64),
  ridSeed = 1000 + seq,
) {
  return {
    version: 1,
    author,
    kind: 'revoke',
    seq,
    created_at: createdAt,
    successor,
    rid: `cs1-rev-${ridSeed.toString(16).padStart(64, '0')}`,
    signature: 'b'.repeat(128),
  }
}
const revocationStorage = makeStorage()
check(loadCachedRevocations(revocationStorage) === null, 'empty revocation storage loads null')
const commit1 = makeCommit(1)
const revoke2 = makeRevoke(2)
const beforeRevocation = Date.now()
check(
  saveCachedRevocations(revocationStorage, [revoke2, commit1]) === true,
  'revocation save returns true',
)
const loadedRevocations = loadCachedRevocations(revocationStorage)
check(
  loadedRevocations !== null && loadedRevocations.statements.length === 2,
  'revocation round-trip keeps commit and revoke',
)
check(
  loadedRevocations.statements[0].kind === 'revoke' &&
    loadedRevocations.statements[1].kind === 'commit',
  'revocation round-trip preserves most-recently-remembered order',
)
check(
  loadedRevocations.savedAt >= beforeRevocation &&
    loadedRevocations.savedAt <= Date.now(),
  'revocation savedAt is now',
)
check(
  revocationStorage._raw(OFFLINE_CACHE_KEY) === null &&
    revocationStorage._raw(RETRACT_CACHE_KEY) === null &&
    JSON.parse(revocationStorage._raw(REVOCATION_CACHE_KEY)).version ===
      CACHE_VERSION,
  'revocations live under their own versioned cache key',
)
check(isValidRevocationStatementShape(commit1) === true, 'valid commit shape passes')
check(
  isValidRevocationStatementShape(makeRevoke(2, 2000, 'a'.repeat(64), null)) === true,
  'revoke with no successor passes validation',
)
check(
  isValidRevocationStatementShape({ ...revoke2, note: 'extra' }) === false,
  'revocation carrying an extra field is refused',
)
check(
  isValidRevocationStatementShape({ ...commit1, successor: 'd'.repeat(64) }) === false,
  'commit carrying a successor is refused',
)
check(
  isValidRevocationStatementShape({
    ...revoke2,
    successor_commit: 'c'.repeat(64),
  }) === false,
  'revoke carrying a successor_commit is refused',
)
const { seq: _droppedSeq, ...missingSeq } = revoke2
check(
  isValidRevocationStatementShape(missingSeq) === false,
  'revocation missing a field is refused',
)
check(
  isValidRevocationStatementShape({ ...revoke2, seq: '2' }) === false,
  'mistyped seq fails revocation validation',
)
check(
  isValidRevocationStatementShape({ ...revoke2, seq: 0 }) === false,
  'seq below 1 fails revocation validation',
)
check(
  isValidRevocationStatementShape({ ...revoke2, seq: 1.5 }) === false,
  'non-integer seq fails revocation validation',
)
check(
  isValidRevocationStatementShape({ ...revoke2, author: 'A'.repeat(64) }) === false,
  'non-canonical author fails revocation validation',
)
check(
  isValidRevocationStatementShape({
    ...revoke2,
    successor: revoke2.author,
  }) === false,
  'successor equal to the author fails revocation validation',
)
check(
  isValidRevocationStatementShape({ ...revoke2, successor: 'D'.repeat(64) }) === false,
  'non-canonical successor fails revocation validation',
)
check(
  isValidRevocationStatementShape({ ...commit1, successor_commit: 'xyz' }) === false,
  'non-canonical successor_commit fails revocation validation',
)
check(
  isValidRevocationStatementShape({
    ...revoke2,
    rid: `cs1-ret-${'0'.repeat(64)}`,
  }) === false,
  'retract RID fails revocation validation',
)
check(
  isValidRevocationStatementShape(
    makeRevoke(2, Math.floor(Date.now() / 1000) + 86_401),
  ) === false,
  'far-future revocation fails validation',
)
check(
  isValidRevocationStatementShape({ ...revoke2, kind: 'unrevoke' }) === false,
  'unknown revocation kind is refused',
)
// An extra field attached to the object must never reach disk:
// dropped on save, refused on load — same rule as tombstones.
const poisonedRevocation = { ...revoke2, note: 'do-not-store-this' }
saveCachedRevocations(revocationStorage, [poisonedRevocation])
check(
  !revocationStorage._raw(REVOCATION_CACHE_KEY).includes('do-not-store'),
  'revocation save drops extra fields instead of writing them to disk',
)
revocationStorage._setRaw(
  REVOCATION_CACHE_KEY,
  JSON.stringify({
    version: CACHE_VERSION,
    savedAt: Date.now(),
    statements: [poisonedRevocation],
  }),
)
check(
  loadCachedRevocations(revocationStorage) === null,
  'cached extra-field revocation loads null',
)
// A hand-edited cache deduplicates by author+kind on load: the
// highest seq wins, and an equal seq keeps the first entry.
revocationStorage._setRaw(
  REVOCATION_CACHE_KEY,
  JSON.stringify({
    version: CACHE_VERSION,
    savedAt: Date.now(),
    statements: [makeRevoke(1), makeRevoke(3)],
  }),
)
const dedupedLoad = loadCachedRevocations(revocationStorage)
check(
  dedupedLoad !== null &&
    dedupedLoad.statements.length === 1 &&
    dedupedLoad.statements[0].seq === 3,
  'hand-edited revocation cache loads deduplicated at the highest seq',
)
// Merge: union survives across authors and kinds; within an
// author+kind slot the highest seq wins, an equal seq keeps the
// already-remembered statement (first-seen locally), and a
// lower-seq replay never downgrades — so a stale node cannot
// take a remembered banner away or swap its successor.
check(
  mergeRevocations([commit1], [revoke2]).length === 2,
  'commit and revoke for one author are both kept',
)
check(
  mergeRevocations([revoke2], [makeRevoke(2, 2000, 'e'.repeat(64))]).length === 2,
  'revocations for different authors are both kept',
)
const upgraded = mergeRevocations([makeRevoke(1)], [makeRevoke(3)])
check(
  upgraded.length === 1 && upgraded[0].seq === 3,
  'higher-seq revocation replaces the remembered one',
)
const equalSeq = mergeRevocations(
  [makeRevoke(2, 2000, 'a'.repeat(64), 'd'.repeat(64), 2001)],
  [makeRevoke(2, 3000, 'a'.repeat(64), 'e'.repeat(64), 2002)],
)
check(
  equalSeq.length === 1 && equalSeq[0].successor === 'd'.repeat(64),
  'equal-seq revocation keeps the first-seen statement',
)
const replayed = mergeRevocations([makeRevoke(3)], [makeRevoke(1)])
check(
  replayed.length === 1 && replayed[0].seq === 3,
  'lower-seq replay never downgrades the remembered revocation',
)
check(
  mergeRevocations([revoke2], [{ ...makeRevoke(9), note: 'junk' }])[0].seq === 2,
  'shape-invalid fresh revocation is ignored by the merge',
)
// A slot the fresh side touches becomes most-recently-remembered
// even when the fresh statement does not replace the remembered
// one: the author is on screen now, so that banner is the one
// worth keeping past the eviction bound.
const touched = mergeRevocations(
  [makeRevoke(2, 2000, 'e'.repeat(64)), revoke2],
  [makeRevoke(1)],
)
check(
  touched[0].author === revoke2.author && touched[0].seq === 2,
  'touched revocation slot becomes most-recently-remembered',
)
check(
  revocationStatementsForAuthor([commit1, revoke2, makeRevoke(2, 2000, 'e'.repeat(64))], 'a'.repeat(64))
    .length === 2,
  'remembered statements filter to one author',
)
// Only statements for this author that pass full verification may
// be remembered: a stranger's statement and unverified junk from
// a lying node are dropped before the cache ever sees them. The
// fake verifier stands in for verifyRevocationStatement.
const verifiedOnly = await verifiedRevocationsForAuthor(
  [
    revoke2,
    makeRevoke(2, 2000, 'e'.repeat(64)),
    { ...makeCommit(1), signature: 'f'.repeat(128) },
    null,
    { author: 'a'.repeat(64) },
  ],
  'a'.repeat(64),
  async (statement) => statement.signature === 'b'.repeat(128),
)
check(
  verifiedOnly.length === 1 && verifiedOnly[0].rid === revoke2.rid,
  'only verified statements for the author may be remembered',
)
// A shown status is never downgraded by a later weaker
// resolution; terminal states yield only to a higher-seq revoke
// or a committed upgrade at the same seq.
const status = (state, seq, committed = false, successor = 'd'.repeat(64)) => ({
  author: 'a'.repeat(64),
  state,
  successor: state === 'rotated' ? successor : null,
  committed,
  seq,
  successor_commit: null,
})
check(
  preferKeyStatus(status('revoked', 2), status('active', null)).state === 'revoked',
  'active status never replaces a remembered revocation',
)
check(
  preferKeyStatus(status('rotated', 2), status('committed', 5)).state === 'rotated',
  'commitment never replaces a remembered rotation',
)
check(
  preferKeyStatus(status('rotated', 2), status('revoked', 3)).state === 'revoked',
  'higher-seq revoke replaces a remembered rotation',
)
check(
  preferKeyStatus(
    status('rotated', 2, false, 'd'.repeat(64)),
    status('rotated', 2, false, 'e'.repeat(64)),
  ).successor === 'd'.repeat(64),
  'equal-seq equivocation keeps the first-seen successor',
)
check(
  preferKeyStatus(status('rotated', 2), status('rotated', 2, true)).committed === true,
  'late pre-commitment upgrades a rotation to committed',
)
check(
  preferKeyStatus(status('committed', 5), status('revoked', 3)).state === 'revoked',
  'revoke replaces a commitment even at a lower seq',
)
check(
  preferKeyStatus(status('committed', 1), status('committed', 2)).seq === 2 &&
    preferKeyStatus(status('committed', 2), status('committed', 1)).seq === 2,
  'newer commitment replaces, older commitment does not',
)
// Caps: most-recently-remembered 500 of 600 survive (input order
// is most-recent first), within the byte budget (the count cap
// binds first for fixed-size v1 statements; the byte cap is the
// backstop).
const manyRevocations = Array.from({ length: 600 }, (_, i) =>
  makeRevoke(1, 1000, i.toString(16).padStart(64, '0'), null, 5000 + i),
)
const trimmedRevocations = trimRevocationsForCache(manyRevocations)
check(
  trimmedRevocations.length === MAX_CACHED_REVOCATIONS,
  'revocation count cap keeps 500',
)
check(
  trimmedRevocations[0].author === manyRevocations[0].author &&
    trimmedRevocations[trimmedRevocations.length - 1].author ===
      manyRevocations[MAX_CACHED_REVOCATIONS - 1].author,
  'revocation count cap evicts the least-recently-remembered',
)
check(
  JSON.stringify(trimmedRevocations).length <= MAX_REVOCATION_CACHE_BYTES,
  'revocation payload stays within the byte budget',
)
revocationStorage._setRaw(REVOCATION_CACHE_KEY, '{not json')
check(loadCachedRevocations(revocationStorage) === null, 'corrupt revocation cache loads null')
check(
  revocationStorage._raw(REVOCATION_CACHE_KEY) === null,
  'corrupt revocation entry is deleted',
)
check(
  saveCachedRevocations(makeFailingStorage(), [revoke2]) === false,
  'failing storage: revocation save returns false',
)
check(
  loadCachedRevocations(makeFailingStorage()) === null,
  'failing storage: revocation load returns null',
)
// Remembering merges into what is already cached; remembering
// nothing, a lower seq, or an equal seq never loses or swaps the
// remembered statement.
saveCachedRevocations(revocationStorage, [revoke2])
check(
  rememberCachedRevocations(revocationStorage, [commit1]) === true &&
    loadCachedRevocations(revocationStorage).statements.length === 2,
  'remembering a revocation merges with the cached ones',
)
check(
  rememberCachedRevocations(revocationStorage, []) === true &&
    loadCachedRevocations(revocationStorage).statements.length === 2,
  'remembering nothing keeps the revocation cache',
)
check(
  rememberCachedRevocations(revocationStorage, [makeRevoke(1)]) === true &&
    revocationStatementsForAuthor(
      loadCachedRevocations(revocationStorage).statements,
      'a'.repeat(64),
    ).find((statement) => statement.kind === 'revoke').seq === 2,
  'remembering a lower-seq replay does not downgrade the cache',
)
clearCachedRevocations(revocationStorage)
check(loadCachedRevocations(revocationStorage) === null, 'clear removes the revocation cache')


// 15. Tip profiles: remembered verified profiles and signed
// empty retraction profiles, exact six-field shape only. The
// fixture signature is filler — this layer never verifies it;
// App.tsx re-verifies every cached profile (verifyTipProfile,
// for that author) before any address shows, so a forged entry
// planted here shows nothing.
const BTC_ADDR = `bc1q${'q'.repeat(38)}`
const ETH_ADDR = `0x${'1'.repeat(40)}`
function makeTipProfile(
  updatedAt,
  addresses = [{ network: 'bitcoin', address: BTC_ADDR, label: 'tips' }],
  author = 'a'.repeat(64),
  tidSeed = updatedAt,
) {
  return {
    version: 1,
    author,
    addresses,
    updated_at: updatedAt,
    tid: `cs1-tip-${tidSeed.toString(16).padStart(64, '0')}`,
    signature: 'b'.repeat(128),
  }
}
const tipStorage = makeStorage()
check(loadCachedTipProfiles(tipStorage) === null, 'empty tip storage loads null')
const tipProfile = makeTipProfile(1000)
const tipRetraction = makeTipProfile(2000, [], 'e'.repeat(64))
const beforeTips = Date.now()
check(
  saveCachedTipProfiles(tipStorage, [tipRetraction, tipProfile]) === true,
  'tip profile save returns true',
)
const loadedTips = loadCachedTipProfiles(tipStorage)
check(
  loadedTips !== null && loadedTips.profiles.length === 2,
  'tip profile round-trip keeps profile and retraction',
)
check(
  loadedTips.profiles[0].author === tipRetraction.author &&
    loadedTips.profiles[0].addresses.length === 0 &&
    loadedTips.profiles[1].tid === tipProfile.tid,
  'tip profile round-trip preserves most-recently-remembered order',
)
check(
  loadedTips.savedAt >= beforeTips && loadedTips.savedAt <= Date.now(),
  'tip profile savedAt is now',
)
check(
  tipStorage._raw(OFFLINE_CACHE_KEY) === null &&
    tipStorage._raw(REVOCATION_CACHE_KEY) === null &&
    JSON.parse(tipStorage._raw(TIP_CACHE_KEY)).version === CACHE_VERSION,
  'tip profiles live under their own versioned cache key',
)
check(isValidTipProfileShape(tipProfile) === true, 'valid tip profile shape passes')
check(
  isValidTipProfileShape(tipRetraction) === true,
  'empty retraction profile shape passes',
)
check(
  isValidTipProfileShape({ ...tipProfile, note: 'extra' }) === false,
  'tip profile carrying an extra field is refused',
)
const { tid: _droppedTid, ...missingTid } = tipProfile
check(
  isValidTipProfileShape(missingTid) === false,
  'tip profile missing a field is refused',
)
check(
  isValidTipProfileShape({
    ...tipProfile,
    addresses: [{ network: 'bitcoin', address: BTC_ADDR, key: 'smuggled' }],
  }) === false,
  'tip address carrying a key field is refused',
)
check(
  isValidTipProfileShape({ ...tipProfile, body: 'smuggled' }) === false,
  'tip profile carrying a body field is refused',
)
check(
  isValidTipProfileShape({
    ...tipProfile,
    addresses: [{ network: 'dogecoin', address: BTC_ADDR }],
  }) === false,
  'unknown tip network is refused',
)
check(
  isValidTipProfileShape({
    ...tipProfile,
    addresses: [{ network: 'bitcoin', address: 'not-an-address' }],
  }) === false,
  'invalid tip address is refused',
)
check(
  isValidTipProfileShape({
    ...tipProfile,
    addresses: [
      { network: 'bitcoin', address: BTC_ADDR },
      { network: 'ethereum', address: BTC_ADDR },
    ],
  }) === false,
  'duplicate tip address is refused',
)
check(
  isValidTipProfileShape({
    ...tipProfile,
    addresses: [0, 1, 2].map((i) => ({
      network: 'ethereum',
      address: `0x${String(i).repeat(40)}`,
    })),
  }) === false,
  'more than two addresses per network is refused',
)
check(
  isValidTipProfileShape({
    ...tipProfile,
    addresses: Array.from({ length: 9 }, (_, i) => ({
      network: 'ethereum',
      address: `0x${String(i).repeat(40)}`,
    })),
  }) === false,
  'more than eight tip addresses is refused',
)
check(
  isValidTipProfileShape({
    ...tipProfile,
    addresses: [
      { network: 'bitcoin', address: BTC_ADDR, label: 'see https://evil.example' },
    ],
  }) === false,
  'tip label smuggling a link is refused',
)
check(
  isValidTipProfileShape({
    ...tipProfile,
    addresses: [
      { network: 'bitcoin', address: BTC_ADDR, label: 'x'.repeat(65) },
    ],
  }) === false,
  'overlong tip label is refused',
)
check(
  isValidTipProfileShape({ ...tipProfile, author: 'A'.repeat(64) }) === false,
  'non-canonical author fails tip profile validation',
)
check(
  isValidTipProfileShape(
    makeTipProfile(Math.floor(Date.now() / 1000) + 86_401),
  ) === false,
  'far-future tip profile fails validation',
)
check(
  isValidTipProfileShape({
    ...tipProfile,
    tid: `cs1-ret-${'0'.repeat(64)}`,
  }) === false,
  'retract RID fails tip profile validation',
)
// An extra field attached to the object must never reach disk:
// dropped on save, refused on load — same rule as revocations.
// An empty label is dropped by the canonical form, so the
// profile is kept without it.
const poisonedTip = { ...tipProfile, note: 'do-not-store-this' }
saveCachedTipProfiles(tipStorage, [poisonedTip])
check(
  !tipStorage._raw(TIP_CACHE_KEY).includes('do-not-store'),
  'tip profile save drops extra fields instead of writing them to disk',
)
tipStorage._setRaw(
  TIP_CACHE_KEY,
  JSON.stringify({
    version: CACHE_VERSION,
    savedAt: Date.now(),
    profiles: [poisonedTip],
  }),
)
check(
  loadCachedTipProfiles(tipStorage) === null,
  'cached extra-field tip profile loads null',
)
saveCachedTipProfiles(tipStorage, [
  makeTipProfile(1000, [{ network: 'bitcoin', address: BTC_ADDR, label: '' }]),
])
check(
  !('label' in loadCachedTipProfiles(tipStorage).profiles[0].addresses[0]),
  'empty tip label is dropped on save, as in the canonical form',
)
// A hand-edited cache deduplicates by author on load: the
// newest updated_at wins.
tipStorage._setRaw(
  TIP_CACHE_KEY,
  JSON.stringify({
    version: CACHE_VERSION,
    savedAt: Date.now(),
    profiles: [makeTipProfile(1000), makeTipProfile(3000, [])],
  }),
)
const dedupedTips = loadCachedTipProfiles(tipStorage)
check(
  dedupedTips !== null &&
    dedupedTips.profiles.length === 1 &&
    dedupedTips.profiles[0].updated_at === 3000,
  'hand-edited tip cache loads deduplicated at the newest profile',
)
// Merge: union survives across authors; within an author the
// newest updated_at wins, an equal updated_at keeps the
// already-remembered profile (first-seen locally), and an older
// replay never downgrades — so a stale node serving a
// pre-retraction profile cannot resurrect retracted addresses.
check(
  mergeTipProfiles([tipProfile], [tipRetraction]).length === 2,
  'tip profiles for different authors are both kept',
)
const upgradedTips = mergeTipProfiles(
  [makeTipProfile(1000)],
  [makeTipProfile(3000, [{ network: 'ethereum', address: ETH_ADDR }])],
)
check(
  upgradedTips.length === 1 &&
    upgradedTips[0].addresses[0].network === 'ethereum',
  'newer tip profile replaces the remembered one',
)
const equalTips = mergeTipProfiles(
  [makeTipProfile(2000, [{ network: 'bitcoin', address: BTC_ADDR }], 'a'.repeat(64), 2001)],
  [makeTipProfile(2000, [{ network: 'ethereum', address: ETH_ADDR }], 'a'.repeat(64), 2002)],
)
check(
  equalTips.length === 1 && equalTips[0].addresses[0].network === 'bitcoin',
  'equal-timestamp tip profile keeps the first-seen profile',
)
const resurrected = mergeTipProfiles(
  [makeTipProfile(3000, [])],
  [makeTipProfile(1000)],
)
check(
  resurrected.length === 1 && resurrected[0].addresses.length === 0,
  'older profile never resurrects retracted tip addresses',
)
const republished = mergeTipProfiles(
  [makeTipProfile(3000, [])],
  [makeTipProfile(4000)],
)
check(
  republished.length === 1 && republished[0].addresses.length === 1,
  'still-newer profile publishes tip addresses again after a retraction',
)
check(
  mergeTipProfiles([tipProfile], [{ ...makeTipProfile(9000), note: 'junk' }])[0]
    .updated_at === 1000,
  'shape-invalid fresh tip profile is ignored by the merge',
)
// An author the fresh side touches becomes
// most-recently-remembered even when the fresh profile does not
// replace the remembered one: the author is on screen now, so
// that profile is the one worth keeping past the eviction bound.
const touchedTips = mergeTipProfiles(
  [tipRetraction, makeTipProfile(3000, [])],
  [makeTipProfile(1000)],
)
check(
  touchedTips[0].author === 'a'.repeat(64) &&
    touchedTips[0].updated_at === 3000,
  'touched tip author becomes most-recently-remembered',
)
check(
  tipProfileForAuthor([tipProfile, tipRetraction], 'e'.repeat(64))?.tid ===
    tipRetraction.tid &&
    tipProfileForAuthor([tipProfile], 'f'.repeat(64)) === undefined,
  'remembered tip profile filters to one author',
)
// Only a profile for this author that passes full verification
// may be remembered or shown: a stranger's profile and
// unverified junk from a lying node are dropped before the
// cache ever sees them. The fake verifier stands in for
// verifyTipProfile.
check(
  (await verifiedTipProfileForAuthor(
    tipProfile,
    'a'.repeat(64),
    async (profile) => profile.signature === 'b'.repeat(128),
  ))?.tid === tipProfile.tid,
  'verified tip profile for the author may be remembered',
)
check(
  (await verifiedTipProfileForAuthor(
    tipRetraction,
    'a'.repeat(64),
    async () => true,
  )) === null,
  "a stranger's tip profile is never shown for this author",
)
check(
  (await verifiedTipProfileForAuthor(
    { ...tipProfile, signature: 'f'.repeat(128) },
    'a'.repeat(64),
    async (profile) => profile.signature === 'b'.repeat(128),
  )) === null,
  'unverified tip profile may not be remembered',
)
check(
  (await verifiedTipProfileForAuthor(null, 'a'.repeat(64), async () => true)) ===
    null,
  'absent tip profile stays absent',
)
// A shown profile is never downgraded by a later older
// resolution; a strictly newer one wins, an equal one keeps
// the first-seen profile.
check(
  preferTipProfile(makeTipProfile(3000, []), makeTipProfile(1000)).addresses
    .length === 0,
  'older profile never replaces a shown retraction',
)
check(
  preferTipProfile(makeTipProfile(1000), makeTipProfile(3000, [])).addresses
    .length === 0,
  'newer retraction replaces a shown tip profile',
)
check(
  preferTipProfile(
    makeTipProfile(2000, [{ network: 'bitcoin', address: BTC_ADDR }]),
    makeTipProfile(2000, [{ network: 'ethereum', address: ETH_ADDR }]),
  ).addresses[0].network === 'bitcoin',
  'equal-timestamp profile never swaps a shown tip profile',
)
// Caps: most-recently-remembered 250 of 300 survive (input
// order is most-recent first), within the byte budget.
const manyTips = Array.from({ length: 300 }, (_, i) =>
  makeTipProfile(1000, [], i.toString(16).padStart(64, '0'), 5000 + i),
)
const trimmedTips = trimTipProfilesForCache(manyTips)
check(
  trimmedTips.length === MAX_CACHED_TIP_PROFILES,
  'tip profile count cap keeps 250',
)
check(
  trimmedTips[0].author === manyTips[0].author &&
    trimmedTips[trimmedTips.length - 1].author ===
      manyTips[MAX_CACHED_TIP_PROFILES - 1].author,
  'tip profile count cap evicts the least-recently-remembered',
)
check(
  JSON.stringify(trimmedTips).length <= MAX_TIP_CACHE_BYTES,
  'tip profile payload stays within the byte budget',
)
// Maximal profiles (8 long addresses with labels) hit the byte
// cap before the count cap.
const maximalAddresses = [
  { network: 'bitcoin', address: `bc1q${'q'.repeat(83)}`, label: 'x'.repeat(64) },
  { network: 'bitcoin', address: `bc1q${'p'.repeat(83)}`, label: 'x'.repeat(64) },
  { network: 'ethereum', address: `0x${'1'.repeat(40)}`, label: 'x'.repeat(64) },
  { network: 'ethereum', address: `0x${'2'.repeat(40)}`, label: 'x'.repeat(64) },
  { network: 'litecoin', address: `ltc1${'q'.repeat(82)}`, label: 'x'.repeat(64) },
  { network: 'litecoin', address: `ltc1${'p'.repeat(82)}`, label: 'x'.repeat(64) },
  { network: 'monero', address: `4${'1'.repeat(105)}`, label: 'x'.repeat(64) },
  { network: 'monero', address: `4${'2'.repeat(105)}`, label: 'x'.repeat(64) },
]
const maximalTips = Array.from({ length: MAX_CACHED_TIP_PROFILES }, (_, i) =>
  makeTipProfile(1000, maximalAddresses, i.toString(16).padStart(64, '0'), 9000 + i),
)
const byteTrimmedTips = trimTipProfilesForCache(maximalTips)
check(
  byteTrimmedTips.length > 0 &&
    byteTrimmedTips.length < MAX_CACHED_TIP_PROFILES &&
    JSON.stringify(byteTrimmedTips).length <= MAX_TIP_CACHE_BYTES,
  'tip profile byte cap evicts maximal profiles within budget',
)
tipStorage._setRaw(TIP_CACHE_KEY, '{not json')
check(loadCachedTipProfiles(tipStorage) === null, 'corrupt tip cache loads null')
check(
  tipStorage._raw(TIP_CACHE_KEY) === null,
  'corrupt tip cache entry is deleted',
)
check(
  saveCachedTipProfiles(makeFailingStorage(), [tipProfile]) === false,
  'failing storage: tip profile save returns false',
)
check(
  loadCachedTipProfiles(makeFailingStorage()) === null,
  'failing storage: tip profile load returns null',
)
// Remembering merges into what is already cached; remembering
// nothing or an older replay never loses or downgrades the
// remembered profile — a remembered retraction stays retracted.
saveCachedTipProfiles(tipStorage, [makeTipProfile(3000, [])])
check(
  rememberCachedTipProfiles(tipStorage, [tipRetraction]) === true &&
    loadCachedTipProfiles(tipStorage).profiles.length === 2,
  'remembering a tip profile merges with the cached ones',
)
check(
  rememberCachedTipProfiles(tipStorage, []) === true &&
    loadCachedTipProfiles(tipStorage).profiles.length === 2,
  'remembering nothing keeps the tip cache',
)
check(
  rememberCachedTipProfiles(tipStorage, [makeTipProfile(1000)]) === true &&
    tipProfileForAuthor(
      loadCachedTipProfiles(tipStorage).profiles,
      'a'.repeat(64),
    ).addresses.length === 0,
  'remembering an older replay does not resurrect retracted addresses',
)
clearCachedTipProfiles(tipStorage)
check(loadCachedTipProfiles(tipStorage) === null, 'clear removes the tip cache')

console.log(JSON.stringify({ ok: true, checks: 15 }))
