/**
 * Node side of the author-sets check.
 *
 * Run by scripts/author_sets_check.py (do not run by hand unless
 * you have already compiled frontend/src/lib/authorSets.ts next to
 * this file):
 *
 *   node author_sets_harness.mjs <compiled-authorSets.js>
 *
 * It exercises the real TypeScript module against a fake in-memory
 * storage: round-trip in the unchanged plain-array format, junk /
 * duplicate / non-array entries refused and healed, the entry cap
 * on load and on save (refusing without clobbering), and a storage
 * that throws never breaking the caller — so blocking an author
 * still applies in memory when storage is full. Prints one JSON
 * summary line to stdout and exits non-zero on any failure.
 */

import { pathToFileURL } from 'node:url'

const [modulePath] = process.argv.slice(2)
if (!modulePath) {
  console.error('usage: node author_sets_harness.mjs <authorSets.js>')
  process.exit(2)
}

const authorSets = await import(pathToFileURL(modulePath).href)
const {
  BLOCKED_KEY,
  FOLLOWS_KEY,
  MAX_AUTHOR_SET_ENTRIES,
  isAuthorKey,
  loadAuthorSet,
  saveAuthorSet,
} = authorSets

let assertions = 0
const failures = []
function check(name, condition) {
  assertions += 1
  if (condition) {
    console.log(`[ok] ${name}`)
  } else {
    failures.push(name)
    console.log(`[FAIL] ${name}`)
  }
}

function fakeStorage() {
  const map = new Map()
  return {
    map,
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
  }
}

const author = (n) => n.toString(16).padStart(64, '0')
const A = author(1)
const B = author(2)
const C = author(3)

// Round-trip, unchanged plain-array format under the same keys.
{
  const s = fakeStorage()
  check('save returns true', saveAuthorSet(s, FOLLOWS_KEY, new Set([A, B])) === true)
  check(
    'stored format is the plain JSON array existing readers wrote',
    s.map.get(FOLLOWS_KEY) === JSON.stringify([A, B]),
  )
  const loaded = loadAuthorSet(s, FOLLOWS_KEY)
  check('round-trip keeps both authors', loaded.size === 2 && loaded.has(A) && loaded.has(B))
  check('missing entry loads empty', loadAuthorSet(s, BLOCKED_KEY).size === 0)
  check('empty set saves and loads empty',
    saveAuthorSet(s, BLOCKED_KEY, new Set()) === true &&
      loadAuthorSet(s, BLOCKED_KEY).size === 0)
}

// Junk is dropped and the stored entry healed, not re-saved forever.
{
  const s = fakeStorage()
  s.map.set(BLOCKED_KEY, JSON.stringify([A, 'not-a-key', 42, null, { x: 1 }, A, B.toUpperCase(), B]))
  const loaded = loadAuthorSet(s, BLOCKED_KEY)
  check('only well-formed author keys load, deduplicated',
    loaded.size === 2 && loaded.has(A) && loaded.has(B))
  check('stored entry is rewritten cleaned',
    s.map.get(BLOCKED_KEY) === JSON.stringify([A, B]))
}

// Non-array and corrupt entries read empty and are deleted — a JSON
// string must not become a set of its characters.
for (const [name, raw] of [
  ['JSON string', JSON.stringify('abc')],
  ['JSON object', JSON.stringify({ [A]: true })],
  ['JSON number', '42'],
  ['corrupt JSON', '[{'],
]) {
  const s = fakeStorage()
  s.map.set(FOLLOWS_KEY, raw)
  check(`${name} entry loads empty`, loadAuthorSet(s, FOLLOWS_KEY).size === 0)
  check(`${name} entry is deleted`, !s.map.has(FOLLOWS_KEY))
}

// Save filters junk instead of persisting it.
{
  const s = fakeStorage()
  saveAuthorSet(s, FOLLOWS_KEY, new Set([A, 'junk', C]))
  check('save writes only well-formed author keys',
    s.map.get(FOLLOWS_KEY) === JSON.stringify([A, C]))
}

// The cap: load truncates a planted over-cap entry; save refuses an
// over-cap set without clobbering the stored one.
{
  const s = fakeStorage()
  const many = Array.from({ length: MAX_AUTHOR_SET_ENTRIES + 5 }, (_, i) => author(i + 1))
  s.map.set(FOLLOWS_KEY, JSON.stringify(many))
  const loaded = loadAuthorSet(s, FOLLOWS_KEY)
  check('over-cap entry loads capped', loaded.size === MAX_AUTHOR_SET_ENTRIES)
  check('over-cap entry is rewritten capped',
    JSON.parse(s.map.get(FOLLOWS_KEY)).length === MAX_AUTHOR_SET_ENTRIES)
  check('exactly-at-cap save succeeds',
    saveAuthorSet(s, BLOCKED_KEY, new Set(many.slice(0, MAX_AUTHOR_SET_ENTRIES))) === true)
  const before = s.map.get(BLOCKED_KEY)
  check('over-cap save returns false',
    saveAuthorSet(s, BLOCKED_KEY, new Set(many)) === false)
  check('over-cap save leaves the stored set intact', s.map.get(BLOCKED_KEY) === before)
}

// A storage that throws never breaks the caller: the toggle applies
// in memory even when persistence fails.
{
  const throwing = {
    getItem: () => { throw new Error('denied') },
    setItem: () => { throw new Error('quota') },
    removeItem: () => { throw new Error('denied') },
  }
  check('failing storage: load returns empty, no throw',
    loadAuthorSet(throwing, BLOCKED_KEY).size === 0)
  check('failing storage: save returns false, no throw',
    saveAuthorSet(throwing, BLOCKED_KEY, new Set([A])) === false)
  const corruptThrowing = {
    getItem: () => 'not json',
    setItem: () => { throw new Error('quota') },
    removeItem: () => { throw new Error('denied') },
  }
  check('failing storage: corrupt entry still loads empty, no throw',
    loadAuthorSet(corruptThrowing, BLOCKED_KEY).size === 0)
}

check('isAuthorKey accepts 64 lowercase hex', isAuthorKey(A) === true)
check('isAuthorKey refuses uppercase, short and non-strings',
  isAuthorKey('AB'.repeat(32)) === false &&
    isAuthorKey(A.slice(1)) === false &&
    isAuthorKey(42) === false &&
    isAuthorKey(null) === false)

console.log(JSON.stringify({ ok: failures.length === 0, assertions, failures }))
process.exit(failures.length === 0 ? 0 : 1)
