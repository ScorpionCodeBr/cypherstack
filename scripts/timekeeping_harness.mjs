/**
 * Node side of the reader-side reliable-time check.
 *
 * Run by scripts/timekeeping_check.py (do not run by hand unless you
 * have already compiled frontend/src/lib/timekeeping.ts next to this
 * file):
 *
 *   node timekeeping_harness.mjs <compiled-timekeeping.js>
 *
 * It exercises the real TypeScript module against a fake in-memory
 * storage: effective-time ordering (a future-dated post cannot pin
 * above earlier arrivals, an honest old post keeps its date, CID
 * tie-break), first sightings never refreshed, the entry cap,
 * corrupt/malformed records, and a storage that throws. Prints one
 * JSON summary line to stdout and exits non-zero on any failure.
 */

import { pathToFileURL } from 'node:url'

const [timekeepingPath] = process.argv.slice(2)
if (!timekeepingPath) {
  console.error('usage: node timekeeping_harness.mjs <timekeeping.js>')
  process.exit(2)
}

const tk = await import(pathToFileURL(timekeepingPath).href)
const {
  FIRST_SEEN_KEY,
  MAX_FIRST_SEEN_ENTRIES,
  effectiveTime,
  loadFirstSeen,
  observePosts,
  saveFirstSeen,
  sortByEffectiveTime,
} = tk

function fail(message, extra = {}) {
  console.log(JSON.stringify({ ok: false, error: message, ...extra }))
  process.exit(1)
}

function check(condition, label) {
  if (!condition) fail(label)
  console.log(`  [ok] ${label}`)
}

function makeStorage() {
  const map = new Map()
  return {
    getItem: (key) => (map.has(key) ? map.get(key) : null),
    setItem: (key, value) => map.set(key, value),
    removeItem: (key) => map.delete(key),
    _setRaw: (key, value) => map.set(key, value),
  }
}

const post = (cid, createdAt) => ({ cid, created_at: createdAt })

// 1. Effective time caps the claim at receipt; no record = claim.
check(effectiveTime(post('cs1-a', 100000), { 'cs1-a': 50000 }) === 50000,
  'future-dated post orders by receipt')
check(effectiveTime(post('cs1-a', 10000), { 'cs1-a': 50000 }) === 10000,
  'honest old post keeps its claimed date')
check(effectiveTime(post('cs1-a', 100000), {}) === 100000,
  'no record falls back to the claim')
check(effectiveTime(post('cs1-a', 100000), { 'cs1-a': 'yesterday' }) === 100000,
  'malformed stamp falls back to the claim')

// 2. Ordering: the future claim cannot pin above an earlier arrival.
const future = post('cs1-future', 100000)
const honest = post('cs1-honest', 60000)
let record = observePosts({}, [future], 50000)
record = observePosts(record, [honest], 60000)
const ordered = sortByEffectiveTime([future, honest], record)
check(ordered[0].cid === 'cs1-honest',
  'future-dated post does not pin above earlier arrival')

// 3. Ties break by CID descending, like the Python store/feed.
const tied = [post('cs1-aaa', 10000), post('cs1-ccc', 10000), post('cs1-bbb', 10000)]
const tieRecord = observePosts({}, tied, 50000)
check(
  sortByEffectiveTime(tied, tieRecord).map((p) => p.cid).join(',') ===
    'cs1-ccc,cs1-bbb,cs1-aaa',
  'ties break by CID descending',
)

// 4. Re-observing never refreshes; unchanged returns the same record.
const again = observePosts(record, [future, honest], 90000)
check(again === record, 're-observing held posts changes nothing')
check(record['cs1-future'] === 50000, 'first sighting is never refreshed')

// 5. Save/load round-trip; corrupt and malformed records reset safely.
const storage = makeStorage()
check(saveFirstSeen(storage, record) === true, 'save returns true')
const loaded = loadFirstSeen(storage)
check(loaded['cs1-future'] === 50000 && loaded['cs1-honest'] === 60000,
  'save/load round-trip preserves sightings')
storage._setRaw(FIRST_SEEN_KEY, '{not json')
check(Object.keys(loadFirstSeen(storage)).length === 0,
  'corrupt record loads empty, never throws')
storage._setRaw(FIRST_SEEN_KEY, JSON.stringify({
  version: 1,
  first_seen: { 'cs1-good': 50000, 'cs1-bad': 'yesterday', other: 50000 },
}))
const cleaned = loadFirstSeen(storage)
check(cleaned['cs1-good'] === 50000 && !('cs1-bad' in cleaned) &&
  !('other' in cleaned),
  'malformed entries dropped, good ones kept')
storage._setRaw(FIRST_SEEN_KEY, JSON.stringify({ version: 99, first_seen: {} }))
check(Object.keys(loadFirstSeen(storage)).length === 0,
  'stale-format record loads empty')

// 6. The cap drops the oldest sightings first.
const many = Array.from({ length: MAX_FIRST_SEEN_ENTRIES + 5 }, (_, i) =>
  post(`cs1-n${i}`, i))
let capped = {}
for (let i = 0; i < many.length; i++) capped = observePosts(capped, [many[i]], 1000 + i)
check(Object.keys(capped).length === MAX_FIRST_SEEN_ENTRIES,
  'entry cap bounds the record')
check(!('cs1-n0' in capped) && `cs1-n${many.length - 1}` in capped,
  'cap drops the oldest sightings first')

// 7. A failing storage never throws.
const failing = {
  getItem: () => { throw new Error('denied') },
  setItem: () => { throw new Error('QuotaExceededError') },
  removeItem: () => {},
}
check(saveFirstSeen(failing, record) === false, 'failing storage: save returns false')
check(Object.keys(loadFirstSeen(failing)).length === 0,
  'failing storage: load returns empty')

console.log(JSON.stringify({ ok: true, checks: 7 }))
