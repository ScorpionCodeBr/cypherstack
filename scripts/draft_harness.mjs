/**
 * Node side of the writer-draft check.
 *
 * Run by scripts/draft_check.py (do not run by hand unless you have
 * already compiled frontend/src/lib/draft.ts next to this file):
 *
 *   node draft_harness.mjs <compiled-draft.js>
 *
 * It exercises the real TypeScript draft module against a fake
 * in-memory storage: save/load round-trip (encrypt toggle
 * included), author binding (another identity restores nothing
 * and its empty fields clear nothing), corrupt and extra-field
 * entries refused, empty draft clears, the byte cap, and a
 * storage that throws never breaking the caller. Prints one JSON
 * summary line to stdout and exits non-zero on any failure.
 */

import { pathToFileURL } from 'node:url'

const [draftPath] = process.argv.slice(2)
if (!draftPath) {
  console.error('usage: node draft_harness.mjs <draft.js>')
  process.exit(2)
}

const draft = await import(pathToFileURL(draftPath).href)
const { DRAFT_KEY, MAX_DRAFT_BYTES, loadDraft, saveDraft, clearDraft, isEmptyDraft } = draft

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

const AUTHOR = 'aa'.repeat(32)
const OTHER = 'bb'.repeat(32)
const DRAFT = {
  author: AUTHOR,
  title: 'Ideas are not crimes',
  body: 'Write freely.\n\nCafé — naïve — freedom.',
  tags: 'freedom, essay',
  encrypt: true,
}

// Round-trip, encrypt toggle included.
{
  const s = fakeStorage()
  check('save returns true', saveDraft(s, DRAFT, 1700000000000) === true)
  const loaded = loadDraft(s, AUTHOR)
  check('draft round-trip keeps title/body/tags', loaded?.title === DRAFT.title && loaded?.body === DRAFT.body && loaded?.tags === DRAFT.tags)
  check('draft round-trip keeps the encrypt toggle on', loaded?.encrypt === true)
  check('draft round-trip keeps author and savedAt', loaded?.author === AUTHOR && loaded?.savedAt === 1700000000000)
}

// Author binding: another identity restores nothing, and neither
// its empty autosave nor an explicit clear touches the draft.
{
  const s = fakeStorage()
  saveDraft(s, DRAFT, 1)
  check("another author's draft is not restored", loadDraft(s, OTHER) === null)
  check("another author's empty draft clears nothing", saveDraft(s, { author: OTHER, title: '', body: '', tags: '', encrypt: false }) === false)
  check("another author's clearDraft removes nothing", clearDraft(s, OTHER) === false)
  check("the original draft survives both", loadDraft(s, AUTHOR)?.body === DRAFT.body)
}

// Empty draft clears the author's own stored draft (confirmed
// publish and hand-emptied fields both land here).
{
  const s = fakeStorage()
  saveDraft(s, DRAFT, 1)
  check('empty draft save clears and returns true', saveDraft(s, { author: AUTHOR, title: '', body: '', tags: '', encrypt: true }) === true)
  check('cleared draft loads null', loadDraft(s, AUTHOR) === null && !s.map.has(DRAFT_KEY))
  check('isEmptyDraft ignores the toggle', isEmptyDraft({ title: '', body: '', tags: '' }) === true && isEmptyDraft(DRAFT) === false)
}

// Corrupt and extra-field entries are refused and deleted; a
// planted secret field never rides along.
{
  const s = fakeStorage()
  s.setItem(DRAFT_KEY, 'not json {')
  check('corrupt draft loads null', loadDraft(s, AUTHOR) === null)
  check('corrupt draft entry is deleted', !s.map.has(DRAFT_KEY))
  saveDraft(s, DRAFT, 1)
  const planted = JSON.parse(s.map.get(DRAFT_KEY))
  planted.key = 'deadbeef'
  s.setItem(DRAFT_KEY, JSON.stringify(planted))
  check('draft carrying an extra field is refused', loadDraft(s, AUTHOR) === null)
  const wrongType = { version: 1, ...DRAFT, encrypt: 'yes', savedAt: 1 }
  s.setItem(DRAFT_KEY, JSON.stringify(wrongType))
  check('draft with a non-boolean encrypt is refused', loadDraft(s, AUTHOR) === null)
}

// Byte cap: an over-cap draft does not autosave and does not
// clobber the previously stored one.
{
  const s = fakeStorage()
  saveDraft(s, DRAFT, 1)
  const huge = { ...DRAFT, body: 'x'.repeat(MAX_DRAFT_BYTES) }
  check('over-cap draft save returns false', saveDraft(s, huge, 2) === false)
  check('over-cap draft leaves the stored draft intact', loadDraft(s, AUTHOR)?.body === DRAFT.body)
}

// Failing storage never throws.
{
  const throwing = {
    getItem: () => { throw new Error('quota') },
    setItem: () => { throw new Error('quota') },
    removeItem: () => { throw new Error('quota') },
  }
  check('failing storage: load returns null', loadDraft(throwing, AUTHOR) === null)
  check('failing storage: save returns false', saveDraft(throwing, DRAFT) === false)
  check('failing storage: clear returns false', clearDraft(throwing, AUTHOR) === false)
}

console.log(JSON.stringify({ ok: failures.length === 0, assertions, failures }))
process.exit(failures.length === 0 ? 0 : 1)
