/**
 * Node side of the node-address check.
 *
 * Run by scripts/node_url_check.py (do not run by hand unless
 * you have already compiled frontend/src/lib/nodeUrl.ts next to
 * this file):
 *
 *   node node_url_harness.mjs <compiled-nodeUrl.js>
 *
 * It exercises the real TypeScript module against a fake
 * in-memory storage: a chosen volunteer-node address round-trips
 * normalized, invalid or corrupt entries are refused and
 * deleted instead of redirecting the reader, credentials/query/
 * fragment never persist, an invalid save never clobbers the
 * stored address, and a storage that throws never breaks the
 * reader. Prints one JSON summary line to stdout and exits
 * non-zero on any failure.
 */

import { pathToFileURL } from 'node:url'

const [modulePath] = process.argv.slice(2)
if (!modulePath) {
  console.error('usage: node node_url_harness.mjs <nodeUrl.js>')
  process.exit(2)
}

const nodeUrl = await import(pathToFileURL(modulePath).href)
const { MAX_NODE_URL_CHARS, NODE_URL_KEY, loadNodeUrl, normalizeNodeUrl, saveNodeUrl } =
  nodeUrl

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

function fakeStorage(initial = {}) {
  const map = new Map(Object.entries(initial))
  return {
    map,
    getItem: (key) => (map.has(key) ? map.get(key) : null),
    setItem: (key, value) => map.set(key, String(value)),
    removeItem: (key) => map.delete(key),
  }
}

const FALLBACK = 'http://127.0.0.1:8777'

// Normalization: what a reader may legitimately type.
check(
  'absolute https node address loads as typed',
  normalizeNodeUrl('https://node.example.org') === 'https://node.example.org',
)
check(
  'trailing slash is stripped so /posts never doubles',
  normalizeNodeUrl('http://127.0.0.1:8777/') === 'http://127.0.0.1:8777',
)
check(
  'reverse-proxy path prefix is kept, trailing slashes stripped',
  normalizeNodeUrl('https://example.org/cypher///') ===
    'https://example.org/cypher',
)
check(
  'surrounding whitespace from a paste is trimmed',
  normalizeNodeUrl('  https://node.example.org  ') ===
    'https://node.example.org',
)
check(
  'same-origin dev-proxy path is a valid node address',
  normalizeNodeUrl('/node') === '/node',
)
check(
  'onion address over http is a valid node address',
  normalizeNodeUrl('http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567abcd.onion') ===
    'http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567abcd.onion',
)

// Refusal: none of these may redirect or corrupt the reader.
for (const [name, value] of [
  ['empty string refused', ''],
  ['bare host without scheme refused', 'node.example.org'],
  ['javascript: scheme refused', 'javascript:alert(1)'],
  ['data: scheme refused', 'data:text/html,hi'],
  ['file: scheme refused', 'file:///etc/passwd'],
  ['protocol-relative address refused', '//evil.example.org'],
  ['credentials in the address refused', 'https://user:secret@node.example.org'],
  ['query string refused', 'https://node.example.org/?x=1'],
  ['fragment refused', 'https://node.example.org/#frag'],
  ['query in a same-origin path refused', '/node?x=1'],
  ['embedded whitespace refused', 'https://node .example.org'],
  ['backslash refused', 'https:\\\\node.example.org'],
  ['over-long address refused', `https://node.example.org/${'a'.repeat(MAX_NODE_URL_CHARS)}`],
  ['non-string refused', 42],
  ['null refused', null],
]) {
  check(name, normalizeNodeUrl(value) === null)
}

// Persistence round-trip and healing.
{
  const storage = fakeStorage()
  check(
    'nothing stored reads as the fallback',
    loadNodeUrl(storage, FALLBACK) === FALLBACK,
  )
  check(
    'save returns the normalized address written',
    saveNodeUrl(storage, 'https://node.example.org/') ===
      'https://node.example.org',
  )
  check(
    'chosen node address survives a reload',
    loadNodeUrl(storage, FALLBACK) === 'https://node.example.org',
  )
  check(
    'invalid save writes nothing and keeps the stored address',
    saveNodeUrl(storage, 'javascript:alert(1)') === null &&
      loadNodeUrl(storage, FALLBACK) === 'https://node.example.org',
  )
}
{
  const storage = fakeStorage({ [NODE_URL_KEY]: ' https://node.example.org// ' })
  check(
    'valid but unnormalized entry loads normalized',
    loadNodeUrl(storage, FALLBACK) === 'https://node.example.org',
  )
  check(
    'unnormalized entry is rewritten healed',
    storage.map.get(NODE_URL_KEY) === 'https://node.example.org',
  )
}
for (const [name, raw] of [
  ['corrupt entry', '{not json'],
  ['planted javascript: entry', 'javascript:alert(1)'],
  ['planted credential entry', 'https://user:secret@node.example.org'],
  ['empty entry', ''],
]) {
  const storage = fakeStorage({ [NODE_URL_KEY]: raw })
  check(
    `${name} reads as the fallback`,
    loadNodeUrl(storage, FALLBACK) === FALLBACK,
  )
  check(`${name} is deleted, not re-read forever`, !storage.map.has(NODE_URL_KEY))
}

// Failing storage never breaks the reader.
{
  const throwing = {
    getItem: () => {
      throw new Error('blocked')
    },
    setItem: () => {
      throw new Error('quota')
    },
    removeItem: () => {
      throw new Error('blocked')
    },
  }
  check(
    'failing storage: load returns the fallback, no throw',
    loadNodeUrl(throwing, FALLBACK) === FALLBACK,
  )
  check(
    'failing storage: save returns null, no throw',
    saveNodeUrl(throwing, 'https://node.example.org') === null,
  )
}

console.log(JSON.stringify({ ok: failures.length === 0, assertions, failures }))
process.exit(failures.length === 0 ? 0 : 1)
