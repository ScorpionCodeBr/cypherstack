/**
 * TypeScript side of the cross-implementation interop check.
 *
 * Run by scripts/interop_check.py (do not run by hand unless you have
 * already compiled frontend/src/lib/crypto.ts next to this file):
 *
 *   node interop_harness.mjs <compiled-crypto.js> <python-fixture.json> <ts-fixture-out.json>
 *
 * It verifies the Python-created fixture with the TypeScript
 * implementation, creates a TypeScript post from the same fixed seed,
 * and writes it out for Python to verify. Prints one JSON summary
 * line to stdout and exits non-zero on any failure.
 */

import { readFileSync, writeFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import nacl from 'tweetnacl'

const [cryptoPath, pythonFixturePath, tsFixtureOutPath] = process.argv.slice(2)
if (!cryptoPath || !pythonFixturePath || !tsFixtureOutPath) {
  console.error('usage: node interop_harness.mjs <crypto.js> <python-fixture.json> <ts-fixture-out.json>')
  process.exit(2)
}

const crypto = await import(pathToFileURL(cryptoPath).href)
const { computeCid, createPost, identityFromSecretKey, unsignedPayload, verifyPost } = crypto

// The same fixed seed scripts/interop_check.py uses on the Python side:
// bytes 0x00..0x1f. The seed is public test data, not a real identity.
const SEED = new Uint8Array(Array.from({ length: 32 }, (_, i) => i))
const CREATED_AT = 1765171200

function sortDeep(value) {
  if (Array.isArray(value)) return value.map(sortDeep)
  if (value && typeof value === 'object') {
    const out = {}
    for (const key of Object.keys(value).sort()) out[key] = sortDeep(value[key])
    return out
  }
  return value
}

function fail(message, extra = {}) {
  console.log(JSON.stringify({ ok: false, error: message, ...extra }))
  process.exit(1)
}

const pythonPost = JSON.parse(readFileSync(pythonFixturePath, 'utf-8'))

// 1. A post created by Python must verify in TypeScript.
if (!(await verifyPost(pythonPost))) {
  fail('typescript failed to verify the python-created post')
}
const { cid, signature, version, ...rest } = pythonPost
void signature
void version
if ((await computeCid(unsignedPayload(rest))) !== cid) {
  fail('typescript computed a different CID for the python-created post')
}

// 2. Negative control: tampering must be caught by TypeScript.
const tampered = { ...pythonPost, body: `${pythonPost.body} (tampered)` }
if (await verifyPost(tampered)) {
  fail('typescript verified a tampered post')
}

// 3. Create a post with the TypeScript implementation, same seed and
//    timestamp as the Python fixture, for Python to verify.
const keyPair = nacl.sign.keyPair.fromSeed(SEED)
const identity = identityFromSecretKey(keyPair.secretKey)
const tsPost = await createPost(
  identity,
  'Interop test post (TypeScript)',
  'Café, naïve façade — an interop check with non-ASCII text: üñïçødé.',
  ['interop', 'test'],
  CREATED_AT,
)
if (!(await verifyPost(tsPost))) {
  fail('typescript failed to verify its own post')
}

writeFileSync(tsFixtureOutPath, `${JSON.stringify(sortDeep(tsPost), null, 2)}\n`, 'utf-8')

console.log(
  JSON.stringify({
    ok: true,
    pythonPostVerifiedInTypescript: true,
    typescriptCidMatches: true,
    tamperedPostRejected: true,
    typescriptPostCid: tsPost.cid,
    typescriptPostAuthor: tsPost.author,
  }),
)
