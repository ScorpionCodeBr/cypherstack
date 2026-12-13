/**
 * Node side of the encrypted-posts check.
 *
 * Run by scripts/encrypted_check.py (do not run by hand unless you have
 * already compiled frontend/src/lib/encrypted.ts next to this file):
 *
 *   node encrypted_harness.mjs <compiled-encrypted.js> <expected-cid> <expected-signature> <expected-ciphertext>
 *
 * It exercises the real TypeScript encrypted-post module: the
 * ciphertext, content ID, and signature for a fixed identity, key,
 * nonce, body, and timestamp must match the Python reference library
 * exactly (same canonical form, same key, same bytes); a body
 * encrypted in Python must decrypt in TypeScript; a tampered envelope
 * must fail verification; a wrong key must fail decryption. Prints one
 * JSON summary line to stdout and exits non-zero on any failure.
 */

import { pathToFileURL } from 'node:url'
import nacl from 'tweetnacl'

const [encryptedPath, expectedCid, expectedSignature, expectedCiphertext] =
  process.argv.slice(2)
if (!encryptedPath || !expectedCid || !expectedSignature || !expectedCiphertext) {
  console.error(
    'usage: node encrypted_harness.mjs <encrypted.js> <expected-cid> <expected-signature> <expected-ciphertext>',
  )
  process.exit(2)
}

const encrypted = await import(pathToFileURL(encryptedPath).href)
const { fromHex, identityFromSecretKey, toHex } = await import(
  new URL('./crypto.js', pathToFileURL(encryptedPath).href).href
)
const {
  createEncryptedPost,
  decryptBody,
  encryptBody,
  keyToHex,
  parseKey,
  verifyEncryptedPost,
} = encrypted

function fail(message, extra = {}) {
  console.log(JSON.stringify({ ok: false, error: message, ...extra }))
  process.exit(1)
}

function check(condition, label) {
  if (!condition) fail(label)
  console.log(`  [ok] ${label}`)
}

function throws(fn, label) {
  let threw = false
  try {
    fn()
  } catch {
    threw = true
  }
  check(threw, label)
}

async function throwsAsync(fn, label) {
  let threw = false
  try {
    await fn()
  } catch {
    threw = true
  }
  check(threw, label)
}

// The same fixed identity, key, nonce, body, and timestamp as
// tests/test_encrypted.py — so Python and TypeScript must agree exactly.
// The seed is the 32-byte value Python's Identity.from_seed uses;
// tweetnacl's fromSeed derives the same Ed25519 keypair from it.
const FIXED_SEED_HEX = '22'.repeat(32)
const FIXED_KEY_HEX = '33'.repeat(32)
const FIXED_NONCE_HEX = '44'.repeat(24)
const FIXED_TITLE = 'The sealed chapter'
const FIXED_BODY = 'This body is for key-holders only.\n\nCafé, naïve façade — üñïçødé.'
const FIXED_TAGS = ['sealed', 'essay']
const FIXED_CREATED_AT = 1700000000

const keyPair = nacl.sign.keyPair.fromSeed(fromHex(FIXED_SEED_HEX))
const identity = identityFromSecretKey(keyPair.secretKey)
const key = fromHex(FIXED_KEY_HEX)
const nonce = fromHex(FIXED_NONCE_HEX)

const { post } = await createEncryptedPost(
  identity,
  FIXED_TITLE,
  FIXED_BODY,
  FIXED_TAGS,
  key,
  FIXED_CREATED_AT,
  nonce,
)

check(post.ciphertext === expectedCiphertext, 'ciphertext matches Python byte for byte')
check(post.cid === expectedCid, 'content ID matches Python')
check(post.signature === expectedSignature, 'signature matches Python')
check(await verifyEncryptedPost(post), 'created envelope verifies')
check(
  await verifyEncryptedPost(JSON.parse(JSON.stringify(post))),
  'JSON round-trip still verifies',
)

// Cross-decryption: a body encrypted by Python decrypts here, and a
// body encrypted here decrypts with the Python-computed key.
check(decryptBody(expectedCiphertext, key) === FIXED_BODY, 'Python ciphertext decrypts in TypeScript')
check(decryptBody(post.ciphertext, key) === FIXED_BODY, 'TypeScript ciphertext decrypts')
check(encryptBody(FIXED_BODY, key, nonce) === expectedCiphertext, 'encryptBody with a fixed nonce matches Python')

// Tampering must break verification — same cases as the Python tests.
check(!(await verifyEncryptedPost({ ...post, title: 'A different teaser' })), 'tampered title rejected')
check(!(await verifyEncryptedPost({ ...post, created_at: 2000 })), 'tampered timestamp rejected')
check(!(await verifyEncryptedPost({ ...post, signature: '00'.repeat(64) })), 'tampered signature rejected')
check(!(await verifyEncryptedPost({ ...post, algorithm: 'rot13' })), 'unknown algorithm rejected')
check(!(await verifyEncryptedPost({ ...post, author: '22'.repeat(32) })), 'wrong author rejected')
check(!(await verifyEncryptedPost({ ...post, ciphertext: '!!!' })), 'malformed ciphertext rejected')
check(!(await verifyEncryptedPost({ ...post, cid: 'cs1-deadbeef' })), 'wrong CID rejected')

// Wrong key and flipped bits must fail decryption, never garble.
throws(() => decryptBody(post.ciphertext, fromHex('44'.repeat(32))), 'wrong key rejected')
const raw = Buffer.from(post.ciphertext, 'base64')
raw[raw.length - 1] ^= 1
throws(
  () => decryptBody(raw.toString('base64'), key),
  'flipped ciphertext bit rejected',
)

// Key parsing must agree with Python: hex and base64 in, errors out.
check(toHex(parseKey(FIXED_KEY_HEX)) === FIXED_KEY_HEX, 'parseKey accepts hex')
check(
  toHex(parseKey(Buffer.from(key).toString('base64'))) === FIXED_KEY_HEX,
  'parseKey accepts base64',
)
check(toHex(parseKey(`  ${FIXED_KEY_HEX}  `)) === FIXED_KEY_HEX, 'parseKey tolerates whitespace')
check(keyToHex(key) === FIXED_KEY_HEX, 'keyToHex is the canonical sharing form')
throws(() => parseKey('ab'.repeat(16)), 'short key rejected')
throws(() => parseKey('zz'.repeat(32)), 'garbled key rejected')
throws(() => parseKey(''), 'empty key rejected')

// Random nonces: the same body encrypts differently every time, and
// a generated key is 32 fresh bytes.
check(encryptBody('hello', key) !== encryptBody('hello', key), 'random nonce per call')
const { post: generated, key: generatedKey } = await createEncryptedPost(
  identity,
  'Sealed',
  'secret body',
  [],
)
check(generatedKey.length === 32, 'generated key is 32 bytes')
check(await verifyEncryptedPost(generated), 'generated-key envelope verifies')
check(decryptBody(generated.ciphertext, generatedKey) === 'secret body', 'generated key decrypts')
await throwsAsync(() => createEncryptedPost(identity, '   ', 'body', []), 'empty title rejected')
await throwsAsync(() => createEncryptedPost(identity, 'Title', '   ', []), 'empty body rejected')

// The key never appears in the envelope.
check(!JSON.stringify(post).includes(FIXED_KEY_HEX), 'key absent from the envelope JSON')
check(!JSON.stringify(post).includes(FIXED_BODY), 'plaintext absent from the envelope JSON')

console.log(JSON.stringify({ ok: true }))
