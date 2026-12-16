/**
 * Node side of the identity check. Run by scripts/identity_check.py.
 * Exercises the real frontend crypto module: the 64-hex seed backup
 * (Python spelling) and the legacy 128-hex backup restore the same
 * identity, a mismatched legacy key is refused, persistence stores
 * only the seed, corrupt entries heal, and failing storage never
 * throws. Prints one JSON summary line; non-zero exit on failure.
 */
import { pathToFileURL } from 'node:url'

const [modulePath] = process.argv.slice(2)
if (!modulePath) { console.error('usage: node identity_harness.mjs <crypto.js>'); process.exit(2) }
const m = await import(pathToFileURL(modulePath).href)
const { IDENTITY_STORAGE_KEY, backupHex, createPost, forgetIdentity,
  generateIdentity, identityFromSecretHex, loadIdentity, saveIdentity, verifyPost } = m

let assertions = 0
const failures = []
function check(name, condition) {
  assertions += 1
  if (condition) console.log(`[ok] ${name}`)
  else { failures.push(name); console.log(`[FAIL] ${name}`) }
}
function throws(fn) { try { fn(); return false } catch { return true } }
function fakeStorage() {
  const map = new Map()
  return { map,
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k) }
}
const failing = {
  getItem: () => { throw new Error('blocked') },
  setItem: () => { throw new Error('full') },
  removeItem: () => { throw new Error('blocked') },
}

// Fixed test vector (not a real key): the Python library derives
// this public key from this seed (Identity.from_private_hex), so a
// Python backup restoring here is proved, not assumed.
const fixed = identityFromSecretHex(
  '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')
check('Python 64-hex backup derives the same public key here',
  fixed.publicKeyHex ===
    '03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8')

const identity = generateIdentity()
const seed = backupHex(identity)
check('backup is the 64-hex seed', /^[0-9a-f]{64}$/.test(seed))
const fromSeed = identityFromSecretHex(seed)
check('64-hex seed restores the same identity',
  fromSeed.publicKeyHex === identity.publicKeyHex && fromSeed.pseudonym === identity.pseudonym)
const fromLegacy = identityFromSecretHex(identity.secretKeyHex)
check('legacy 128-hex backup restores the same identity',
  fromLegacy.publicKeyHex === identity.publicKeyHex)
check('uppercase and padded seed restores too',
  identityFromSecretHex(`  ${seed.toUpperCase()} `).publicKeyHex === identity.publicKeyHex)
const mismatched = seed + '00'.repeat(32)
check('legacy key with mismatched public half is refused',
  throws(() => identityFromSecretHex(mismatched)))
check('short, long and non-hex keys are refused',
  throws(() => identityFromSecretHex(seed.slice(0, 62))) &&
  throws(() => identityFromSecretHex(seed + 'ab')) &&
  throws(() => identityFromSecretHex('z'.repeat(64))) &&
  throws(() => identityFromSecretHex('')))
const post = await createPost(fromSeed, 'Restored', 'signed after restore', [])
check('restored identity signs posts that verify', await verifyPost(post))

{
  const s = fakeStorage()
  check('save returns true and stores only the seed',
    saveIdentity(s, identity) === true && s.map.get(IDENTITY_STORAGE_KEY) === seed)
  check('stored seed loads back', loadIdentity(s)?.publicKeyHex === identity.publicKeyHex)
  check('forget returns true and removes the key',
    forgetIdentity(s) === true && !s.map.has(IDENTITY_STORAGE_KEY) &&
    loadIdentity(s) === null)
  s.map.set(IDENTITY_STORAGE_KEY, identity.secretKeyHex)
  check('legacy stored entry still loads',
    loadIdentity(s)?.publicKeyHex === identity.publicKeyHex)
  s.map.set(IDENTITY_STORAGE_KEY, 'not a key')
  check('corrupt stored entry loads as none and is deleted',
    loadIdentity(s) === null && !s.map.has(IDENTITY_STORAGE_KEY))
}
check('failing storage: save returns false, no throw', saveIdentity(failing, identity) === false)
check('failing storage: forget returns false, no throw', forgetIdentity(failing) === false)
check('failing storage: load returns null, no throw', loadIdentity(failing) === null)

console.log(JSON.stringify({ ok: failures.length === 0, assertions, failures }))
process.exit(failures.length === 0 ? 0 : 1)
