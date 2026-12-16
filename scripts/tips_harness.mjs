/**
 * Node side of the tips check.
 *
 * Run by scripts/tips_check.py (do not run by hand unless you have
 * already compiled frontend/src/lib/tips.ts next to this file):
 *
 *   node tips_harness.mjs <compiled-tips.js> <expected-tid> <expected-signature>
 *
 * It exercises the real TypeScript tips module: the content ID and
 * signature for a fixed identity must match the Python reference
 * library exactly (same canonical form, same key, same bytes), a
 * tampered profile must fail verification, and the address validation
 * must agree with Python case by case. Prints one JSON summary line
 * to stdout and exits non-zero on any failure.
 */

import { pathToFileURL } from 'node:url'
import nacl from 'tweetnacl'

const [tipsPath, expectedTid, expectedSignature, expectedEmptyTid, expectedEmptySignature] =
  process.argv.slice(2)
if (!tipsPath || !expectedTid || !expectedSignature || !expectedEmptyTid || !expectedEmptySignature) {
  console.error(
    'usage: node tips_harness.mjs <tips.js> <expected-tid> <expected-signature> <expected-empty-tid> <expected-empty-signature>',
  )
  process.exit(2)
}

const tips = await import(pathToFileURL(tipsPath).href)
const { fromHex, identityFromSecretKey } = await import(
  new URL('./crypto.js', pathToFileURL(tipsPath).href).href
)
const {
  MAX_ADDRESSES,
  createTipProfile,
  isTipRetraction,
  validateAddress,
  validateTipAddresses,
  verifyTipProfile,
} = tips

function fail(message, extra = {}) {
  console.log(JSON.stringify({ ok: false, error: message, ...extra }))
  process.exit(1)
}

function check(condition, label) {
  if (!condition) fail(label)
  console.log(`  [ok] ${label}`)
}

// The same fixed identity, addresses, and timestamp as
// tests/test_tips.py — so Python and TypeScript must agree exactly.
// The seed is the 32-byte value Python's Identity.from_seed uses;
// tweetnacl's fromSeed derives the same Ed25519 keypair from it.
const FIXED_SEED_HEX = '11'.repeat(32)
const FIXED_ADDRESSES = [
  { network: 'bitcoin', address: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', label: 'tips' },
  { network: 'ethereum', address: '0x742d35Cc6634C0532925a3b844Bc454e4438f44e' },
]
const FIXED_UPDATED_AT = 1700000000

const keyPair = nacl.sign.keyPair.fromSeed(fromHex(FIXED_SEED_HEX))
const identity = identityFromSecretKey(keyPair.secretKey)
const profile = await createTipProfile(identity, FIXED_ADDRESSES, FIXED_UPDATED_AT)

check(profile.tid === expectedTid, 'content ID and signature match Python')
check(profile.signature === expectedSignature, 'signature matches Python')
check(await verifyTipProfile(profile), 'created profile verifies')
check(
  await verifyTipProfile(JSON.parse(JSON.stringify(profile))),
  'JSON round-trip still verifies',
)

// Tampering must break verification — same cases as the Python tests.
const tamperedAddress = {
  ...profile,
  addresses: [{ network: 'bitcoin', address: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa' }],
}
const tamperedTime = { ...profile, updated_at: 2000 }
const tamperedSignature = { ...profile, signature: '00'.repeat(64) }
const wrongAuthor = {
  ...profile,
  author: '22'.repeat(32),
}
check(!(await verifyTipProfile(tamperedAddress)), 'tampered profile rejected')
check(!(await verifyTipProfile(tamperedTime)), 'tampered timestamp rejected')
check(!(await verifyTipProfile(tamperedSignature)), 'tampered signature rejected')
check(!(await verifyTipProfile(wrongAuthor)), 'wrong author rejected')

// Validation must agree with Python, case by case.
const validationCases = [
  ['bitcoin', 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', true],
  ['bitcoin', 'bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297', true],
  ['bitcoin', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', true],
  ['bitcoin', '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy', true],
  ['ethereum', '0x742d35Cc6634C0532925a3b844Bc454e4438f44e', true],
  ['litecoin', 'ltc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', true],
  ['litecoin', 'LVg2kJoFNg45Nbpy53h7Fe1wKyeXVRhZq', true],
  ['monero', '4AdUndXHHZ6cfufTMvPPY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge', true],
  ['bitcoin', 'ltc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', false],
  ['ethereum', '742d35Cc6634C0532925a3b844Bc454e4438f44e', false],
  ['bitcoin', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfN0', false],
  ['bitcoin', '1A1zP1', false],
  ['ethereum', '0x742d35Cc6634C0532925a3b844Bc454e4438f44', false],
  ['ethereum', '0x742d35Cc6634C0532925a3b844Bc454e4438f44g', false],
  ['monero', '4AdUndXHHZ6cfufTMvPPY6JwXNouMBz', false],
  ['bitcoin', 'BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ', false],
  ['bitcoin', ' bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', false],
  ['bitcoin', '', false],
  ['dogecoin', 'DH5yaieqoZN36fDVciNyRueRG4G6y3oEyaa', false],
]
for (const [network, address, expected] of validationCases) {
  check(
    validateAddress(network, address) === expected,
    `validation agrees with Python (${network} ${address.slice(0, 12)}… -> ${expected})`,
  )
}
check(
  validateTipAddresses(FIXED_ADDRESSES) === null,
  'validation agrees with Python (fixed addresses valid)',
)

// List-level rules: caps, duplicates, labels, unknown fields.
const btc = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq'
check(validateTipAddresses([]) === null, 'empty address list is the retraction profile')
check(validateTipAddresses('bc1q') !== null, 'non-list addresses rejected')
check(
  validateTipAddresses(
    Array.from({ length: MAX_ADDRESSES + 1 }, (_, i) => ({
      network: 'bitcoin',
      address: `bc1q${'q'.repeat(38)}`,
      label: `n${i}`,
    })),
  ) !== null,
  'over-cap address list rejected',
)
check(
  validateTipAddresses([
    { network: 'bitcoin', address: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa' },
    { network: 'bitcoin', address: '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy' },
    { network: 'bitcoin', address: btc },
  ]) !== null,
  'three addresses on one network rejected',
)
check(
  validateTipAddresses([
    { network: 'bitcoin', address: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa' },
    { network: 'bitcoin', address: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa' },
  ]) !== null,
  'duplicate address rejected',
)
check(
  validateTipAddresses([
    { network: 'bitcoin', address: btc, label: 'tip me at https://example.invalid' },
  ]) !== null,
  'label with a URL rejected',
)
check(
  validateTipAddresses([{ network: 'bitcoin', address: btc, label: 'x'.repeat(65) }]) !== null,
  'label over 64 characters rejected',
)
check(
  validateTipAddresses([{ network: 'dogecoin', address: 'DH5yaieqoZN36fDVciNyRueRG4G6y3oEyaa' }]) !== null,
  'unknown network rejected',
)
check(
  validateTipAddresses([{ network: 'bitcoin', address: btc, memo: 'extra' }]) !== null,
  'unknown address field rejected',
)

// Author-side input cleaning, like Python's create().
const cleaned = await createTipProfile(identity, [
  { network: ' bitcoin ', address: `  ${btc}  `, label: '  ' },
], 1000)
check(cleaned.addresses[0].network === 'bitcoin', 'create strips whitespace')
check(cleaned.addresses[0].label === undefined, 'create drops an empty label')
check(await verifyTipProfile(cleaned), 'cleaned profile verifies')

// The empty retraction profile: byte-identical to Python, verifies,
// and stripping addresses off a signed profile is tampering, not a
// retraction.
const empty = await createTipProfile(identity, [], FIXED_UPDATED_AT + 1)
check(
  empty.tid === expectedEmptyTid && empty.signature === expectedEmptySignature,
  'empty retraction profile matches Python',
)
check(isTipRetraction(empty) && !isTipRetraction(profile), 'isTipRetraction agrees')
check(await verifyTipProfile(empty), 'empty retraction profile verifies')
check(
  !(await verifyTipProfile({ ...profile, addresses: [] })),
  'stripped addresses rejected (tampering, not retraction)',
)

let threw = false
try {
  await createTipProfile(identity, [{ network: 'bitcoin', address: 'not-an-address' }], 1000)
} catch {
  threw = true
}
check(threw, 'create rejects a bad address')

console.log(JSON.stringify({ ok: true }))
