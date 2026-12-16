/**
 * Node side of the revocation check.
 *
 * Run by scripts/revocation_check.py (do not run by hand unless you
 * have already compiled frontend/src/lib/revocation.ts next to this
 * file):
 *
 *   node revocation_harness.mjs <compiled-revocation.js> <fixture.json>
 *
 * The fixture is written by the Python side: statements created by
 * cypherstack/revocation.py for a fixed identity, plus the key
 * status Python resolves for each case. This harness exercises the
 * real TypeScript revocation module against them: the content ID
 * and signature it creates must match Python exactly (same canonical
 * form, same key, same bytes), Python's statements must verify
 * here, tampered/forged/malformed statements must be rejected, and
 * resolveKeyStatus must agree with resolve_status case by case. The
 * statements this side creates are printed in the JSON summary so
 * the Python side can verify them in return. Prints one JSON
 * summary line to stdout and exits non-zero on any failure.
 */

import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import nacl from 'tweetnacl'

const [revocationPath, fixturePath] = process.argv.slice(2)
if (!revocationPath || !fixturePath) {
  console.error('usage: node revocation_harness.mjs <revocation.js> <fixture.json>')
  process.exit(2)
}

const fixture = JSON.parse(readFileSync(fixturePath, 'utf8'))
const revocation = await import(pathToFileURL(revocationPath).href)
const { fromHex, identityFromSecretKey } = await import(
  new URL('./crypto.js', pathToFileURL(revocationPath).href).href
)
const {
  createCommitStatement,
  createRevokeStatement,
  resolveKeyStatus,
  successorCommitment,
  verifyRevocationStatement,
} = revocation

function fail(message, extra = {}) {
  console.log(JSON.stringify({ ok: false, error: message, ...extra }))
  process.exit(1)
}

function check(condition, label) {
  if (!condition) fail(label)
  console.log(`  [ok] ${label}`)
}

function deepEqual(a, b) {
  return JSON.stringify(a) === JSON.stringify(b)
}

// The same fixed identities, sequence numbers, and timestamp as the
// Python fixture — so Python and TypeScript must agree exactly. The
// seeds are the 32-byte values Python's Identity.from_seed uses;
// tweetnacl's fromSeed derives the same Ed25519 keypairs from them.
const FIXED_SEED_HEX = '11'.repeat(32)
const SUCCESSOR_SEED_HEX = '22'.repeat(32)
const FIXED_CREATED_AT = 1700000000

const identity = identityFromSecretKey(
  nacl.sign.keyPair.fromSeed(fromHex(FIXED_SEED_HEX)).secretKey,
)
const successor = identityFromSecretKey(
  nacl.sign.keyPair.fromSeed(fromHex(SUCCESSOR_SEED_HEX)).secretKey,
)
check(identity.publicKeyHex === fixture.author, 'fixed identity matches Python')
check(successor.publicKeyHex === fixture.successor, 'fixed successor matches Python')

// Creation must be byte-identical to Python: same RID, same signature.
const commit = await createCommitStatement(identity, successor.publicKeyHex, 1, FIXED_CREATED_AT)
check(commit.rid === fixture.commit.rid, 'commit content ID matches Python')
check(commit.signature === fixture.commit.signature, 'commit signature matches Python')
check(deepEqual(commit, fixture.commit), 'commit statement identical to Python')

const revoke = await createRevokeStatement(identity, successor.publicKeyHex, 2, FIXED_CREATED_AT)
check(revoke.rid === fixture.revoke.rid, 'revoke content ID matches Python')
check(revoke.signature === fixture.revoke.signature, 'revoke signature matches Python')
check(deepEqual(revoke, fixture.revoke), 'revoke statement identical to Python')

check(
  (await successorCommitment(successor.publicKeyHex)) === fixture.successor_commit,
  'successor commitment hash matches Python',
)

// Python's statements verify here, JSON round-trip included.
check(await verifyRevocationStatement(fixture.commit), 'Python commit verifies')
check(await verifyRevocationStatement(fixture.revoke), 'Python revoke verifies')
check(
  await verifyRevocationStatement(JSON.parse(JSON.stringify(fixture.revoke))),
  'JSON round-trip still verifies',
)
check(await verifyRevocationStatement(commit), 'created commit verifies')
check(await verifyRevocationStatement(revoke), 'created revoke verifies')

// Tampering and forgery must break verification — same cases as the
// Python tests.
const tamperedSuccessor = { ...fixture.revoke, successor: fixture.other }
const tamperedSeq = { ...fixture.revoke, seq: 99 }
const forgedSignature = { ...fixture.revoke, signature: '00'.repeat(64) }
const wrongAuthor = { ...fixture.revoke, author: fixture.other }
const extraField = { ...fixture.revoke, note: 'trust me' }
const wrongKind = { ...fixture.revoke, kind: 'delete' }
const commitWithSuccessor = { ...fixture.commit, successor: fixture.successor }
const revokeWithCommit = { ...fixture.revoke, successor_commit: fixture.successor_commit }
const uppercaseSuccessor = { ...fixture.revoke, successor: fixture.successor.toUpperCase() }
const selfSuccessor = { ...fixture.revoke, successor: fixture.author }
const farFuture = { ...fixture.revoke, created_at: 4102444800 } // 2100-01-01
const unsafeSeq = { ...fixture.revoke, seq: 2 ** 53 }
const zeroSeq = { ...fixture.revoke, seq: 0 }
const wrongVersion = { ...fixture.revoke, version: 2 }
check(!(await verifyRevocationStatement(tamperedSuccessor)), 'tampered successor rejected')
check(!(await verifyRevocationStatement(tamperedSeq)), 'tampered seq rejected')
check(!(await verifyRevocationStatement(forgedSignature)), 'forged signature rejected')
check(!(await verifyRevocationStatement(wrongAuthor)), 'wrong author rejected')
check(!(await verifyRevocationStatement(extraField)), 'extra field rejected')
check(!(await verifyRevocationStatement(wrongKind)), 'wrong kind rejected')
check(!(await verifyRevocationStatement(commitWithSuccessor)), 'commit carrying a successor rejected')
check(!(await verifyRevocationStatement(revokeWithCommit)), 'revoke carrying a successor_commit rejected')
check(!(await verifyRevocationStatement(uppercaseSuccessor)), 'non-canonical successor rejected')
check(!(await verifyRevocationStatement(selfSuccessor)), 'self-successor rejected')
check(!(await verifyRevocationStatement(farFuture)), 'far-future statement rejected')
check(!(await verifyRevocationStatement(unsafeSeq)), 'non-safe-integer seq rejected')
check(!(await verifyRevocationStatement(zeroSeq)), 'zero seq rejected')
check(!(await verifyRevocationStatement(wrongVersion)), 'wrong version rejected')

// Author-side input cleaning, like Python's create functions:
// whitespace and capitals in the successor key are normalised, and
// the result is the same statement as the canonical input.
const cleaned = await createCommitStatement(
  identity,
  `  ${successor.publicKeyHex.toUpperCase()}  `,
  1,
  FIXED_CREATED_AT,
)
check(cleaned.rid === fixture.commit.rid, 'create normalises successor input')

async function checkThrows(make, label) {
  let threw = false
  try {
    await make()
  } catch {
    threw = true
  }
  check(threw, label)
}
await checkThrows(
  () => createCommitStatement(identity, identity.publicKeyHex, 1, FIXED_CREATED_AT),
  'create rejects a self-successor',
)
await checkThrows(
  () => createRevokeStatement(identity, 'not-a-key', 2, FIXED_CREATED_AT),
  'create rejects a malformed successor',
)
await checkThrows(
  () => createRevokeStatement(identity, null, 0, FIXED_CREATED_AT),
  'create rejects a zero seq',
)
await checkThrows(
  () => createRevokeStatement(identity, null, 2 ** 53, FIXED_CREATED_AT),
  'create rejects a non-safe-integer seq',
)
await checkThrows(
  () => createRevokeStatement(identity, null, 2, 4102444800),
  'create rejects a far-future timestamp',
)

// Resolution must agree with Python's resolve_status, case by case.
// The expected statuses in the fixture were computed by Python from
// the same statements.
for (const testCase of fixture.cases) {
  const status = await resolveKeyStatus(testCase.statements, fixture.author)
  check(
    deepEqual(status, testCase.expected),
    `resolveKeyStatus agrees with Python (${testCase.name} -> ${testCase.expected.state})`,
  )
}

console.log(JSON.stringify({ ok: true, ts_commit: commit, ts_revoke: revoke }))
