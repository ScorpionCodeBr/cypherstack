/**
 * Node side of the retract check.
 *
 * Run by scripts/retract_check.py (do not run by hand unless you
 * have already compiled frontend/src/lib/retract.ts next to this
 * file):
 *
 *   node retract_harness.mjs <compiled-retract.js> <fixture.json>
 *
 * The fixture is written by the Python side: statements created by
 * cypherstack/retract.py for a fixed identity. This harness
 * exercises the real TypeScript retract module against them: the
 * content ID and signature it creates must match Python exactly
 * (same canonical form, same key, same bytes), Python's tombstone
 * must verify here, tampered/forged/malformed statements must be
 * rejected, and only the post's own author key may retract it — a
 * stranger's tombstone verifies as a signature and still hides
 * nothing. The statement this side creates is printed in the JSON
 * summary so the Python side can verify it in return. Prints one
 * JSON summary line to stdout and exits non-zero on any failure.
 */

import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import nacl from 'tweetnacl'

const [retractPath, fixturePath] = process.argv.slice(2)
if (!retractPath || !fixturePath) {
  console.error('usage: node retract_harness.mjs <retract.js> <fixture.json>')
  process.exit(2)
}

const fixture = JSON.parse(readFileSync(fixturePath, 'utf8'))
const retract = await import(pathToFileURL(retractPath).href)
const { fromHex, identityFromSecretKey } = await import(
  new URL('./crypto.js', pathToFileURL(retractPath).href).href
)
const {
  createRetractStatement,
  isValidPostCid,
  statementRetractsPost,
  verifyRetractStatement,
} = retract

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

// The same fixed identity and timestamp as the Python fixture — so
// Python and TypeScript must agree exactly. The seed is the 32-byte
// value Python's Identity.from_seed uses; tweetnacl's fromSeed
// derives the same Ed25519 keypair from it.
const FIXED_SEED_HEX = '11'.repeat(32)
const FIXED_CREATED_AT = 1700000000

const identity = identityFromSecretKey(
  nacl.sign.keyPair.fromSeed(fromHex(FIXED_SEED_HEX)).secretKey,
)
check(identity.publicKeyHex === fixture.author, 'fixed identity matches Python')

// Creation must be byte-identical to Python: same RID, same signature.
const statement = await createRetractStatement(
  identity,
  fixture.post.cid,
  FIXED_CREATED_AT,
)
check(statement.rid === fixture.statement.rid, 'retract content ID matches Python')
check(
  statement.signature === fixture.statement.signature,
  'retract signature matches Python',
)
check(deepEqual(statement, fixture.statement), 'retract statement identical to Python')

// Python's tombstone verifies here, JSON round-trip included.
check(await verifyRetractStatement(fixture.statement), 'Python tombstone verifies')
check(
  await verifyRetractStatement(JSON.parse(JSON.stringify(fixture.statement))),
  'JSON round-trip still verifies',
)
check(await verifyRetractStatement(statement), 'created tombstone verifies')

// The reader-side rule: the author's tombstone retracts the post; a
// stranger's tombstone for the same CID is a valid signature that
// retracts nothing.
check(
  await statementRetractsPost(fixture.statement, fixture.post),
  "author's tombstone retracts the post",
)
check(
  await verifyRetractStatement(fixture.stranger_statement),
  "stranger's tombstone signature verifies",
)
check(
  !(await statementRetractsPost(fixture.stranger_statement, fixture.post)),
  "stranger's tombstone retracts nothing",
)
check(
  !(await statementRetractsPost(fixture.statement, {
    cid: fixture.post.cid,
    author: fixture.stranger,
  })),
  'tombstone does not retract another author\'s post',
)

// Tampering and forgery must break verification.
const tamperedCid = { ...fixture.statement, cid: `cs1-${'b'.repeat(64)}` }
const forgedSignature = { ...fixture.statement, signature: '00'.repeat(64) }
const wrongAuthor = { ...fixture.statement, author: fixture.stranger }
const extraField = { ...fixture.statement, note: 'trust me' }
const missingField = { ...fixture.statement }
delete missingField.created_at
const encryptedCid = { ...fixture.statement, cid: `cs1-enc-${'a'.repeat(64)}` }
const uppercaseCid = { ...fixture.statement, cid: fixture.post.cid.toUpperCase() }
const farFuture = { ...fixture.statement, created_at: 4102444800 } // 2100-01-01
const wrongVersion = { ...fixture.statement, version: 2 }
const wrongRid = { ...fixture.statement, rid: `cs1-ret-${'c'.repeat(64)}` }
check(!(await verifyRetractStatement(tamperedCid)), 'tampered CID rejected')
check(!(await verifyRetractStatement(forgedSignature)), 'forged signature rejected')
check(!(await verifyRetractStatement(wrongAuthor)), 'wrong author rejected')
check(!(await verifyRetractStatement(extraField)), 'extra field rejected')
check(!(await verifyRetractStatement(missingField)), 'missing field rejected')
check(!(await verifyRetractStatement(encryptedCid)), 'encrypted CID rejected')
check(!(await verifyRetractStatement(uppercaseCid)), 'non-canonical CID rejected')
check(!(await verifyRetractStatement(farFuture)), 'far-future statement rejected')
check(!(await verifyRetractStatement(wrongVersion)), 'wrong version rejected')
check(!(await verifyRetractStatement(wrongRid)), 'wrong RID rejected')
check(!(await verifyRetractStatement(null)), 'null statement rejected')

// A tombstone names a plain post CID only.
check(isValidPostCid(fixture.post.cid), 'plain post CID accepted')
check(!isValidPostCid(`cs1-enc-${'a'.repeat(64)}`), 'encrypted CID is not a post CID')
check(!isValidPostCid(fixture.statement.rid), 'statement ID is not a post CID')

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
  () => createRetractStatement(identity, 'not-a-cid', FIXED_CREATED_AT),
  'create rejects a malformed CID',
)
await checkThrows(
  () => createRetractStatement(identity, `cs1-enc-${'a'.repeat(64)}`, FIXED_CREATED_AT),
  'create rejects an encrypted CID',
)
await checkThrows(
  () => createRetractStatement(identity, fixture.post.cid, 4102444800),
  'create rejects a far-future timestamp',
)

console.log(JSON.stringify({ ok: true, ts_statement: statement }))
