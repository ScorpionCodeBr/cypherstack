"""Adversarial work-archive tests (export / import).

The archive is the author's backup of their signed texts, and it
had no tests at all. Attacking the real module showed signatures
doing their job (tampering, transplanted signatures, author
swaps, extra fields and ``__proto__`` entries all refused, no
prototype pollution), but three real failures around them:

- import sliced the raw entry list at the entry cap *before*
  verifying, so 5,000 junk values or duplicates in front of the
  genuine texts refused the genuine texts too;
- a corrupt shape (``posts`` not a list) read as "zero texts,
  nothing refused", a duplicate of an accepted text was counted
  as a failed signature, and the byte limit lived only in the
  file picker, not in the module that owns it;
- export was unbounded while import is capped, so a large body
  of work exported into a file its own program refused or
  truncated — a backup whose loss is discovered at restore time.
  Duplicates inflated it further.

These tests compile the real TypeScript module
(``frontend/src/lib/archive.ts``) with the project's own ``tsc``
and run the attacks against it in Node — the same pattern as
``scripts/draft_check.py``.

Run with:  .venv/bin/python -m pytest tests/test_archive_adversarial.py -v
"""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "frontend"

HARNESS = r"""
import { pathToFileURL } from 'node:url'
const dir = process.argv[2]
const A = await import(pathToFileURL(dir + '/archive.js').href)
const C = await import(pathToFileURL(dir + '/crypto.js').href)
const E = await import(pathToFileURL(dir + '/encrypted.js').href)

let assertions = 0
const failures = []
function check(name, condition) {
  assertions += 1
  console.log(`${condition ? '[ok]' : '[FAIL]'} ${name}`)
  if (!condition) failures.push(name)
}

const now = Math.floor(Date.now() / 1000)
const me = C.identityFromSecretHex('11'.repeat(32))
const other = C.identityFromSecretHex('22'.repeat(32))
const genuine = await C.createPost(me, 'Genuine', 'real body', [], now - 10000)
const strangers = await C.createPost(other, 'Stranger', 'x', [], now - 100)
const locked = (await E.createEncryptedPost(me, 'Locked', 'secret', [], undefined, now - 9000)).post
const arc = (posts, enc = []) => JSON.stringify({
  format: 'cypherstack-obra', version: 1, exported_at: 'x',
  author: me.publicKeyHex, pseudonym: me.pseudonym,
  posts, encrypted_posts: enc,
})
const throws = async (text) => {
  try { await A.parseArchive(text); return false } catch { return true }
}

// Signatures are the only authority: every forgery refused.
{
  const good = await A.parseArchive(arc([genuine], [locked]))
  check('genuine open and locked texts import',
    good.posts.length === 1 && good.encryptedPosts.length === 1 && good.refused === 0)
  for (const [name, entry] of [
    ['tampered body', { ...genuine, body: 'forged' }],
    ['zeroed signature', { ...genuine, signature: '00'.repeat(64) }],
    ['transplanted signature', { ...genuine, signature: strangers.signature }],
    ['author swap', { ...genuine, author: other.publicKeyHex }],
    ['extra field', { ...genuine, admin: true }],
  ]) {
    const r = await A.parseArchive(arc([entry]))
    check(`${name} refused`, r.posts.length === 0 && r.refused === 1)
  }
  const proto = await A.parseArchive(
    '{"format":"cypherstack-obra","version":1,"__proto__":{"polluted":1},' +
    '"posts":[' + JSON.stringify(genuine).slice(0, -1) +
    ',"__proto__":{"polluted":1}}],"encrypted_posts":[]}')
  check('__proto__ entry refused, prototype clean',
    proto.posts.length === 0 && {}.polluted === undefined)
  const forgedFirst = await A.parseArchive(arc([{ ...genuine, body: 'forged' }, genuine]))
  check('forged copy first does not displace the genuine text',
    forgedFirst.posts.length === 1 && forgedFirst.posts[0].body === 'real body')
}

// Regression: junk and duplicates must not spend the entry budget.
{
  const junk = await A.parseArchive(arc([...Array(5000).fill(0), genuine]))
  check('genuine text survives 5000 junk entries in front of it',
    junk.posts.length === 1 && junk.posts[0].cid === genuine.cid && junk.refused === 5000)
  const dups = await A.parseArchive(
    arc([strangers, ...Array(5000).fill(strangers), genuine]))
  check('genuine text survives 5000 duplicates in front of it',
    dups.posts.length === 2 && dups.posts.some((p) => p.cid === genuine.cid))
  check('a duplicate is not counted as a failed signature', dups.refused === 0)
}

// Regression: corrupt shapes and oversized files fail out loud.
{
  check('posts that is not a list is not an archive', await throws(JSON.stringify({
    format: 'cypherstack-obra', version: 1, posts: { 0: genuine }, encrypted_posts: [],
  })))
  check('a missing entry list is not an archive', await throws(JSON.stringify({
    format: 'cypherstack-obra', version: 1, posts: [genuine],
  })))
  check('the module itself enforces the byte limit',
    await throws(arc([genuine]) + ' '.repeat(A.MAX_ARCHIVE_BYTES)))
  check('deep nesting does not crash the import',
    (await A.parseArchive('{"format":"cypherstack-obra","version":1,"x":' +
      '['.repeat(50000) + ']'.repeat(50000) +
      ',"posts":[],"encrypted_posts":[]}')).posts.length === 0)
}

// Export: own texts only, once each, no key material.
{
  const built = A.buildArchive(me, [genuine, genuine, strangers], [locked, locked])
  check('export keeps own texts once each',
    built.posts.length === 1 && built.encrypted_posts.length === 1)
  check('export carries no secret key',
    !A.serializeArchive(built).includes(me.secretKeyHex.slice(0, 64)))
}

// Regression: a body of work too large for one file exports as
// parts import will accept. Synthetic entries: packing is about
// bytes and counts, and signing 140 maximal posts proves nothing
// the round-trip below does not.
{
  const fake = (i, body) => ({
    version: 1, author: me.publicKeyHex, title: 'T' + i, body, tags: [],
    created_at: now - i, cid: 'cs1-' + i.toString(16).padStart(64, '0'),
    signature: '00'.repeat(64),
  })
  const big = Array.from({ length: 140 }, (_, i) => fake(i, 'x'.repeat(250000) + i))
  check('the undivided export really is over the import limit',
    new TextEncoder().encode(A.serializeArchive(A.buildArchive(me, big, []))).length
      > A.MAX_ARCHIVE_BYTES)
  const parts = A.buildArchiveParts(me, big, [])
  check('large work splits into more than one part', parts.length > 1)
  check('every part is inside the byte limit', parts.every((p) =>
    new TextEncoder().encode(A.serializeArchive(p)).length <= A.MAX_ARCHIVE_BYTES))
  const cids = parts.flatMap((p) => p.posts.map((x) => x.cid))
  check('parts hold every text once, in order',
    JSON.stringify(cids) === JSON.stringify(big.map((x) => x.cid)))
  const many = Array.from({ length: A.MAX_ARCHIVE_ENTRIES + 1 }, (_, i) => fake(i, 'b'))
  const manyParts = A.buildArchiveParts(me, many, [])
  check('the entry cap alone also splits, losing nothing',
    manyParts.length === 2 &&
    manyParts.every((p) => p.posts.length <= A.MAX_ARCHIVE_ENTRIES) &&
    manyParts.reduce((n, p) => n + p.posts.length, 0) === many.length)
  check('ordinary work stays one part',
    A.buildArchiveParts(me, [genuine], [locked]).length === 1)
  const [part] = A.buildArchiveParts(me, [genuine], [locked])
  const back = await A.parseArchive(A.serializeArchive(part))
  check('a part round-trips through import',
    back.posts.length === 1 && back.encryptedPosts.length === 1 && back.refused === 0)
}

console.log(JSON.stringify({ ok: failures.length === 0, assertions, failures }))
process.exit(failures.length === 0 ? 0 : 1)
"""


def test_archive_adversarial():
    if shutil.which("node") is None:
        pytest.skip("node is not on PATH")
    tsc = FRONTEND / "node_modules" / ".bin" / "tsc"
    if not tsc.exists():
        pytest.skip("frontend dependencies not installed (run `npm ci` in frontend/)")
    tmpdir = Path(tempfile.mkdtemp(prefix="cypherstack-archive-", dir=FRONTEND))
    try:
        compile_result = subprocess.run(
            [
                str(tsc), "--ignoreConfig", "src/lib/archive.ts",
                "--outDir", str(tmpdir), "--module", "esnext",
                "--target", "es2022", "--moduleResolution", "bundler",
                "--lib", "es2022,dom", "--skipLibCheck",
            ],
            cwd=FRONTEND, capture_output=True, text=True,
        )
        assert compile_result.returncode == 0, (
            compile_result.stdout + compile_result.stderr)
        harness = tmpdir / "archive_adversarial_harness.mjs"
        harness.write_text(HARNESS, encoding="utf-8")
        result = subprocess.run(
            ["node", str(harness), str(tmpdir)],
            capture_output=True, text=True,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        summary = json.loads(result.stdout.strip().splitlines()[-1])
        assert summary["ok"] is True, result.stdout
        assert summary["assertions"] == 24, result.stdout
        assert "[ok] genuine text survives 5000 junk entries" in result.stdout
        assert "[ok] every part is inside the byte limit" in result.stdout
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
