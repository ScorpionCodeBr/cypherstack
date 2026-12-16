/**
 * Node side of the publish-confirmation check.
 *
 * Run by scripts/publish_check.py (do not run by hand unless you
 * have already compiled frontend/src/lib/api.ts next to this file):
 *
 *   node publish_harness.mjs <compiled-api.js> <fixture.json>
 *
 * It exercises the real TypeScript NodeClient publish paths
 * (publish, publishEncrypted, publishTips) against a fake fetch:
 * the read-back is the whole verdict for every kind, whatever the
 * POST answered. A POST whose answer was lost (fetch throws) or
 * refused (non-200) still confirms when the node serves the exact
 * signed document back — a tip-profile retraction that landed
 * must not be reported as failed — while a lying node answering
 * 200 but serving nothing, a tampered document, or an echo with
 * the same CID/signature over altered content confirms nothing,
 * and a superseded tip profile confirms nothing. The fixture
 * documents are real signed documents made by the Python library.
 * Prints one JSON summary line to stdout and exits non-zero on
 * any failure.
 */

import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const [apiPath, fixturePath] = process.argv.slice(2)
if (!apiPath || !fixturePath) {
  console.error('usage: node publish_harness.mjs <api.js> <fixture.json>')
  process.exit(2)
}

const { NodeClient } = await import(pathToFileURL(apiPath).href)
const fixture = JSON.parse(readFileSync(fixturePath, 'utf8'))
const { post, envelope, profile, retraction } = fixture

let assertions = 0
function fail(message) {
  console.log(JSON.stringify({ ok: false, error: message, assertions }))
  process.exit(1)
}
function check(condition, label) {
  assertions += 1
  if (!condition) fail(label)
  console.log(`  [ok] ${label}`)
}

/** Install a fake node: the POST answers `postStatus` (an int, or
 *  'lost' to throw like a dropped connection after the document
 *  landed) and the read-back GET serves `served` (a document, or
 *  null for a 404). */
function fakeNode(postStatus, served) {
  globalThis.fetch = async (url, options = {}) => {
    const method = options.method ?? 'GET'
    if (method === 'POST') {
      if (postStatus === 'lost') throw new TypeError('fetch failed')
      return new Response(
        JSON.stringify(
          postStatus === 200
            ? { stored: true }
            : { error: 'refused by this node' },
        ),
        { status: postStatus, headers: { 'Content-Type': 'application/json' } },
      )
    }
    if (served === null) {
      return new Response(JSON.stringify({ error: 'not held' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      })
    }
    return new Response(JSON.stringify(served), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })
  }
  return new NodeClient('http://node.invalid')
}

const tamperedPost = { ...post, signature: '00'.repeat(64) }
const echoPost = { ...post, body: 'altered body under the same CID' }
const tamperedEnvelope = { ...envelope, signature: '00'.repeat(64) }
const echoEnvelope = { ...envelope, title: 'altered title, same CID' }
const tamperedRetraction = { ...retraction, signature: '00'.repeat(64) }

// Plain posts: refused and lost answers confirm when the exact
// post is served back; nothing, a tampered signature, or an echo
// over altered content confirms nothing.
let result = await fakeNode(400, post).publish(post)
check(result.confirmed && result.status === 400 && !result.error,
  'post: refused POST + exact read-back confirms')
result = await fakeNode('lost', post).publish(post)
check(result.confirmed && result.status === null,
  'post: lost POST answer + exact read-back confirms')
result = await fakeNode(200, post).publish(post)
check(result.confirmed && result.status === 200,
  'post: stored POST + exact read-back confirms')
result = await fakeNode(200, null).publish(post)
check(!result.confirmed && result.status === 200,
  'post: lying node (200, holds nothing) confirms nothing')
result = await fakeNode(200, tamperedPost).publish(post)
check(!result.confirmed, 'post: tampered signature served back confirms nothing')
result = await fakeNode(200, echoPost).publish(post)
check(!result.confirmed, 'post: echo over altered body confirms nothing')
result = await fakeNode(400, null).publish(post)
check(!result.confirmed && result.status === 400
  && result.error === 'refused by this node',
  'post: refused POST holding nothing keeps status and error')
result = await fakeNode('lost', null).publish(post)
check(!result.confirmed && result.status === null,
  'post: lost POST answer holding nothing confirms nothing')

// Encrypted envelopes: same verdict, so a landed envelope does
// not send the author back to republish into a fresh key.
result = await fakeNode(400, envelope).publishEncrypted(envelope)
check(result.confirmed && result.status === 400 && !result.error,
  'envelope: refused POST + exact read-back confirms')
result = await fakeNode('lost', envelope).publishEncrypted(envelope)
check(result.confirmed && result.status === null,
  'envelope: lost POST answer + exact read-back confirms')
result = await fakeNode(200, null).publishEncrypted(envelope)
check(!result.confirmed && result.status === 200,
  'envelope: lying node (200, holds nothing) confirms nothing')
result = await fakeNode(200, tamperedEnvelope).publishEncrypted(envelope)
check(!result.confirmed, 'envelope: tampered signature served back confirms nothing')
result = await fakeNode(200, echoEnvelope).publishEncrypted(envelope)
check(!result.confirmed, 'envelope: echo over altered title confirms nothing')
result = await fakeNode(400, null).publishEncrypted(envelope)
check(!result.confirmed && result.status === 400
  && result.error === 'refused by this node',
  'envelope: refused POST holding nothing keeps status and error')

// Tip profiles: publishTips returns the exact verified profile
// served back, or null. A retraction that landed before its
// answer was lost confirms; a superseded profile never does.
let held = await fakeNode(400, retraction).publishTips(retraction)
check(held !== null && held.tid === retraction.tid,
  'tips: refused POST + exact retraction read-back confirms')
held = await fakeNode('lost', retraction).publishTips(retraction)
check(held !== null && held.tid === retraction.tid,
  'tips: lost POST answer + exact retraction read-back confirms')
held = await fakeNode(200, profile).publishTips(profile)
check(held !== null && held.tid === profile.tid,
  'tips: stored POST + exact read-back confirms')
held = await fakeNode(200, retraction).publishTips(profile)
check(held === null, 'tips: superseded profile confirms nothing (200)')
held = await fakeNode(400, retraction).publishTips(profile)
check(held === null, 'tips: superseded profile confirms nothing (400)')
held = await fakeNode('lost', retraction).publishTips(profile)
check(held === null, 'tips: superseded profile confirms nothing (lost)')
held = await fakeNode(200, null).publishTips(retraction)
check(held === null, 'tips: lying node (200, holds nothing) confirms nothing')
held = await fakeNode(200, tamperedRetraction).publishTips(retraction)
check(held === null, 'tips: tampered profile served back confirms nothing')
held = await fakeNode(400, null).publishTips(retraction)
check(held === null, 'tips: refused POST holding nothing confirms nothing')

console.log(JSON.stringify({ ok: true, assertions }))
