// Harness for scripts/search_check.py: runs the real TypeScript
// searchEncryptedPosts over the fixture the Python side sends on
// stdin and prints, per query, the ranked [cid, score] pairs as JSON
// on the last line, for comparison with the Python implementation.

import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const modulePath = process.argv[2]
const { searchEncryptedPosts } = await import(pathToFileURL(modulePath).href)

const fixture = JSON.parse(readFileSync(0, 'utf8'))
const results = {}
for (const query of fixture.queries) {
  results[query] = searchEncryptedPosts(fixture.envelopes, query).map((r) => [
    r.post.cid,
    r.score,
  ])
}
console.log(JSON.stringify({ ok: true, results }))
