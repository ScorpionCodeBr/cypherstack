// Harness for scripts/search_check.py: runs the real TypeScript
// searchEncryptedPosts over the fixture the Python side sends on
// stdin and prints, per query, the ranked [cid, score] pairs as JSON
// on the last line, for comparison with the Python implementation.
// Each query runs twice: without a first-seen record (ties break on
// the author-asserted claim) and with the fixture's record (ties
// break by effective time, so the future-dated envelope loses).

import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const modulePath = process.argv[2]
const { searchEncryptedPosts } = await import(pathToFileURL(modulePath).href)

const fixture = JSON.parse(readFileSync(0, 'utf8'))
const run = (firstSeen) => {
  const out = {}
  for (const query of fixture.queries) {
    out[query] = searchEncryptedPosts(
      fixture.envelopes,
      query,
      undefined,
      firstSeen,
    ).map((r) => [r.post.cid, r.score])
  }
  return out
}
const results = run(undefined)
const resultsWithFirstSeen = run(fixture.first_seen)
console.log(
  JSON.stringify({ ok: true, results, results_with_first_seen: resultsWithFirstSeen }),
)
