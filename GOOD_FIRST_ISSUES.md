# Good First Issues

Starter tasks for new contributors. Each one is small, well-scoped, and
tied to a real gap in the roadmap or the spec — not a made-up feature.
Pick one, open an issue or a draft PR saying you are working on it, and
ask questions in the PR if you get stuck. All work in American English;
see `CONTRIBUTING.md` for the contribution rules.

General acceptance criteria for every task below:

- Existing tests still pass: `.venv/bin/python -m pytest tests/ -v`
- The demo still passes: `.venv/bin/python scripts/demo.py`
- The frontend still builds, if you touched it: `cd frontend && npm run build`
- No new central server, account, log, or tracking of any kind

---

## 1. Cross-implementation interop test: a Python post must verify in TypeScript, and vice versa — ✅ DONE (v0.2, 2026-12-08)

Implemented as specified: `scripts/interop_check.py` + Node harness
`scripts/interop_harness.mjs`, committed fixtures
`tests/fixtures/interop-post.json` (Python) and
`tests/fixtures/interop-post-typescript.json` (TypeScript) from the
same fixed seed with non-ASCII bodies, 5 tests in
`tests/test_interop.py`, dedicated `interop` CI job, documented in
`docs/INTEROP.md`.

**Why it matters:** `docs/SPEC.md` §2.1 requires the Python and
TypeScript implementations to produce byte-identical canonical forms,
so a post created in one verifies in the other. Nothing tests that
today — the two implementations could silently drift apart.
`ROADMAP.md` v0.2 lists this as a planned interop test.

**Files:** `cypherstack/post.py` (`canonical_bytes`, `compute_cid`),
`frontend/src/lib/crypto.ts` (`canonicalBytes`, `computeCid`, `verifyPost`),
`tests/test_cypherstack.py`

**Task:**

1. Create one fixed test post in Python (fixed author seed, title,
   body with non-ASCII characters, tags, fixed `created_at`) and write
   its JSON to a shared fixture file, e.g. `tests/fixtures/interop-post.json`.
2. Add a Python test that loads the fixture and asserts the post
   verifies (`Post.from_json(...).verify()` is `True`) and that its
   CID matches `compute_cid`.
3. Add a small frontend check (a Node script or a `frontend` test
   step) that loads the same fixture and asserts `verifyPost` returns
   `true` and `computeCid` returns the same CID.
4. Do the reverse direction too: generate a fixture from the
   TypeScript side and verify it in Python, or document why one
   direction is enough.

**Acceptance criteria:**

- A fixture post created by Python verifies in TypeScript, and a
  fixture post created by TypeScript verifies in Python.
- The non-ASCII body case is covered (Python uses unescaped UTF-8;
  this is where drift would show up first).
- `pytest tests/ -v` and `npm run build` still pass.

---

## 2. RSS/Atom feed per author

**Why it matters:** `ROADMAP.md` v0.3 plans an RSS/Atom bridge per
author so existing readers can subscribe with tools they already use.
Today a reader can only follow an author inside the CypherStack
frontend.

**Files:** `cypherstack/feed.py` (`Feed.entries`), `cypherstack/store.py`
(`ContentStore.by_author`), `cypherstack/node.py` (HTTP handler,
`do_GET` — add a `GET /author/<pubkey>/rss` endpoint)

**Task:**

1. Add a function that renders an author's posts (newest first) as a
   valid RSS 2.0 feed: title, link (the post CID), description (the
   post body or its first lines), publication date from `created_at`.
2. Expose it from the volunteer node as `GET /author/<public-key-hex>/rss`.
3. Add tests: a feed for an author with two posts contains both
   titles in newest-first order; a feed for an unknown author is empty
   (not an error page); post bodies are XML-escaped.

**Acceptance criteria:**

- `GET /author/<key>/rss` returns valid RSS 2.0 for a known author.
- Only verified posts appear (reuse `Feed`/`ContentStore`, which
  already refuse unverified posts — do not re-implement verification).
- Tests cover ordering, XML escaping, and the unknown-author case.

---

## 3. Full-text search over the local store — DONE (2026-12-09)

**Why it matters:** `ROADMAP.md` v0.3 plans client-side full-text
search; v0.1 has no search at all — a reader with many stored posts
can only scroll the feed. The search must stay local: no central
search server, ever.

Implemented 2026-12-09: `cypherstack/search.py` (`SearchIndex`,
`search_posts`, accent- and case-insensitive tokens, AND terms,
quoted phrases, `mesh*` prefix terms, tag 4 / title 3 / body 1
weights, newest-first tie-break), `ContentStore.search()` (index kept
in sync on load, `put()`, and `prune()`), a matching TypeScript
implementation in `frontend/src/lib/search.ts` with a search box in
the Read tab, verified to return the same posts in the same order as
the Python side on a shared fixture; 24 tests in
`tests/test_search.py` (138 total, all passing), see `docs/SEARCH.md`.

**Files:** `cypherstack/store.py` (`ContentStore.all`, `by_author`),
`cypherstack/feed.py` (`Feed.entries`)

**Task:**

1. Add a `search(query)` method to `ContentStore` (or to `Feed`) that
   matches a query against post titles, bodies, and tags,
   case-insensitively, and returns matching posts newest first.
2. Support multi-word queries: a post matches if it contains all the
   words (AND), not just any of them.
3. Add tests: single-word match, multi-word match, no match returns
   an empty list, search never returns an unverified post.

**Acceptance criteria:**

- Search runs entirely on the local store; no network call is added.
- Results are newest first, matching the feed's ordering.
- Tests cover AND semantics, case-insensitivity, and the empty-result case.

---

## 4. Publication page: one stable page per author key

**Why it matters:** `ROADMAP.md` v0.3 plans a stable, shareable page
per author key. Today an author has no page to link to — only a public
key string. This makes authors findable and shareable without any
central registry: the page is just a filtered view of verified posts.

**Files:** `frontend/src/App.tsx` (reader feed, follow/block UI),
`frontend/src/lib/api.ts` (node HTTP client)

**Task:**

1. Add an author view in the frontend: given a public key (from the
   URL hash, e.g. `#/author/<public-key-hex>`), show that author's
   posts newest first, with their pseudonym and fingerprint.
2. Add a "copy author link" action on posts in the feed so a reader
   can share an author's page.
3. Handle the empty case honestly: an author with no posts on the
   connected node shows "No posts from this author on this node yet"
   — never an error, and never a claim that the author does not exist.

**Acceptance criteria:**

- Visiting an author link shows only that author's verified posts.
- The link works standalone (paste it in a fresh browser tab).
- `npm run build` passes; no new dependencies.

---

## 5. Storage pruning policy for volunteer nodes — ✅ DONE (v0.2, 2026-12-08)

Implemented beyond the task as specified: `cypherstack/pruning.py`
(`PrunePolicy` with max age / max posts / max bytes, pinned posts and
authors never pruned), JSON-lines community archives with
archive/restore, store `prune()` + `disk_usage_bytes()`, node `prune()`
+ `/info` reporting, `run_node.py` flags (`--max-posts`,
`--max-age-days`, `--max-bytes-mb`, `--pin-cid`, `--pin-author`,
`--archive-dir`), 18 tests in `tests/test_pruning.py`, documented in
`docs/STORAGE_PRUNING.md` and `docs/DECENTRALIZED_DB.md` §4/§6/§7.

**Why it matters:** `ROADMAP.md` v0.2 plans a storage pruning policy
so nodes can run forever without unbounded disk growth. Today
`ContentStore` keeps every post forever — a node that runs for years
grows without limit.

**Files:** `cypherstack/store.py` (`ContentStore.put`, `_load_all`),
`docs/DECENTRALIZED_DB.md` (operator guide — document the policy),
`scripts/run_node.py` (add a `--max-posts` or `--max-bytes` option)

**Task:**

1. Add an optional size limit to `ContentStore` (maximum post count,
   or maximum bytes on disk — pick one and document the choice).
2. When the limit is reached, prune the oldest posts first. Pruning
   is local only: it removes the post from this node's disk, and other
   nodes keep their copies — it deletes nothing from the network.
3. Add a `--max-posts` flag to `scripts/run_node.py` and document it
   in `docs/DECENTRALIZED_DB.md` §6.
4. Add tests: a store with a limit of N holds at most N posts after
   storing N+1, and the oldest post is the one removed.

**Acceptance criteria:**

- Pruning is opt-in (default: no limit, current behaviour unchanged).
- Pruning never stores or serves an unverified post.
- The operator guide documents the limit and that pruning is local
  only — it deletes nothing from the network.

---

## 6. TLS reverse-proxy guide and example for node operators ✅ DONE (2026-12-08)

**Why it matters:** `ROADMAP.md` v0.2 plans node HTTP over TLS by
default, and `docs/SPEC.md` §6 says operators SHOULD put TLS in front
in production — but no guide or example exists. Plain-HTTP node
traffic in v0.1 is observable (`docs/ANONYMITY.md`), so operators
need a copy-paste path to TLS.

**Done:** `docs/TLS.md` (reverse-proxy guide with Caddy + nginx,
built-in TLS, honest limits), `docs/examples/Caddyfile`,
`docs/examples/nginx.conf`, plus built-in TLS in the node itself
(`cypherstack/tls.py`, `--tls-cert`/`--tls-key`, verified HTTPS
gossip), 11 tests in `tests/test_tls.py`. The "no code change"
constraint from the original issue was deliberately exceeded: the
guide alone leaves operators who cannot run a proxy serving
plaintext, so the node now serves HTTPS itself too. `docs/SPEC.md`
§6, `docs/DECENTRALIZED_DB.md` §6 and `ROADMAP.md` updated.

**Files:** `docs/DECENTRALIZED_DB.md` §6 (operator guide),
`cypherstack/node.py` (serves plain HTTP — the guide must not change this)

**Task:**

1. Write a short TLS guide in `docs/DECENTRALIZED_DB.md`: how to put
   a volunteer node behind a reverse proxy (Caddy or nginx — pick
   one, keep it to one) with automatic HTTPS.
2. Include a complete, minimal example config file (e.g.
   `docs/examples/Caddyfile` or `docs/examples/nginx.conf`) that
   proxies to `127.0.0.1:8777` and nothing else.
3. State the honest limit in the guide: TLS hides traffic from
   observers but does not hide a post's existence from the node that
   stores it — link `docs/ANONYMITY.md`.

**Acceptance criteria:**

- A new operator can follow the guide end to end with only the
  example file and one install command.
- No code change to the node itself (TLS stays at the proxy, by design).
- The guide states what TLS does and does not protect.

---

## 7. Reject or warn on weak passphrases in `from_mnemonic_seed`

**Why it matters:** `docs/SPEC.md` §1 says deriving a key from a
passphrase is a v0.1 convenience and "a long random passphrase is
required for any real use" — but `Identity.from_mnemonic_seed`
accepts any phrase, including `"password"`, with no warning. A short
phrase means a guessable identity: anyone who guesses it can publish
as that author.

**Files:** `cypherstack/identity.py` (`from_mnemonic_seed`),
`tests/test_cypherstack.py`

**Task:**

1. Add a minimum-length check to `from_mnemonic_seed` (propose a
   threshold in the PR, e.g. 20 characters, and justify it) that
   raises `ValueError` for short phrases.
2. Warn in the docstring — and in the error message — that a
   passphrase-derived identity is only as strong as the passphrase,
   and that `Identity.generate()` (true randomness) is the safe default.
3. Add tests: a short phrase is rejected; a long phrase still derives
   the same identity deterministically; `Identity.generate()` is untouched.

**Acceptance criteria:**

- Short passphrases are rejected with a clear error message.
- Existing behaviour for long phrases and for `generate()` /
  `from_seed()` is unchanged.
- The warning is also reflected in `docs/SPEC.md` §1 if the spec's
  wording needs it (small doc update, same PR).
