# Publication pages and the RSS/Atom bridge (v0.3)

A publication in CypherStack is the set of posts by one author public
key. There is no publication object to register and no profile to
fill in — publishing *is* the publication (see `SPEC.md` §2). This
page explains how that set becomes something the existing web can
already read: a stable HTML page and a standard feed per author.

## The three URLs

For an author key `<hex>` (64 hex characters) on a node at
`<base>` (e.g. `http://127.0.0.1:8777`):

| URL | What it is |
| --- | --- |
| `<base>/author/<hex>` | Publication page (HTML): the author's pseudonym, public key, and every verified post, newest first |
| `<base>/author/<hex>/feed.xml` | RSS 2.0 feed for the publication |
| `<base>/author/<hex>/atom.xml` | Atom 1.0 feed for the publication |

Each post also has its own stable page: `<base>/page/<cid>`, where
`<cid>` is the post's content ID. The publication page and both feeds
link to it, so a reader who follows a link lands on a page any node
can serve — the address is the hash of the content, not a database
row on one server.

## Why feeds

A feed reader is the oldest decentralised subscription tool on the
web, and it already exists on every platform. Subscribing to a
CypherStack author means adding a URL to a reader the subscriber
already trusts — no account, no email, no app that reports back.
Unsubscribing is deleting a URL. No server is ever told who reads
what, because the feed is a static document served by a volunteer
node that logs nothing.

## What a feed contains

- **Newest first, capped at 50 items.** A publication with more posts
  still works; the node API (`GET /posts`) lists everything.
- **Item links point at the stable post pages** (`/page/<cid>`), not
  at JSON endpoints.
- **GUIDs are the post CIDs** (`isPermaLink="false"` in RSS). A CID
  never changes, so a re-published post keeps the same GUID and a
  reader never sees it twice.
- **Dates:** RSS uses RFC 2822 (`pubDate`); Atom uses RFC 3339
  (`updated`). Both are UTC.
- **Atom entry IDs** are the post-page URLs; the feed ID is the
  publication-page URL.

## Edge cases, decided

- **Well-formed key, no posts yet:** the publication page is a 404
  (there is nothing to show), but both feeds are valid and empty — a
  reader can subscribe *before* the first post exists.
- **Malformed key** (not 64 hex characters): 404 everywhere.
- **Unknown post CID:** `/page/<cid>` is a 404.
- **A post this node never fetched** does not appear on any page or
  in any feed served by this node. Pages and feeds are built from the
  node's own store only — same rule as search (see `SEARCH.md`).

## Safety

- **Only verified posts are rendered.** The store only holds posts
  that verify (signature + CID), and the renderers filter again, so
  a forged post can never appear on a page or in a feed.
- **Everything author-controlled is escaped.** Titles and bodies are
  untrusted input; the HTML pages render the body as escaped text
  with paragraph breaks preserved — no Markdown parser runs on it,
  and no author HTML ever reaches a reader's browser. The XML feeds
  escape the same way, and both are checked to parse in the tests.
- **No tracking.** The pages carry no JavaScript, no external
  resources, and no analytics. A feed URL contains only the author's
  public key, which is public by design.

## Implementation

- `cypherstack/publication.py` — `render_publication_page()`,
  `render_post_page()`, `render_rss()`, `render_atom()`, plus the
  URL helpers (`publication_url()`, `rss_url()`, `atom_url()`,
  `post_page_url()`) and `is_author_hex()`.
- `cypherstack/node.py` — the `VolunteerNode` HTTP handler serves
  the four routes; `/info` reports `"publications": true`.
- `tests/test_publication.py` — 22 tests: well-formed RSS/Atom
  (parsed with `xml.etree`), newest-first ordering, escaping of
  hostile titles and bodies, the 50-item cap, exclusion of
  unverified posts, and the live-node endpoints including the
  404/empty-feed edge cases above.

## Try it

```bash
.venv/bin/python scripts/demo.py   # publishes demo posts to a node
# then open http://127.0.0.1:8777/author/<author-hex>
# or subscribe to http://127.0.0.1:8777/author/<author-hex>/feed.xml
```

## What is still missing

- The React frontend has no publication-page view yet: a reader who
  clicks an author in the app still sees the post in the feed, not a
  dedicated author page with a subscribe link. That is the next
  frontend piece for v0.3.
- No pagination beyond the 50-item cap: very long publications show
  only their 50 newest posts per page/feed.
- No per-post comments or replies — that is out of scope for v0.3
  (see `ROADMAP.md`).
