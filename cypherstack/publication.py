"""Publication pages and the RSS/Atom bridge (v0.3).

A *publication* is the set of posts by one author public key — there is
no publication object to register (see ``docs/SPEC.md``): publishing
*is* the publication. This module turns that set into things the
outside world already knows how to read:

- a stable, shareable **publication page** per author key:
  ``GET /author/<pubkey-hex>`` — the author's pseudonym, their public
  key, and every verified post they published, newest first, each
  linking to its own stable page (``GET /page/<cid>``);
- an **RSS 2.0 feed** per author: ``GET /author/<hex>/feed.xml``;
- an **Atom 1.0 feed** per author: ``GET /author/<hex>/atom.xml``.

The publication page also carries a "Support this author" section
when the author published a signed tip profile (v0.4, see
``docs/TIPS.md``): their payment addresses, rendered as plain escaped
text — never links — with the warning to verify an address
out-of-band before sending anything.

That is the bridge to the existing web: any feed reader, podcast app,
or aggregator can subscribe to a CypherStack author without knowing
anything about Ed25519, CIDs, or gossip. The reader subscribes to a
*key*, not an account — unsubscribing is just deleting a URL, and no
server is ever told who reads what.

Safety rules, same as everywhere else in this codebase:

- Only verified posts are ever rendered. The store only holds verified
  posts, and the renderers take posts from the store, so a forged post
  can never appear on a page or in a feed.
- Titles and bodies are author-controlled text, so everything rendered
  into HTML or XML is escaped. Bodies are Markdown in the protocol,
  but the page renders them as plain escaped text — no Markdown parser
  runs on untrusted input, and no HTML from a post ever reaches a
  reader's browser.
- Nothing here tracks readers: the pages carry no JavaScript, no
  external resources, no analytics. A feed URL contains only the
  author's public key, which is public by design.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone
from email.utils import formatdate

from .post import Post, is_canonical_author, normalize_author_hex

#: Maximum posts rendered on one page or in one feed. A publication
#: with more posts still works — readers paginate by following the
#: newest first, and the node API (``/posts``) lists everything.
MAX_ITEMS = 50


# -- addressing ------------------------------------------------------------

def is_author_hex(value: str) -> bool:
    """True for an author key in canonical form (64 lowercase hex, F9).

    Uppercase/spaced spellings are reader input to normalise with
    ``normalize_author_hex`` first, not a second identity.
    """
    return is_canonical_author(value)


def author_pseudonym(author_pubkey_hex: str) -> str:
    """The short human-readable name for a key: ``anon-<first 12 hex>``."""
    author = normalize_author_hex(author_pubkey_hex) or author_pubkey_hex
    return f"anon-{author[:12]}"


def publication_url(base_url: str, author_pubkey_hex: str) -> str:
    return f"{base_url.rstrip('/')}/author/{author_pubkey_hex}"


def post_page_url(base_url: str, cid: str) -> str:
    return f"{base_url.rstrip('/')}/page/{cid}"


def rss_url(base_url: str, author_pubkey_hex: str) -> str:
    return f"{publication_url(base_url, author_pubkey_hex)}/feed.xml"


def atom_url(base_url: str, author_pubkey_hex: str) -> str:
    return f"{publication_url(base_url, author_pubkey_hex)}/atom.xml"


def tips_url(base_url: str, author_pubkey_hex: str) -> str:
    return f"{publication_url(base_url, author_pubkey_hex)}/tips"


def revocation_url(base_url: str, author_pubkey_hex: str) -> str:
    return f"{publication_url(base_url, author_pubkey_hex)}/revocation"


# -- dates -------------------------------------------------------------------

def _safe_datetime(timestamp: int) -> datetime | None:
    """The UTC datetime for a timestamp, or None when out of range.

    Defence in depth for F8: verification now refuses absurd
    timestamps, but a renderer must never crash a page or feed (and
    drop the reader's connection) over a date it cannot represent —
    a post stored before the bound existed, say.
    """
    try:
        return datetime.fromtimestamp(timestamp, tz=timezone.utc)
    except (OverflowError, OSError, ValueError, TypeError):
        return None


def _rfc2822(timestamp: int) -> str:
    """RSS pubDate: RFC 2822 in GMT. Out-of-range dates render as the
    epoch rather than raising — a feed must stay parseable."""
    moment = _safe_datetime(timestamp)
    return formatdate(int(moment.timestamp()) if moment else 0,
                      usegmt=True)


def _rfc3339(timestamp: int) -> str:
    """Atom timestamp: RFC 3339 in UTC, e.g. ``2026-12-09T12:00:00Z``."""
    moment = _safe_datetime(timestamp)
    if moment is None:
        return "1970-01-01T00:00:00Z"
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _human_date(timestamp: int) -> str:
    """A plain UTC date for the HTML pages, e.g. ``2026-12-09 12:00 UTC``."""
    moment = _safe_datetime(timestamp)
    if moment is None:
        return "date out of range"
    return moment.strftime("%Y-%m-%d %H:%M UTC")


# -- shared rendering helpers --------------------------------------------------

def _esc(text: str) -> str:
    """Escape text for HTML and XML (quotes included)."""
    return html.escape(text, quote=True)


def _markdown_as_safe_html(body: str) -> str:
    """Render Markdown body as safe HTML: escaped text, paragraphs kept.

    Deliberately *not* a Markdown renderer: a post body is untrusted
    author input, and the safest rendering is escaped text with its
    blank-line paragraph breaks preserved. No author HTML ever reaches
    a browser.
    """
    paragraphs = []
    for chunk in body.split("\n\n"):
        chunk = chunk.strip("\n")
        if not chunk.strip():
            continue
        paragraphs.append("<p>" + _esc(chunk).replace("\n", "<br>") + "</p>")
    return "\n".join(paragraphs) if paragraphs else "<p></p>"


def _order_time(post, first_seen) -> int:
    """Effective time for ordering: ``min(created_at, first_seen)``
    when the serving node passes its local receipt record, so a
    future-dated post or envelope cannot pin itself above earlier
    arrivals on the publication page or in the feeds (reliable
    time, docs/RELIABLE_TIME.md). Without a record — a direct
    caller that does not track receipt — the author-asserted claim
    orders, the pre-policy behaviour. The claimed date is still
    what gets displayed; only the order is bounded. Malformed
    record entries (non-integer, boolean, negative) are ignored
    rather than trusted."""
    if isinstance(first_seen, dict):
        stamp = first_seen.get(post.cid)
        if isinstance(stamp, int) and not isinstance(stamp, bool) \
                and stamp >= 0:
            return min(post.created_at, stamp)
    return post.created_at


def _sorted_recent(posts: list[Post], limit: int = MAX_ITEMS,
                   first_seen=None) -> list[Post]:
    """Verified posts only, newest first by effective time,
    capped at ``limit``."""
    verified = [p for p in posts if p.verify()]
    verified.sort(key=lambda p: (_order_time(p, first_seen), p.cid),
                  reverse=True)
    return verified[:limit]


def _sorted_recent_encrypted(posts, limit: int = MAX_ITEMS,
                             first_seen=None):
    """Verified encrypted envelopes only, newest first by
    effective time, capped."""
    verified = [p for p in posts if p.verify()]
    verified.sort(key=lambda p: (_order_time(p, first_seen), p.cid),
                  reverse=True)
    return verified[:limit]


def _locked_note() -> str:
    """The fixed text shown for an encrypted post, everywhere it is
    listed. It never contains the ciphertext or the plaintext: the
    body is readable only by key-holders, in the reader."""
    return ("This post is encrypted — only readers with the decryption "
            "key can read it. The author sells or shares the key "
            "through their own channel; unlock it in the CypherStack "
            "reader, never by asking a node.")


# -- publication page (HTML) ---------------------------------------------------

def _revocation_banner(revocation, base_url: str) -> str:
    """Escaped revocation/rotation banner, or "" when there is none.

    ``revocation`` is a status dict as produced by
    :meth:`cypherstack.revocation.KeyStatus.to_dict` (duck-typed, so
    this module does not import the revocation module). Only the
    fixed states render; a successor is linked only when it is a
    canonical author key, and every interpolated value is escaped.
    The wording never claims the key was stolen: revocation proves a
    statement was signed by the key, not who held it — which is why
    committed and uncommitted rotations are labelled differently.
    """
    if not isinstance(revocation, dict):
        return ""
    state = revocation.get("state")
    if state == "committed":
        return (
            '    <p class="revocation"><strong>Key pre-commitment '
            "published.</strong> This author key has published a "
            "commitment to a successor key (hash only; the successor "
            "is not yet revealed). The key itself is not revoked."
            "</p>\n")
    if state not in ("revoked", "rotated"):
        return ""
    successor = revocation.get("successor")
    committed = bool(revocation.get("committed"))
    if state == "rotated" and is_canonical_author(successor):
        strength = (
            "This rotation matches a successor commitment the author "
            "published with an earlier sequence number — a committed "
            "rotation." if committed else
            "This rotation does not match any earlier successor "
            "commitment — an uncommitted rotation. Anyone holding "
            "this key could have signed it, so verify the successor "
            "out-of-band before trusting it.")
        return (
            '    <p class="revocation"><strong>This key has been '
            "revoked and rotated.</strong> The author key is retired; "
            "the successor key is "
            f'<a href="{_esc(publication_url(base_url, successor))}">'
            f"{_esc(author_pseudonym(successor))}</a> "
            f"(<code>{_esc(successor)}</code>). {_esc(strength)} "
            "Posts below remain readable: revocation is not a "
            "takedown, and post timestamps are author-asserted.</p>\n")
    return (
        '    <p class="revocation"><strong>This key has been '
        "revoked.</strong> The author key is retired with no "
        "successor named. Anyone holding the key could have signed "
        "the revocation, so treat new posts from this key with "
        "suspicion. Posts below remain readable: revocation is not "
        "a takedown, and post timestamps are author-asserted.</p>\n")


def render_publication_page(author_pubkey_hex: str, posts: list[Post],
                            base_url: str, limit: int = MAX_ITEMS,
                            tips=None, encrypted=None,
                            revocation=None, first_seen=None) -> str:
    """Stable, shareable HTML page for one author's publication.

    Lists the author's verified posts, newest first, each linking to
    its own stable page. Links the RSS and Atom feeds so browsers and
    feed readers can discover them. When ``tips`` (a verified
    :class:`~cypherstack.tips.TipProfile`) is given, a "Support this
    author" section lists the author's payment addresses — plain
    escaped text, never links — with the warning to verify an address
    out-of-band before sending anything. When ``encrypted`` (a list of
    verified :class:`~cypherstack.encrypted.EncryptedPost`) is given,
    each envelope is listed as a locked entry — title, date, and a
    note that the key is required — never the ciphertext, never the
    plaintext. When ``revocation`` (a key-status dict, see
    ``docs/REVOCATION.md``) reports the key revoked or rotated, an
    escaped banner says so, links the successor key when there is
    one, and labels the rotation committed or uncommitted; the posts
    themselves are still listed — revocation is not a takedown.
    Returns the full HTML document.
    """
    recent = _sorted_recent(posts, limit, first_seen)
    locked = _sorted_recent_encrypted(encrypted or [], limit,
                                       first_seen)
    name = author_pseudonym(author_pubkey_hex)
    page_url = publication_url(base_url, author_pubkey_hex)
    # One list, newest first across both kinds, capped at the limit.
    entries: list[tuple[int, str, str]] = []
    for post in recent:
        tags = (" " + " ".join(f"#{_esc(t)}" for t in post.tags)
                if post.tags else "")
        entries.append((_order_time(post, first_seen), post.cid,
            f'      <li><a href="{_esc(post_page_url(base_url, post.cid))}">'
            f"{_esc(post.title)}</a>"
            f' <span class="date">{_human_date(post.created_at)}</span>'
            f'<span class="tags">{tags}</span></li>'))
    for post in locked:
        tags = (" " + " ".join(f"#{_esc(t)}" for t in post.tags)
                if post.tags else "")
        entries.append((_order_time(post, first_seen), post.cid,
            f'      <li><a href="{_esc(post_page_url(base_url, post.cid))}">'
            f"{_esc(post.title)}</a>"
            f' <span class="date">{_human_date(post.created_at)}</span>'
            f'<span class="tags">{tags}</span>'
            f' <span class="locked">🔒 encrypted — key required</span></li>'))
    entries.sort(key=lambda e: (e[0], e[1]), reverse=True)
    entries = entries[:limit]
    if entries:
        listing = "<ul>\n" + "\n".join(e[2] for e in entries) + "\n    </ul>"
    else:
        listing = "    <p>This publication has no posts yet.</p>"
    total = len(posts) + len(encrypted or [])
    count_note = (f"    <p>Showing {len(entries)} post(s).</p>"
                  if total > len(entries) else "")
    tips_section = ""
    if tips is not None and tips.verify() and tips.is_retraction:
        # A verified empty profile is the author retracting every
        # address, not a missing profile: say so, so a reader holding
        # an old copy knows not to send to it.
        tips_section = (
            "    <h2>Tip addresses retracted</h2>\n"
            "    <p>This author has signed a retraction of their tip"
            " addresses. Do not send to any address this author"
            " published before — it is no longer endorsed by this"
            " author key.</p>\n")
    elif tips is not None and tips.verify():
        rows = []
        for item in tips.addresses:
            label = f" ({_esc(item.label)})" if item.label else ""
            rows.append(
                f"      <li><strong>{_esc(item.network)}:</strong>"
                f" <code>{_esc(item.address)}</code>{label}</li>")
        tips_section = (
            "    <h2>Support this author</h2>\n"
            "    <p>Voluntary tips, straight to the author — no platform,"
            " no cut. These addresses were published by this author key"
            " and signature-verified by this node.</p>\n"
            "    <ul>\n" + "\n".join(rows) + "\n    </ul>\n"
            "    <p><small>Check the full address before sending anything:"
            " copy it character by character, or compare it with an"
            " address the author published somewhere you already trust."
            " A payment sent to a wrong address cannot be reversed, and"
            " nothing in this protocol can reverse it.</small></p>\n")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(name)} — CypherStack</title>
<link rel="alternate" type="application/rss+xml" title="{_esc(name)} (RSS)" href="{_esc(rss_url(base_url, author_pubkey_hex))}">
<link rel="alternate" type="application/atom+xml" title="{_esc(name)} (Atom)" href="{_esc(atom_url(base_url, author_pubkey_hex))}">
<style>body{{font-family:system-ui,sans-serif;max-width:38rem;margin:2rem auto;padding:0 1rem;line-height:1.5}}code{{word-break:break-all}}.date{{color:#555;font-size:.9em}}.tags{{color:#555;font-size:.9em}}</style>
</head>
<body>
<h1>{_esc(name)}</h1>
<p>A CypherStack publication. The author is a public key, not a name:
<code>{_esc(author_pubkey_hex)}</code></p>
<p>Subscribe with any feed reader:
<a href="{_esc(rss_url(base_url, author_pubkey_hex))}">RSS</a> ·
<a href="{_esc(atom_url(base_url, author_pubkey_hex))}">Atom</a></p>
<p><a href="{_esc(page_url)}">Permanent link to this page</a></p>
{_revocation_banner(revocation, base_url)}{tips_section}{listing}
{count_note}
<hr>
<p><small>Published on CypherStack — signed, content-addressed, no
central server. Verify any post yourself: its address is its hash.</small></p>
</body>
</html>
"""


def render_post_page(post: Post, base_url: str) -> str:
    """Stable, shareable HTML page for one post, addressed by its CID."""
    name = author_pseudonym(post.author)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(post.title)} — {_esc(name)}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:38rem;margin:2rem auto;padding:0 1rem;line-height:1.5}}code{{word-break:break-all}}</style>
</head>
<body>
<h1>{_esc(post.title)}</h1>
<p>By <a href="{_esc(publication_url(base_url, post.author))}">{_esc(name)}</a>
· {_human_date(post.created_at)}</p>
{_markdown_as_safe_html(post.body)}
<p><small>Tags: {" ".join("#" + _esc(t) for t in post.tags) or "none"}</small></p>
<p><small>Content ID: <code>{_esc(post.cid)}</code> — the address is the
hash of the content. If any byte of this post changed, the address
would change too.</small></p>
</body>
</html>
"""


# -- RSS 2.0 -------------------------------------------------------------------

def render_encrypted_post_page(post, base_url: str) -> str:
    """Stable, shareable HTML page for one encrypted post, by its CID.

    A locked notice, never the ciphertext and never the plaintext:
    the title, the author, the date, and where the key comes from.
    The body is readable only by key-holders, in the reader — a node
    page must never be the place a body is unlocked, because the page
    is served by a volunteer the reader did not choose.
    """
    name = author_pseudonym(post.author)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(post.title)} — {_esc(name)}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:38rem;margin:2rem auto;padding:0 1rem;line-height:1.5}}code{{word-break:break-all}}</style>
</head>
<body>
<h1>{_esc(post.title)}</h1>
<p>By <a href="{_esc(publication_url(base_url, post.author))}">{_esc(name)}</a>
· {_human_date(post.created_at)}</p>
<p><strong>🔒 This post is encrypted.</strong> {_esc(_locked_note())}</p>
<p><small>Tags: {" ".join("#" + _esc(t) for t in post.tags) or "none"}</small></p>
<p><small>Content ID: <code>{_esc(post.cid)}</code> — the address is the
hash of the content. If any byte of this envelope changed, the address
would change too.</small></p>
</body>
</html>
"""


# -- RSS 2.0 -------------------------------------------------------------------

def render_rss(author_pubkey_hex: str, posts: list[Post],
               base_url: str, limit: int = MAX_ITEMS,
               encrypted=None, first_seen=None) -> str:
    """RSS 2.0 feed for one author's publication.

    Channel link and item links point at the stable HTML pages, so a
    reader that follows a link lands on a page any node can serve.
    Item GUIDs are the post CIDs: stable, unique, and content-bound —
    a re-published post keeps the same GUID, so readers never see it
    twice. Encrypted posts appear as locked items — title and link,
    with the locked note as the description — never the ciphertext.
    """
    recent = _sorted_recent(posts, limit, first_seen)
    locked = _sorted_recent_encrypted(encrypted or [], limit,
                                       first_seen)
    name = author_pseudonym(author_pubkey_hex)
    # Newest first across both kinds, capped at the limit.
    dated = ([(_order_time(p, first_seen), p.cid, "open", p)
              for p in recent]
             + [(_order_time(p, first_seen), p.cid, "locked", p)
                for p in locked])
    dated.sort(key=lambda e: (e[0], e[1]), reverse=True)
    dated = dated[:limit]
    items = []
    for _, _, kind, post in dated:
        item_url = post_page_url(base_url, post.cid)
        description = _esc(post.body) if kind == "open" else _esc(_locked_note())
        items.append(
            "    <item>\n"
            f"      <title>{_esc(post.title)}</title>\n"
            f"      <link>{_esc(item_url)}</link>\n"
            f"      <guid isPermaLink=\"false\">{_esc(post.cid)}</guid>\n"
            f"      <pubDate>{_rfc2822(post.created_at)}</pubDate>\n"
            f"      <description>{description}</description>\n"
            "    </item>")
    newest = dated[0][3] if dated else None
    last_build = (_rfc2822(newest.created_at) if newest else _rfc2822(0))
    return ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<rss version=\"2.0\">\n"
            "  <channel>\n"
            f"    <title>{_esc(name)} — CypherStack</title>\n"
            f"    <link>{_esc(publication_url(base_url, author_pubkey_hex))}</link>\n"
            "    <description>A CypherStack publication: signed, "
            "content-addressed posts by one author key. No accounts, "
            "no tracking.</description>\n"
            f"    <lastBuildDate>{last_build}</lastBuildDate>\n"
            + ("\n".join(items) + "\n" if items else "")
            + "  </channel>\n"
            "</rss>\n")


# -- Atom 1.0 ------------------------------------------------------------------

def render_atom(author_pubkey_hex: str, posts: list[Post],
                base_url: str, limit: int = MAX_ITEMS,
                encrypted=None, first_seen=None) -> str:
    """Atom 1.0 feed for one author's publication.

    Entry IDs are the post-page URLs (stable, dereferenceable); the
    feed ID is the publication-page URL. ``updated`` is the newest
    post's time, or the epoch when the publication is empty.
    Encrypted posts appear as locked entries — title and link, with
    the locked note as the content — never the ciphertext.
    """
    recent = _sorted_recent(posts, limit, first_seen)
    locked = _sorted_recent_encrypted(encrypted or [], limit,
                                       first_seen)
    name = author_pseudonym(author_pubkey_hex)
    feed_url = publication_url(base_url, author_pubkey_hex)
    dated = ([(_order_time(p, first_seen), p.cid, "open", p)
              for p in recent]
             + [(_order_time(p, first_seen), p.cid, "locked", p)
                for p in locked])
    dated.sort(key=lambda e: (e[0], e[1]), reverse=True)
    dated = dated[:limit]
    updated = (_rfc3339(dated[0][3].created_at) if dated else _rfc3339(0))
    entries = []
    for _, _, kind, post in dated:
        item_url = post_page_url(base_url, post.cid)
        content = _esc(post.body) if kind == "open" else _esc(_locked_note())
        entries.append(
            "  <entry>\n"
            f"    <title>{_esc(post.title)}</title>\n"
            f"    <link href=\"{_esc(item_url)}\" />\n"
            f"    <id>{_esc(item_url)}</id>\n"
            f"    <updated>{_rfc3339(post.created_at)}</updated>\n"
            f"    <author><name>{_esc(name)}</name></author>\n"
            f"    <content type=\"text\">{content}</content>\n"
            "  </entry>")
    return ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<feed xmlns=\"http://www.w3.org/2005/Atom\">\n"
            f"  <title>{_esc(name)} — CypherStack</title>\n"
            f"  <link href=\"{_esc(feed_url)}\" />\n"
            f"  <link rel=\"self\" type=\"application/atom+xml\" href=\"{_esc(atom_url(base_url, author_pubkey_hex))}\" />\n"
            f"  <id>{_esc(feed_url)}</id>\n"
            f"  <updated>{updated}</updated>\n"
            + ("\n".join(entries) + "\n" if entries else "")
            + "</feed>\n")
