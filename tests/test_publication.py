"""Tests for publication pages and the RSS/Atom bridge (v0.3).

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import socket
import xml.etree.ElementTree as ET
from urllib.request import urlopen
from urllib.error import HTTPError

import pytest

from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.publication import (
    atom_url,
    is_author_hex,
    publication_url,
    render_atom,
    render_post_page,
    render_publication_page,
    render_rss,
    rss_url,
)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def author():
    return Identity.generate()


def _post(author, title, body="Body text.", tags=None, created_at=1000):
    return Post.create(author, title, body, tags=tags, created_at=created_at)


@pytest.fixture()
def live_node(tmp_path):
    """One live node serving on localhost. Yields the node; stops it."""
    node = VolunteerNode("pub", tmp_path / "pub", port=_free_port())
    node.serve()
    yield node
    node.stop()


def _get(node, path):
    """GET a path from the live node; returns (status, content_type, body)."""
    with urlopen(f"http://127.0.0.1:{node.port}{path}") as resp:
        return resp.status, resp.headers.get("Content-Type"), \
            resp.read().decode("utf-8")


def _get_status(node, path):
    """GET a path; returns the HTTP status (200, 404, ...)."""
    try:
        with urlopen(f"http://127.0.0.1:{node.port}{path}") as resp:
            return resp.status
    except HTTPError as exc:
        return exc.code


# ---------------------------------------------------------------------------
# Addressing
# ---------------------------------------------------------------------------

def test_is_author_hex_accepts_64_hex(author):
    assert is_author_hex(author.public_key_hex)


def test_is_author_hex_rejects_short_non_hex_and_empty():
    assert not is_author_hex("abc")
    assert not is_author_hex("z" * 64)
    assert not is_author_hex("")
    assert not is_author_hex("00" * 31 + "zz")


def test_urls_are_stable_and_keyed(author):
    base = "http://127.0.0.1:8777"
    key = author.public_key_hex
    assert publication_url(base, key) == f"{base}/author/{key}"
    assert rss_url(base, key) == f"{base}/author/{key}/feed.xml"
    assert atom_url(base, key) == f"{base}/author/{key}/atom.xml"


# ---------------------------------------------------------------------------
# RSS 2.0
# ---------------------------------------------------------------------------

def test_rss_is_well_formed_and_newest_first(author):
    posts = [_post(author, "Old", created_at=1000),
             _post(author, "New", created_at=2000)]
    root = ET.fromstring(render_rss(author.public_key_hex, posts,
                                    "http://127.0.0.1:8777"))
    assert root.tag == "rss" and root.get("version") == "2.0"
    channel = root.find("channel")
    assert channel.find("title").text.startswith("anon-")
    items = channel.findall("item")
    assert [i.find("title").text for i in items] == ["New", "Old"]
    assert items[0].find("guid").text == posts[1].cid
    assert items[0].find("guid").get("isPermaLink") == "false"
    assert items[0].find("pubDate").text == "Thu, 01 Jan 1970 00:33:20 GMT"
    assert items[0].find("link").text.endswith(f"/page/{posts[1].cid}")


def test_rss_empty_publication_is_valid(author):
    root = ET.fromstring(render_rss(author.public_key_hex, [],
                                    "http://127.0.0.1:8777"))
    assert root.find("channel").findall("item") == []


def test_rss_escapes_author_controlled_text(author):
    post = _post(author, "A <b> & \"quoted\" title",
                 "Body with <script>alert(1)</script> & more.",
                 created_at=1000)
    rendered = render_rss(author.public_key_hex, [post],
                          "http://127.0.0.1:8777")
    assert "<script>" not in rendered
    assert "<b>" not in rendered
    root = ET.fromstring(rendered)
    item = root.find("channel").find("item")
    assert item.find("title").text == "A <b> & \"quoted\" title"
    assert "<script>" in item.find("description").text


def test_rss_caps_items_at_fifty(author):
    posts = [_post(author, f"Post {i}", created_at=1000 + i)
             for i in range(60)]
    root = ET.fromstring(render_rss(author.public_key_hex, posts,
                                    "http://127.0.0.1:8777"))
    assert len(root.find("channel").findall("item")) == 50


def test_rss_excludes_unverified_posts(author):
    good = _post(author, "Good", created_at=1000)
    bad = _post(author, "Tampered", created_at=2000)
    bad.title = "Tampered after signing"  # breaks the CID/signature
    assert not bad.verify()
    root = ET.fromstring(render_rss(author.public_key_hex, [good, bad],
                                    "http://127.0.0.1:8777"))
    titles = [i.find("title").text
              for i in root.find("channel").findall("item")]
    assert titles == ["Good"]


# ---------------------------------------------------------------------------
# Atom 1.0
# ---------------------------------------------------------------------------

def test_atom_is_well_formed_and_newest_first(author):
    posts = [_post(author, "Old", created_at=1000),
             _post(author, "New", created_at=2000)]
    ns = {"a": "http://www.w3.org/2005/Atom"}
    root = ET.fromstring(render_atom(author.public_key_hex, posts,
                                     "http://127.0.0.1:8777"))
    assert root.tag == "{http://www.w3.org/2005/Atom}feed"
    assert root.find("a:updated", ns).text == "1970-01-01T00:33:20Z"
    entries = root.findall("a:entry", ns)
    assert [e.find("a:title", ns).text for e in entries] == ["New", "Old"]
    assert entries[0].find("a:id", ns).text.endswith(f"/page/{posts[1].cid}")
    assert entries[0].find("a:content", ns).text == "Body text."


def test_atom_empty_publication_is_valid(author):
    root = ET.fromstring(render_atom(author.public_key_hex, [],
                                     "http://127.0.0.1:8777"))
    assert root.findall("{http://www.w3.org/2005/Atom}entry") == []
    assert root.find("{http://www.w3.org/2005/Atom}updated").text == \
        "1970-01-01T00:00:00Z"


def test_atom_escapes_author_controlled_text(author):
    post = _post(author, "Title <b> & co", "Body <img src=x onerror=y>",
                 created_at=1000)
    rendered = render_atom(author.public_key_hex, [post],
                           "http://127.0.0.1:8777")
    assert "<img" not in rendered
    ET.fromstring(rendered)  # must still parse


# ---------------------------------------------------------------------------
# HTML pages
# ---------------------------------------------------------------------------

def test_publication_page_lists_posts_and_feed_links(author):
    posts = [_post(author, "First", tags=["mesh"], created_at=1000),
             _post(author, "Second", created_at=2000)]
    page = render_publication_page(author.public_key_hex, posts,
                                   "http://127.0.0.1:8777")
    assert "anon-" in page
    assert author.public_key_hex in page
    assert "First" in page and "Second" in page
    assert page.index("Second") < page.index("First")  # newest first
    assert "feed.xml" in page and "atom.xml" in page
    assert f"/page/{posts[0].cid}" in page
    assert "#mesh" in page
    assert "<script" not in page.lower()


def test_publication_page_escapes_author_controlled_text(author):
    post = _post(author, "<script>alert(1)</script>",
                 "Body <b>bold</b>", created_at=1000)
    page = render_publication_page(author.public_key_hex, [post],
                                   "http://127.0.0.1:8777")
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page


def test_publication_page_empty_states_no_posts(author):
    page = render_publication_page(author.public_key_hex, [],
                                   "http://127.0.0.1:8777")
    assert "no posts yet" in page


def test_post_page_shows_body_cid_and_author_link(author):
    post = _post(author, "A title", "Line one.\n\nLine two.",
                 tags=["x"], created_at=1000)
    page = render_post_page(post, "http://127.0.0.1:8777")
    assert "A title" in page
    assert "Line one." in page and "Line two." in page
    assert post.cid in page
    assert f"/author/{author.public_key_hex}" in page
    assert "#x" in page


def test_post_page_escapes_body_without_running_it(author):
    post = _post(author, "T", "<img src=x onerror=alert(1)>", created_at=1000)
    page = render_post_page(post, "http://127.0.0.1:8777")
    assert "<img" not in page
    assert "&lt;img" in page


# ---------------------------------------------------------------------------
# Live node endpoints
# ---------------------------------------------------------------------------

def test_node_serves_publication_page_rss_and_atom(live_node, author):
    live_node.publish(_post(author, "Hello", "World.", created_at=1000))
    live_node.publish(_post(author, "Later", "More.", created_at=2000))
    key = author.public_key_hex

    status, ctype, body = _get(live_node, f"/author/{key}")
    assert status == 200 and "text/html" in ctype
    assert "Hello" in body and "Later" in body

    status, ctype, body = _get(live_node, f"/author/{key}/feed.xml")
    assert status == 200 and "application/rss+xml" in ctype
    assert ET.fromstring(body).tag == "rss"

    status, ctype, body = _get(live_node, f"/author/{key}/atom.xml")
    assert status == 200 and "application/atom+xml" in ctype
    ET.fromstring(body)  # must parse


def test_node_serves_single_post_page(live_node, author):
    post = _post(author, "Solo", "Only post.", created_at=1000)
    live_node.publish(post)
    status, ctype, body = _get(live_node, f"/page/{post.cid}")
    assert status == 200 and "text/html" in ctype
    assert "Solo" in body and post.cid in body


def test_node_404_for_unknown_author_bad_key_and_unknown_post(live_node,
                                                              author):
    assert _get_status(live_node, f"/author/{author.public_key_hex}") == 404
    assert _get_status(live_node, "/author/not-a-key") == 404
    # A well-formed key with no posts yet: the page is a 404 (nothing to
    # show), but the feed is a valid empty feed (subscribable in advance).
    assert _get_status(live_node, f"/author/{'00' * 32}") == 404
    assert _get_status(live_node, f"/author/{'00' * 32}/feed.xml") == 200
    assert _get_status(live_node, "/author/abc/feed.xml") == 404
    assert _get_status(live_node, "/page/cs1-000000") == 404
    assert _get_status(live_node, "/author/abc/def") == 404


def test_node_empty_feed_for_known_key_with_no_posts_yet(live_node, author):
    # A well-formed key with no posts: the feed is valid and empty, so a
    # reader can subscribe before the first post exists.
    status, _, body = _get(live_node, f"/author/{author.public_key_hex}/feed.xml")
    assert status == 200
    root = ET.fromstring(body)
    assert root.find("channel").findall("item") == []


def test_node_info_advertises_publications(live_node):
    with urlopen(f"http://127.0.0.1:{live_node.port}/info") as resp:
        import json
        info = json.loads(resp.read().decode("utf-8"))
    assert info["publications"] is True


def test_node_feed_only_shows_posts_this_node_holds(live_node, author):
    # A second author with no posts on this node gets no page, even
    # though the key is well-formed.
    other = Identity.generate()
    assert _get_status(live_node, f"/author/{other.public_key_hex}") == 404
    live_node.publish(_post(author, "Mine", created_at=1000))
    assert _get_status(live_node, f"/author/{author.public_key_hex}") == 200
    assert _get_status(live_node, f"/author/{other.public_key_hex}") == 404
