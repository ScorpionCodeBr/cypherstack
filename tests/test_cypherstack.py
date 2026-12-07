"""Tests for CypherStack v0.1.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import tempfile
from pathlib import Path

import pytest

from cypherstack.identity import Identity
from cypherstack.post import Post, compute_cid
from cypherstack.store import ContentStore
from cypherstack.node import VolunteerNode
from cypherstack.sync import sync_pair, sync_network
from cypherstack.feed import Feed


@pytest.fixture()
def author():
    return Identity.generate()


@pytest.fixture()
def post(author):
    return Post.create(author, "Ideas are not crimes",
                       "No one should be punished for an idea.",
                       tags=["manifesto"])


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------

def test_identity_generation_is_unique():
    a, b = Identity.generate(), Identity.generate()
    assert a.public_key_hex != b.public_key_hex
    assert a.pseudonym != b.pseudonym
    assert a.pseudonym.startswith("anon-")
    assert len(a.public_key) == 32


def test_identity_roundtrip_from_seed():
    seed = bytes(range(32))
    a = Identity.from_seed(seed)
    b = Identity.from_seed(seed)
    assert a.public_key_hex == b.public_key_hex
    assert a.export_private() == b.export_private()
    restored = Identity.from_private_hex(a.export_private())
    assert restored.public_key_hex == a.public_key_hex


def test_identity_sign_verify():
    author = Identity.generate()
    msg = b"publish freely"
    sig = author.sign(msg)
    assert Identity.verify(author.public_key, msg, sig)
    assert not Identity.verify(author.public_key, b"tampered", sig)
    assert not Identity.verify(Identity.generate().public_key, msg, sig)


def test_identity_rejects_bad_seed_length():
    with pytest.raises(ValueError):
        Identity.from_seed(b"too short")


# ---------------------------------------------------------------------------
# Posts: signing, hashing, tamper resistance
# ---------------------------------------------------------------------------

def test_post_is_signed_and_verifies(post):
    assert post.cid.startswith("cs1-")
    assert post.signature
    assert post.verify()


def test_post_content_hash_matches_content(post):
    assert post.cid == compute_cid(post._unsigned_payload())
    assert post.cid == Post.from_dict(post.to_dict()).cid


def test_tampered_title_is_rejected(post):
    data = post.to_dict()
    data["title"] = "Edited by someone else"
    assert not Post.from_dict(data).verify()


def test_tampered_body_is_rejected(post):
    data = post.to_dict()
    data["body"] = "Different words entirely."
    assert not Post.from_dict(data).verify()


def test_tampered_author_is_rejected(post):
    data = post.to_dict()
    data["author"] = Identity.generate().public_key_hex
    assert not Post.from_dict(data).verify()


def test_tampered_signature_is_rejected(post):
    data = post.to_dict()
    data["signature"] = "00" * 64
    assert not Post.from_dict(data).verify()


def test_post_json_roundtrip(post):
    restored = Post.from_json(post.to_json())
    assert restored.verify()
    assert restored.cid == post.cid
    assert restored.title == post.title


def test_post_requires_title_and_body(author):
    with pytest.raises(ValueError):
        Post.create(author, "   ", "body")
    with pytest.raises(ValueError):
        Post.create(author, "title", "   ")


# ---------------------------------------------------------------------------
# Store: verified at the door
# ---------------------------------------------------------------------------

def test_store_accepts_verified_post(post):
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(tmp)
        assert store.put(post)
        assert store.get(post.cid).title == post.title
        assert len(store) == 1


def test_store_rejects_tampered_post(post):
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(tmp)
        bad = Post.from_dict({**post.to_dict(), "body": "forged"})
        assert not store.put(bad)
        assert len(store) == 0


def test_store_persists_and_reloads(post):
    with tempfile.TemporaryDirectory() as tmp:
        ContentStore(tmp).put(post)
        reloaded = ContentStore(tmp)
        assert reloaded.has(post.cid)
        assert reloaded.get(post.cid).verify()


def test_store_deduplicates_by_cid(post):
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(tmp)
        assert store.put(post)
        assert store.put(post)
        assert len(store) == 1


# ---------------------------------------------------------------------------
# Nodes & replication
# ---------------------------------------------------------------------------

def _node(tmp, name, port):
    return VolunteerNode(name, Path(tmp) / name, port=port)


def test_replication_across_three_nodes(author):
    with tempfile.TemporaryDirectory() as tmp:
        nodes = [_node(tmp, f"node{i}", 18770 + i) for i in range(3)]
        post = Post.create(author, "The network remembers",
                           "Publish once, and the volunteers keep it.")
        assert nodes[0].publish(post)
        assert sync_network(nodes) >= 2
        for node in nodes:
            assert node.get_post(post.cid) is not None
            assert node.get_post(post.cid).verify()


def test_offline_origin_read(author):
    """Author publishes, replicates, then 'goes offline' — post survives."""
    with tempfile.TemporaryDirectory() as tmp:
        nodes = [_node(tmp, f"node{i}", 18780 + i) for i in range(3)]
        post = Post.create(author, "Still here",
                           "The author is gone. The idea is not.")
        nodes[0].publish(post)
        sync_network(nodes)
        # Simulate the origin node (and the author) disappearing entirely.
        nodes[0].store = ContentStore(Path(tmp) / "node0-wiped")
        assert nodes[0].get_post(post.cid) is None
        # A reader asking any surviving node still gets the post.
        for survivor in nodes[1:]:
            found = survivor.get_post(post.cid)
            assert found is not None and found.verify()
            assert found.body == "The author is gone. The idea is not."


def test_node_that_never_saw_author_still_serves(author):
    """A node joining late, syncing only with peers, gets the post."""
    with tempfile.TemporaryDirectory() as tmp:
        origin = _node(tmp, "origin", 18790)
        late = _node(tmp, "late", 18791)
        post = Post.create(author, "Late to the party",
                           "I never met the author, but I serve their words.")
        origin.publish(post)
        # Late node syncs only with a peer that has the post — never the author.
        assert sync_pair(origin, late) == 1
        assert late.get_post(post.cid) is not None
        assert late.get_post(post.cid).verify()


def test_node_rejects_forged_post_over_sync(author):
    with tempfile.TemporaryDirectory() as tmp:
        a, b = _node(tmp, "a", 18792), _node(tmp, "b", 18793)
        post = Post.create(author, "Real post", "Real words.")
        forged = Post.from_dict({**post.to_dict(), "body": "Forged words."})
        assert not a.publish(forged)
        assert a.post_count() == 0
        a.publish(post)
        assert sync_pair(a, b) == 1
        assert b.get_post(post.cid).body == "Real words."


def test_http_serve_and_fetch(author):
    with tempfile.TemporaryDirectory() as tmp:
        a, b = _node(tmp, "a", 18794), _node(tmp, "b", 18795)
        try:
            a.serve()
            b.serve()
            post = Post.create(author, "Over the wire", "Served by HTTP.")
            assert a.publish(post)
            b.add_peer(a.base_url)
            assert b.sync_with_peer(a.base_url) == 1
            assert b.get_post(post.cid) is not None
        finally:
            a.stop()
            b.stop()


# ---------------------------------------------------------------------------
# Feed: follows + client-side filters
# ---------------------------------------------------------------------------

def test_feed_follow_and_chronological_order():
    alice, bob = Identity.generate(), Identity.generate()
    feed = Feed()
    feed.follow(alice.public_key_hex)
    old = Post.create(alice, "First", "old", created_at=1000)
    new = Post.create(alice, "Second", "new", created_at=2000)
    other = Post.create(bob, "Other", "not followed", created_at=3000)
    feed.ingest_many([old, new, other])
    entries = feed.entries()
    assert [p.title for p in entries] == ["Second", "First"]
    # The public square shows everything.
    assert len(feed.entries(followed_only=False)) == 3


def test_feed_client_side_author_block():
    alice, bob = Identity.generate(), Identity.generate()
    feed = Feed()
    feed.follow(alice.public_key_hex)
    feed.follow(bob.public_key_hex)
    feed.ingest_many([
        Post.create(alice, "Keep", "keep me", created_at=1000),
        Post.create(bob, "Hide", "hide me", created_at=2000),
    ])
    feed.block_author(bob.public_key_hex)
    assert [p.title for p in feed.entries()] == ["Keep"]
    feed.unblock_author(bob.public_key_hex)
    assert len(feed.entries()) == 2


def test_feed_client_side_keyword_filter():
    author = Identity.generate()
    feed = Feed()
    feed.follow(author.public_key_hex)
    feed.ingest_many([
        Post.create(author, "Good post", "about ideas", created_at=1000),
        Post.create(author, "Spam post", "buy cheap crypto now", created_at=2000),
    ])
    feed.block_keyword("cheap crypto")
    assert [p.title for p in feed.entries()] == ["Good post"]


def test_feed_rejects_unverified_post():
    author = Identity.generate()
    feed = Feed()
    good = Post.create(author, "Good", "words", created_at=1000)
    bad = Post.from_dict({**good.to_dict(), "body": "forged"})
    assert feed.ingest(good)
    assert not feed.ingest(bad)
    assert len(feed.entries(followed_only=False)) == 1
