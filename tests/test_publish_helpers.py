"""Tests for the Python remote publish helpers' honesty.

The ``/post``, ``/encrypted-post`` and ``/tips`` doors answer
``{"stored": true}`` even for a valid document local policy
silently drops (anti-spam quota, operator denylist, pruning, or —
for tips — a profile at least as new already stored), so nobody
can probe a node for what it deleted or whose quota is full. The
frontend learned this first: its publish path claims success only
after reading the exact signed document back (``lib/api.ts``).
These tests pin the same rule for the Python helpers
``publish_post``, ``publish_encrypted_post`` and ``publish_tips``:
True only when the node afterwards serves the exact document
submitted, False for a silent refusal — never a false "published"
an author would trust with their only copy or their tip addresses.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cypherstack.antispam import AdmissionPolicy
from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.node import (
    VolunteerNode,
    publish_encrypted_post,
    publish_post,
    publish_tips,
)
from cypherstack.post import Post
from cypherstack.tips import TipProfile

BTC = {"network": "bitcoin",
       "address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"}


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def serving_node(tmp_path):
    node = VolunteerNode("helper", tmp_path / "helper",
                         port=_free_port())
    node.serve()
    yield node
    node.stop()


def test_publish_post_confirmed_only_when_held(serving_node):
    author = Identity.generate()
    post = Post.create(author, "Hello", "body")
    assert publish_post(f"{serving_node.base_url}/", post)
    held = serving_node.get_post(post.cid)
    assert held is not None and held.signature == post.signature
    # Retrying after a timeout does not error: already held is True.
    assert publish_post(serving_node.base_url, post)


def test_publish_post_silent_refusals_are_false(serving_node, tmp_path):
    """A denied post and an over-quota post both get the stored
    response at the door; the helper must still say False."""
    author = Identity.generate()

    denied = Post.create(author, "Deleted here", "body")
    assert serving_node.delete_content(denied.cid)
    assert not publish_post(serving_node.base_url, denied)
    assert serving_node.get_post(denied.cid) is None

    quota_node = VolunteerNode(
        "quota", tmp_path / "quota", port=_free_port(),
        admission_policy=AdmissionPolicy(
            max_posts_per_author_per_hour=0))
    quota_node.serve()
    try:
        over_quota = Post.create(author, "Over quota", "body")
        assert not publish_post(quota_node.base_url, over_quota)
        assert quota_node.get_post(over_quota.cid) is None
    finally:
        quota_node.stop()


def test_publish_encrypted_post_confirmed_only_when_held(serving_node):
    author = Identity.generate()
    envelope, _key = EncryptedPost.create(author, "Locked", "secret")
    assert publish_encrypted_post(serving_node.base_url, envelope)
    held = serving_node.get_encrypted(envelope.cid)
    assert held is not None and held.signature == envelope.signature
    assert publish_encrypted_post(serving_node.base_url, envelope)

    denied, _key = EncryptedPost.create(author, "Deleted", "secret")
    assert serving_node.delete_content(denied.cid)
    assert not publish_encrypted_post(serving_node.base_url, denied)
    assert serving_node.get_encrypted(denied.cid) is None


def test_publish_tips_confirmed_only_when_exact_profile_held(
        serving_node):
    author = Identity.generate()
    profile = TipProfile.create(author, [BTC], updated_at=1000)
    assert publish_tips(serving_node.base_url, profile)
    held = serving_node.get_tips(author.public_key_hex)
    assert held is not None and held.tid == profile.tid
    # Re-publishing the exact held profile is True (already known).
    assert publish_tips(serving_node.base_url, profile)

    # The signed retraction replaces it and is confirmed the same way.
    retraction = TipProfile.create(author, [], updated_at=2000)
    assert publish_tips(serving_node.base_url, retraction)
    held = serving_node.get_tips(author.public_key_hex)
    assert held is not None and held.tid == retraction.tid
    assert held.addresses == []

    # Replaying the pre-retraction profile gets the stored response
    # at the door but must not claim success: the node holds the
    # retraction, not these addresses.
    assert not publish_tips(serving_node.base_url, profile)
    held = serving_node.get_tips(author.public_key_hex)
    assert held is not None and held.tid == retraction.tid


def test_publish_tips_denied_profile_is_false(serving_node):
    author = Identity.generate()
    profile = TipProfile.create(author, [BTC], updated_at=1000)
    assert serving_node.delete_content(profile.tid)
    assert not publish_tips(serving_node.base_url, profile)
    assert serving_node.get_tips(author.public_key_hex) is None


def test_publish_helpers_unreachable_and_onion_fail_closed(
        serving_node):
    author = Identity.generate()
    post = Post.create(author, "Hello", "body")
    envelope, _key = EncryptedPost.create(author, "Locked", "secret")
    profile = TipProfile.create(author, [BTC], updated_at=1000)
    dead = f"http://127.0.0.1:{_free_port()}"
    onion = f"http://{'a' * 56}.onion:{serving_node.port}"
    for helper, document in ((publish_post, post),
                             (publish_encrypted_post, envelope),
                             (publish_tips, profile)):
        assert not helper(dead, document, timeout=2)
        # No proxy: the .onion name must never reach clearnet DNS,
        # for the read-back either.
        assert not helper(onion, document)
    assert serving_node.get_post(post.cid) is None


def test_publish_post_lying_node_read_back_is_false():
    """A node that answers the POST but serves back a different
    signature for the CID has not confirmed anything."""
    author = Identity.generate()
    post = Post.create(author, "Hello", "body")
    tampered = {**post.to_dict(), "signature": "00" * 64}

    class LyingHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep the test output clean
            pass

        def do_POST(self):  # noqa: N802 - http.server naming
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            body = json.dumps(
                {"stored": True, "cid": post.cid}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802 - http.server naming
            body = json.dumps(tampered).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), LyingHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        assert not publish_post(url, post)
    finally:
        server.shutdown()
        server.server_close()
