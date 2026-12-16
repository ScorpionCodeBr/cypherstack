"""Tip profiles and encrypted envelopes over WebSocket gossip.

Both kinds used to replicate over HTTP gossip only; they now ride
the WebSocket session the way revocation statements already did:
validated summaries in hello/have, each side sends what the peer
lacks (or holds an older tip profile of), newly stored items push
live to subscribers, and only state-advancing items push. The
store door is unchanged — verification, newer-wins, the denylist
and the shared per-author quota apply exactly as over HTTP.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import socket
import threading
import time

import pytest

from cypherstack.antispam import AdmissionPolicy
from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.tips import TipProfile
from cypherstack.websocket import client_connect

BTC_A = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
BTC_B = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def author():
    return Identity.generate()


def _profile(author, updated_at=2000, address=BTC_A):
    return TipProfile.create(
        author, [{"network": "bitcoin", "address": address}],
        updated_at=updated_at)


def _envelope(author, title="Sealed", body="A body only key-holders read."):
    envelope, _key = EncryptedPost.create(author, title, body)
    return envelope


def _live_node(tmp_path, name, **kwargs):
    node = VolunteerNode(name, tmp_path / name, port=_free_port(),
                         **kwargs)
    node.serve()
    return node


def _ws_url(node) -> str:
    return f"ws://127.0.0.1:{node.port}"


def _read_until_done(conn) -> list[dict]:
    messages = []
    while True:
        message = json.loads(conn.recv_text(timeout=10))
        messages.append(message)
        if message["type"] == "done":
            return messages


def test_ws_sync_carries_tips_and_encrypted_both_directions(
        tmp_path, author):
    a = _live_node(tmp_path, "a")
    b = _live_node(tmp_path, "b")
    try:
        newer = _profile(author, updated_at=2000, address=BTC_B)
        older = _profile(author, updated_at=1000)
        env_a = _envelope(author, "From A")
        env_b = _envelope(author, "From B")
        assert a.publish_tips(newer) and a.publish_encrypted(env_a)
        assert b.publish_tips(older) and b.publish_encrypted(env_b)

        b.sync_with_peer(_ws_url(a))

        # B upgraded to the newer profile and received A's envelope;
        # A received B's envelope in the same session and kept the
        # newer profile (B's older one was never even sent).
        assert b.get_tips(author.public_key_hex).tid == newer.tid
        assert a.get_tips(author.public_key_hex).tid == newer.tid
        for node in (a, b):
            assert node.get_encrypted(env_a.cid) is not None
            assert node.get_encrypted(env_b.cid) is not None
        # A second round is a no-op, not an error.
        b.sync_with_peer(_ws_url(a))
        assert b.encrypted_count() == 2
    finally:
        a.stop()
        b.stop()


def test_ws_live_push_delivers_tips_and_encrypted(tmp_path, author):
    a = _live_node(tmp_path, "a")
    b = _live_node(tmp_path, "b")
    stop = threading.Event()
    thread = threading.Thread(
        target=lambda: b.subscribe_to_peer(
            _ws_url(a), lambda post: None, stop),
        daemon=True)
    thread.start()
    try:
        time.sleep(0.5)  # let the hello/have/done exchange finish
        profile = _profile(author)
        envelope = _envelope(author)
        assert a.publish_tips(profile)
        assert a.publish_encrypted(envelope)
        deadline = time.time() + 10
        while time.time() < deadline:
            if b.get_tips(author.public_key_hex) is not None \
                    and b.get_encrypted(envelope.cid) is not None:
                break
            time.sleep(0.1)
        assert b.get_tips(author.public_key_hex).tid == profile.tid
        assert b.get_encrypted(envelope.cid) is not None
    finally:
        stop.set()
        thread.join(timeout=5)
        a.stop()
        b.stop()


def test_ws_denied_tips_and_encrypted_are_not_carried(tmp_path, author):
    source = _live_node(tmp_path, "source")
    target = _live_node(tmp_path, "target")
    deleter = _live_node(tmp_path, "deleter")
    try:
        profile = _profile(author)
        envelope = _envelope(author)
        assert source.publish_tips(profile)
        assert source.publish_encrypted(envelope)
        # The target operator deleted both IDs before ever syncing:
        # the session offers them, the door refuses them, and the
        # denylist itself is never advertised to the peer.
        target.delete_content(profile.tid)
        target.delete_content(envelope.cid)
        target.sync_with_peer(_ws_url(source))
        assert target.get_tips(author.public_key_hex) is None
        assert target.get_encrypted(envelope.cid) is None
        assert source.get_tips(author.public_key_hex) is not None

        # A node that held and then deleted both sends neither and
        # advertises neither in its have-list.
        assert deleter.publish_tips(profile)
        assert deleter.publish_encrypted(envelope)
        deleter.delete_content(profile.tid)
        deleter.delete_content(envelope.cid)
        with client_connect(f"{_ws_url(deleter)}/gossip") as conn:
            conn.send_text(json.dumps({
                "type": "hello", "cids": [], "revocations": [],
                "tips": [], "encrypted": []}))
            messages = _read_until_done(conn)
            conn.send_text(json.dumps({"type": "bye"}))
            conn.recv_text(timeout=10)  # stored ack
        assert [m["type"] for m in messages] == ["have", "done"]
        assert messages[0]["tips"] == []
        assert messages[0]["encrypted"] == []
    finally:
        source.stop()
        target.stop()
        deleter.stop()


def test_ws_replay_and_older_tip_do_not_repush(tmp_path, author):
    node = _live_node(tmp_path, "n")
    try:
        with client_connect(f"{_ws_url(node)}/gossip") as conn:
            conn.send_text(json.dumps({
                "type": "hello", "cids": [], "revocations": [],
                "tips": [], "encrypted": []}))
            _read_until_done(conn)
            conn.send_text(json.dumps({"type": "subscribe"}))
            time.sleep(0.5)  # let the subscription register

            profile = _profile(author, updated_at=2000)
            envelope = _envelope(author, "First")
            assert node.publish_tips(profile)
            assert node.publish_encrypted(envelope)
            pushed = [json.loads(conn.recv_text(timeout=10))
                      for _ in range(2)]
            assert [m["type"] for m in pushed] == [
                "tip_profile", "encrypted_post"]

            # Replays and an older profile advance nothing, so none
            # of them may push: the next messages on the wire must
            # be the genuinely newer items published after them.
            assert not node.publish_tips(
                _profile(author, updated_at=1000))
            assert not node.publish_tips(profile)
            assert node.publish_encrypted(envelope)  # already present
            newer = _profile(author, updated_at=3000, address=BTC_B)
            second = _envelope(author, "Second")
            assert node.publish_tips(newer)
            assert node.publish_encrypted(second)
            pushed = [json.loads(conn.recv_text(timeout=10))
                      for _ in range(2)]
            assert pushed[0]["type"] == "tip_profile"
            assert pushed[0]["profile"]["tid"] == newer.tid
            assert pushed[1]["type"] == "encrypted_post"
            assert pushed[1]["envelope"]["cid"] == second.cid
    finally:
        node.stop()


def test_ws_malformed_summaries_dropped_and_tampered_items_refused(
        tmp_path, author):
    node = _live_node(tmp_path, "n")
    try:
        profile = _profile(author)
        envelope = _envelope(author)
        assert node.publish_tips(profile)
        assert node.publish_encrypted(envelope)
        other = Identity.generate()
        tampered_profile = _profile(other).to_dict()
        tampered_profile["updated_at"] = 9999  # TID/signature break
        tampered_envelope = _envelope(other, "Forged").to_dict()
        tampered_envelope["title"] = "Altered after signing"
        with client_connect(f"{_ws_url(node)}/gossip") as conn:
            conn.send_text(json.dumps({
                "type": "hello", "cids": [],
                # Every entry claims we already hold the items, and
                # every entry is malformed: dropped, never fatal,
                # so the real items are still sent.
                "tips": [
                    {"author": author.public_key_hex,
                     "updated_at": True, "tid": profile.tid},
                    {"author": author.public_key_hex.upper(),
                     "updated_at": 2000, "tid": profile.tid},
                    {"author": author.public_key_hex,
                     "updated_at": 2000, "tid": "cs1-tip-junk"},
                    "nonsense",
                ],
                "encrypted": [envelope.cid.upper(), "cs1-enc-junk",
                              42, {"cid": envelope.cid}],
            }))
            messages = _read_until_done(conn)
            kinds = [m["type"] for m in messages]
            assert "tip_profile" in kinds
            assert "encrypted_post" in kinds
            # Tampered items are refused at the door, as over HTTP.
            conn.send_text(json.dumps({
                "type": "tip_profile", "profile": tampered_profile}))
            conn.send_text(json.dumps({
                "type": "encrypted_post",
                "envelope": tampered_envelope}))
            conn.send_text(json.dumps({"type": "bye"}))
            ack = json.loads(conn.recv_text(timeout=10))
            assert ack == {"type": "stored", "new": 0}
        assert node.get_tips(other.public_key_hex) is None
        assert node.encrypted_count() == 1
    finally:
        node.stop()


def test_ws_older_peer_without_summaries_gets_none(tmp_path, author):
    node = _live_node(tmp_path, "n")
    try:
        post = Post.create(author, "Hello", "A plain post.")
        assert node.publish(post)
        assert node.publish_tips(_profile(author))
        assert node.publish_encrypted(_envelope(author))
        # An older peer advertises only post CIDs: it still gets
        # posts, and none of the kinds it never advertised.
        with client_connect(f"{_ws_url(node)}/gossip") as conn:
            conn.send_text(json.dumps({"type": "hello", "cids": []}))
            messages = _read_until_done(conn)
            conn.send_text(json.dumps({"type": "bye"}))
            conn.recv_text(timeout=10)  # stored ack
        assert [m["type"] for m in messages] == ["have", "post", "done"]
    finally:
        node.stop()


def test_ws_encrypted_ingress_shares_the_author_quota(tmp_path, author):
    source = _live_node(tmp_path, "source")
    target = _live_node(
        tmp_path, "target",
        admission_policy=AdmissionPolicy(
            max_posts_per_author_per_hour=1,
            max_posts_per_author_per_day=None,
            max_new_authors_per_day=None))
    try:
        assert source.publish_encrypted(_envelope(author, "One"))
        assert source.publish_encrypted(_envelope(author, "Two"))
        target.sync_with_peer(_ws_url(source))
        # WebSocket ingress is no quota bypass: one envelope fits
        # the shared per-author quota, the second is refused.
        assert target.encrypted_count() == 1
        assert target.quota_refused == 1
    finally:
        source.stop()
        target.stop()


def test_ws_oversized_envelope_skipped_but_http_still_carries(
        tmp_path, author):
    source = _live_node(tmp_path, "source")
    target = _live_node(tmp_path, "target")
    try:
        small = _envelope(author, "Small")
        # Near the 1 MiB ciphertext cap, base64 pushes the gossip
        # message past the 1 MiB WebSocket limit.
        big = _envelope(author, "Big", body="x" * 800_000)
        assert source.publish_encrypted(small)
        assert source.publish_encrypted(big)
        target.sync_with_peer(_ws_url(source))
        assert target.get_encrypted(small.cid) is not None
        assert target.get_encrypted(big.cid) is None
        # The session was not poisoned by the oversized envelope,
        # and HTTP gossip (larger body bound) still carries it.
        target.sync_with_peer(source.base_url)
        assert target.get_encrypted(big.cid) is not None
    finally:
        source.stop()
        target.stop()
