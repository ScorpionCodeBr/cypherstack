"""Author-signed retract tombstones over WebSocket gossip.

Tombstones used to replicate over HTTP gossip only; they now ride
the WebSocket session the way revocation statements, tip profiles
and encrypted envelopes already did: validated retracted-CID
summaries in hello/have, each side sends the tombstones the peer
lacks, a newly stored tombstone pushes live to subscribers, and
only a state-advancing tombstone pushes. The door is unchanged —
``publish_retract`` verifies, and only the author key may retract
a post the node holds.

A tombstone is the author's signed public statement, not the
deleted content, so the local denylist does not suppress it:
HTTP gossip already lists every retracted CID (``GET /retracts``),
and accepting a tombstone for a held post denies that CID here,
so suppressing denied CIDs would stop nearly every tombstone
from propagating. A locally deleted post with no tombstone still
advertises nothing.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import socket
import threading
import time

import pytest

from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.retract import create_retract_statement
from cypherstack.websocket import client_connect


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def author():
    return Identity.generate()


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


def _hello(**overrides):
    message = {"type": "hello", "cids": [], "revocations": [],
               "tips": [], "encrypted": [], "retracts": []}
    message.update(overrides)
    return json.dumps(message)


def test_ws_sync_propagates_tombstone_both_directions(tmp_path, author):
    source = _live_node(tmp_path, "source")
    target = _live_node(tmp_path, "target")
    holder = _live_node(tmp_path, "holder")
    try:
        post = Post.create(author, "Retract me", "A body.")
        unseen = Post.create(author, "Never held", "Another body.")
        assert source.publish(post) and target.publish(post)
        assert source.publish_retract(
            create_retract_statement(author, post.cid))
        # A tombstone for a post the source never held is stored
        # and gossiped too (HTTP parity): it refuses the post if
        # gossip offers it later.
        assert source.publish_retract(
            create_retract_statement(author, unseen.cid))

        target.sync_with_peer(_ws_url(source))

        # The receiver stops serving the post and refuses
        # re-admission; the unseen post is refused on arrival.
        assert target.retract_cids() == sorted([post.cid, unseen.cid])
        assert target.get_post(post.cid) is None
        assert target.publish_status(post) == "refused"
        assert target.publish_status(unseen) == "refused"
        # A second round is a no-op, not an error.
        target.sync_with_peer(_ws_url(source))
        assert target.retract_cids() == sorted([post.cid, unseen.cid])

        # Client-to-server direction: a client holding only the
        # tombstone sends it to a server still serving the post
        # (and refuses the post the server offers back).
        assert holder.publish(post)
        target.sync_with_peer(_ws_url(holder))
        assert holder.retract_cids() == sorted([post.cid, unseen.cid])
        assert holder.get_post(post.cid) is None
        assert target.get_post(post.cid) is None
    finally:
        source.stop()
        target.stop()
        holder.stop()


def test_ws_live_push_delivers_retract_to_subscriber(tmp_path, author):
    source = _live_node(tmp_path, "source")
    subscriber = _live_node(tmp_path, "subscriber")
    stop = threading.Event()
    thread = threading.Thread(
        target=lambda: subscriber.subscribe_to_peer(
            _ws_url(source), lambda post: None, stop),
        daemon=True)
    try:
        post = Post.create(author, "Soon retracted", "A body.")
        assert source.publish(post) and subscriber.publish(post)
        thread.start()
        time.sleep(0.5)  # let the hello/have/done exchange finish
        assert source.publish_retract(
            create_retract_statement(author, post.cid))
        deadline = time.time() + 10
        while time.time() < deadline:
            if subscriber.get_retract(post.cid) is not None:
                break
            time.sleep(0.1)
        assert subscriber.retract_cids() == [post.cid]
        assert subscriber.get_post(post.cid) is None
        assert subscriber.publish_status(post) == "refused"
    finally:
        stop.set()
        thread.join(timeout=5)
        source.stop()
        subscriber.stop()


def test_ws_replay_does_not_repush(tmp_path, author):
    node = _live_node(tmp_path, "n")
    try:
        with client_connect(f"{_ws_url(node)}/gossip") as conn:
            conn.send_text(_hello())
            _read_until_done(conn)
            conn.send_text(json.dumps({"type": "subscribe"}))
            time.sleep(0.5)  # let the subscription register

            first = Post.create(author, "First", "A body.")
            statement = create_retract_statement(author, first.cid)
            assert node.publish_retract(statement)
            pushed = json.loads(conn.recv_text(timeout=10))
            assert pushed["type"] == "retract"
            assert pushed["statement"]["cid"] == first.cid

            # A replay advances nothing, so it must not re-push:
            # the next message on the wire is the genuinely new
            # tombstone published after it.
            assert node.publish_retract(statement)  # already known
            second = Post.create(author, "Second", "A body.")
            assert node.publish_retract(
                create_retract_statement(author, second.cid))
            pushed = json.loads(conn.recv_text(timeout=10))
            assert pushed["type"] == "retract"
            assert pushed["statement"]["cid"] == second.cid
    finally:
        node.stop()


def test_ws_malformed_summaries_dropped_and_forged_refused(
        tmp_path, author):
    node = _live_node(tmp_path, "n")
    try:
        held = Post.create(author, "Held", "A body.")
        gone = Post.create(author, "Gone", "A body.")
        assert node.publish(held)
        assert node.publish_retract(
            create_retract_statement(author, gone.cid))
        stranger = Identity.generate()
        forged = create_retract_statement(author, held.cid).to_dict()
        forged["created_at"] += 1  # RID/signature break
        with client_connect(f"{_ws_url(node)}/gossip") as conn:
            conn.send_text(_hello(retracts=[
                # Every entry claims we already hold the
                # tombstone, and every entry is malformed:
                # dropped, never fatal, so the real tombstone
                # is still sent.
                gone.cid.upper(), "cs1-junk", 42, {"cid": gone.cid},
            ]))
            messages = _read_until_done(conn)
            kinds = [m["type"] for m in messages]
            assert kinds.count("retract") == 1
            assert messages[0]["retracts"] == [gone.cid]
            # A tampered tombstone and a stranger-signed one for
            # a held post are refused at the door, as over HTTP.
            conn.send_text(json.dumps(
                {"type": "retract", "statement": forged}))
            conn.send_text(json.dumps({
                "type": "retract",
                "statement": create_retract_statement(
                    stranger, held.cid).to_dict()}))
            conn.send_text(json.dumps({"type": "bye"}))
            ack = json.loads(conn.recv_text(timeout=10))
            assert ack == {"type": "stored", "new": 0}
        assert node.retract_cids() == [gone.cid]
        assert node.get_post(held.cid) is not None
    finally:
        node.stop()


def test_ws_older_peer_without_summaries_gets_none(tmp_path, author):
    node = _live_node(tmp_path, "n")
    try:
        post = Post.create(author, "Hello", "A plain post.")
        gone = Post.create(author, "Gone", "A body.")
        assert node.publish(post)
        assert node.publish_retract(
            create_retract_statement(author, gone.cid))
        # An older peer advertises only post CIDs: it still gets
        # posts, and no tombstones it never advertised for.
        with client_connect(f"{_ws_url(node)}/gossip") as conn:
            conn.send_text(json.dumps({"type": "hello", "cids": []}))
            messages = _read_until_done(conn)
            conn.send_text(json.dumps({"type": "bye"}))
            conn.recv_text(timeout=10)  # stored ack
        assert [m["type"] for m in messages] == ["have", "post", "done"]
    finally:
        node.stop()


def test_ws_tombstone_for_locally_deleted_post_still_replicates(
        tmp_path, author):
    source = _live_node(tmp_path, "source")
    target = _live_node(tmp_path, "target")
    holder = _live_node(tmp_path, "holder")
    try:
        post = Post.create(author, "Deleted here", "A body.")
        assert source.publish(post)
        assert target.publish(post) and holder.publish(post)
        # The source operator deleted the post locally before the
        # tombstone arrived; the target operator did the same.
        # The tombstone is the author's public statement, not the
        # deleted content, so it is stored and advertised anyway
        # (HTTP GET /retracts already lists it) — while a locally
        # deleted post with no tombstone advertises nothing.
        source.delete_content(post.cid)
        target.delete_content(post.cid)
        assert source.publish_retract(
            create_retract_statement(author, post.cid))
        target.sync_with_peer(_ws_url(source))
        assert target.retract_cids() == [post.cid]
        assert target.get_post(post.cid) is None
        # And the target re-advertises it onward to a holder.
        holder.sync_with_peer(_ws_url(target))
        assert holder.retract_cids() == [post.cid]
        assert holder.get_post(post.cid) is None
        assert holder.publish_status(post) == "refused"
    finally:
        source.stop()
        target.stop()
        holder.stop()


def test_ws_retract_summary_read_cap_and_session_send_cap(
        tmp_path, author, monkeypatch):
    node = _live_node(tmp_path, "n")
    try:
        posts = [Post.create(author, f"Post {i}", "A body.")
                 for i in range(3)]
        for post in posts:
            assert node.publish_retract(
                create_retract_statement(author, post.cid))
        # Read cap: a summary list past 2,000 entries is truncated
        # before validation, so a real CID listed after 2,000 junk
        # entries does not suppress its tombstone.
        with client_connect(f"{_ws_url(node)}/gossip") as conn:
            conn.send_text(_hello(
                retracts=["cs1-junk"] * 2000 + [posts[0].cid]))
            messages = _read_until_done(conn)
            conn.send_text(json.dumps({"type": "bye"}))
            conn.recv_text(timeout=10)  # stored ack
        sent = [m["statement"]["cid"] for m in messages
                if m["type"] == "retract"]
        assert sorted(sent) == sorted(p.cid for p in posts)
        # Session send cap: at most the capped number of
        # tombstones travel in one session; the next continues.
        monkeypatch.setattr(
            "cypherstack.node.MAX_WS_RETRACTS_PER_SESSION", 2)
        with client_connect(f"{_ws_url(node)}/gossip") as conn:
            conn.send_text(_hello())
            messages = _read_until_done(conn)
            conn.send_text(json.dumps({"type": "bye"}))
            conn.recv_text(timeout=10)  # stored ack
        sent = [m for m in messages if m["type"] == "retract"]
        assert len(sent) == 2
    finally:
        node.stop()
