"""Tests for WebSocket gossip (v0.2): RFC 6455 framing, the /gossip
endpoint, ws:// and wss:// sync, live push subscriptions, and
fail-closed behaviour.

Run with:  .venv/bin/python -m pytest tests/ -v

No real WebSocket library is used anywhere: the framing lives in
``cypherstack/websocket.py`` (stdlib only) and these tests drive it
over real sockets — socketpairs for the framing unit tests, and two
live nodes for the end-to-end sync tests.
"""

import json
import shutil
import socket
import struct
import threading
import time
from pathlib import Path
from urllib.request import urlopen

import pytest

from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.tls import generate_self_signed_cert
from cypherstack.websocket import (CLOSE_MESSAGE_TOO_BIG,
                                   CLOSE_PROTOCOL_ERROR, MAX_MESSAGE_BYTES,
                                   WebSocketConnection, WebSocketError,
                                   client_connect, compute_accept)

OPENSSL = shutil.which("openssl") is not None
needs_openssl = pytest.mark.skipif(not OPENSSL,
                                   reason="openssl CLI not available")


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def author():
    return Identity.generate()


def _make_post(author, title="Hello, commons"):
    return Post.create(author, title, "A post that travels by WebSocket.",
                       tags=["test"])


def _live_node(tmp_path, name, port, **kwargs):
    node = VolunteerNode(name, tmp_path / name, port=port, **kwargs)
    node.serve()
    return node


@pytest.fixture()
def two_nodes(tmp_path):
    """Two live nodes serving on localhost. Yields (a, b); stops both."""
    port_a, port_b = _free_port(), _free_port()
    a = _live_node(tmp_path, "a", port_a)
    b = _live_node(tmp_path, "b", port_b)
    yield a, b
    a.stop()
    b.stop()


def _ws_url(node) -> str:
    return f"ws://127.0.0.1:{node.port}"


# ---------------------------------------------------------------------------
# Handshake
# ---------------------------------------------------------------------------

def test_compute_accept_rfc6455_vector():
    # The worked example from RFC 6455 §1.3.
    assert compute_accept("dGhlIHNhbXBsZSBub25jZQ==") == \
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="


def test_client_connect_rejects_non_ws_url():
    with pytest.raises(WebSocketError, match="not a WebSocket URL"):
        client_connect("http://127.0.0.1:8777/gossip")


def test_client_connect_rejects_non_101_response():
    # A plain TCP server that answers 200: the handshake must fail,
    # not silently downgrade to something else.
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def _answer():
        conn, _ = server.accept()
        conn.recv(4096)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        conn.close()
        server.close()

    threading.Thread(target=_answer, daemon=True).start()
    with pytest.raises(WebSocketError, match="did not switch protocols"):
        client_connect(f"ws://127.0.0.1:{port}/gossip")


# ---------------------------------------------------------------------------
# Framing over a socketpair
# ---------------------------------------------------------------------------

def _socketpair():
    client_sock, server_sock = socket.socketpair()
    client = WebSocketConnection(client_sock, mask=True)
    server = WebSocketConnection(server_sock, mask=False)
    return client, server


def test_text_round_trip_both_directions():
    client, server = _socketpair()
    try:
        client.send_text("hello from the client")
        assert server.recv_text(timeout=5) == "hello from the client"
        server.send_text("hello from the server")
        assert client.recv_text(timeout=5) == "hello from the server"
    finally:
        client.close()
        server.close()


def test_fragmented_message_is_reassembled():
    client, server = _socketpair()
    try:
        # Two raw frames: FIN=0 text "frag", then FIN=1 continuation "ment".
        def frame(fin, opcode, payload):
            header = bytes([fin | opcode, 0x80 | len(payload)])
            mask_key = b"\x01\x02\x03\x04"
            masked = bytes(b ^ mask_key[i % 4]
                           for i, b in enumerate(payload))
            return header + mask_key + masked

        client._sock.sendall(frame(0x00, 0x1, b"frag"))
        client._sock.sendall(frame(0x80, 0x0, b"ment"))
        assert server.recv_text(timeout=5) == "fragment"
    finally:
        client.close()
        server.close()


def test_long_message_uses_16_bit_length():
    client, server = _socketpair()
    try:
        text = "x" * 1000  # over the 125-byte short-length limit
        client.send_text(text)
        assert server.recv_text(timeout=5) == text
    finally:
        client.close()
        server.close()


def test_ping_is_answered_with_pong():
    client, server = _socketpair()
    try:
        # Send a raw ping from the client; the server's recv_text must
        # answer it and then return the text frame that follows.
        payload = b"are-you-there"
        header = bytes([0x89, 0x80 | len(payload)])
        mask_key = b"\x05\x06\x07\x08"
        masked = bytes(b ^ mask_key[i % 4]
                       for i, b in enumerate(payload))
        client._sock.sendall(header + mask_key + masked)
        client.send_text("after the ping")
        assert server.recv_text(timeout=5) == "after the ping"
        # The pong came back first: opcode 0xA, unmasked, same payload.
        first, second = client._sock.recv(2)
        assert first == 0x8A and second == len(payload)
        assert client._sock.recv(len(payload)) == payload
    finally:
        client.close()
        server.close()


def test_oversized_message_is_refused_with_1009():
    client, server = _socketpair()
    try:
        # Header only: claim a frame bigger than the 1 MiB limit.
        header = bytes([0x81, 0xFF]) + struct.pack(
            "!Q", MAX_MESSAGE_BYTES + 1)
        mask_key = b"\x01\x02\x03\x04"
        client._sock.sendall(header + mask_key)
        with pytest.raises(WebSocketError, match="exceeds"):
            server.recv_text(timeout=5)
        # The server refused with a close frame carrying code 1009.
        first, second = client._sock.recv(2)
        assert first == 0x88 and second == 2
        code = struct.unpack("!H", client._sock.recv(2))[0]
        assert code == CLOSE_MESSAGE_TOO_BIG
    finally:
        client.close()
        server.close()


def test_unmasked_client_frame_is_a_protocol_error():
    client, server = _socketpair()
    try:
        # A client frame without the mask bit: the server must refuse.
        client._sock.sendall(bytes([0x81, 0x05]) + b"hello")
        with pytest.raises(WebSocketError, match="unmasked"):
            server.recv_text(timeout=5)
    finally:
        client.close()
        server.close()


def test_masked_server_frame_is_a_protocol_error():
    client, server = _socketpair()
    try:
        # A server frame with the mask bit set: the client must refuse.
        server._sock.sendall(bytes([0x81, 0x85]) + b"\x01\x02\x03\x04"
                             + b"\x00" * 5)
        with pytest.raises(WebSocketError, match="masked"):
            client.recv_text(timeout=5)
    finally:
        client.close()
        server.close()


def test_close_handshake_returns_none():
    client, server = _socketpair()
    try:
        client.close()
        assert server.recv_text(timeout=5) is None
    finally:
        client.close()
        server.close()


def test_recv_timeout_raises_timeout_error():
    client, server = _socketpair()
    try:
        with pytest.raises(TimeoutError):
            server.recv_text(timeout=0.2)
    finally:
        client.close()
        server.close()


# ---------------------------------------------------------------------------
# Live nodes: ws:// gossip
# ---------------------------------------------------------------------------

def test_info_reports_websocket(two_nodes):
    a, _ = two_nodes
    with urlopen(f"http://127.0.0.1:{a.port}/info") as resp:
        info = json.loads(resp.read().decode("utf-8"))
    assert info["websocket"] is True


def test_plain_get_on_gossip_needs_upgrade(two_nodes):
    a, _ = two_nodes
    with pytest.raises(Exception) as excinfo:  # HTTP 426
        urlopen(f"http://127.0.0.1:{a.port}/gossip")
    assert "426" in str(excinfo.value)


def test_ws_sync_both_directions(two_nodes, author):
    a, b = two_nodes
    post_a = _make_post(author, "From A")
    post_b = _make_post(author, "From B")
    a.publish(post_a)
    b.publish(post_b)

    assert b.sync_with_peer(_ws_url(a)) == 1
    assert b.get_post(post_a.cid) is not None
    # The exchange is bidirectional in one round: A already received
    # B's post when B sent the posts A lacked, after "done".
    assert a.get_post(post_b.cid) is not None
    # A second round is a no-op: nothing new to copy.
    assert a.sync_with_peer(_ws_url(b)) == 0
    assert b.sync_with_peer(_ws_url(a)) == 0


def test_gossip_prefers_websocket_for_ws_peers(two_nodes, author):
    a, b = two_nodes
    a.publish(_make_post(author))
    b.add_peer(_ws_url(a))
    result = b.gossip()
    assert result == {_ws_url(a): 1}
    assert b.post_count() == 1


def test_ws_sync_to_unreachable_peer_returns_zero(two_nodes):
    _, b = two_nodes
    assert b.sync_with_peer(f"ws://127.0.0.1:{_free_port()}") == 0


def test_sync_with_unknown_scheme_returns_zero(two_nodes):
    _, b = two_nodes
    assert b.sync_with_peer("ftp://127.0.0.1:21") == 0


def test_tampered_post_over_websocket_is_rejected(two_nodes, author):
    a, b = two_nodes
    good = _make_post(author)
    a.publish(good)
    # A post whose body was altered after signing: valid CID format,
    # broken signature. Sent raw over the WebSocket.
    tampered = good.to_dict()
    tampered["body"] = "This body was altered after signing."
    with client_connect(f"{_ws_url(a)}/gossip") as conn:
        conn.send_text(json.dumps({"type": "hello", "cids": []}))
        conn.recv_text(timeout=5)  # have
        conn.recv_text(timeout=5)  # the good post
        conn.recv_text(timeout=5)  # done
        conn.send_text(json.dumps({"type": "post", "post": tampered}))
        conn.send_text(json.dumps({"type": "bye"}))
    assert a.post_count() == 1
    assert a.get_post(good.cid) is not None
    assert b.sync_with_peer(_ws_url(a)) == 1  # only the good post syncs


def test_live_subscription_pushes_new_posts(two_nodes, author):
    a, b = two_nodes
    received: list[Post] = []
    stop = threading.Event()
    thread = threading.Thread(
        target=lambda: b.subscribe_to_peer(
            _ws_url(a), received.append, stop),
        daemon=True)
    thread.start()
    try:
        time.sleep(0.5)  # let the hello/have/done exchange finish
        post = _make_post(author, "Published after subscribing")
        a.publish(post)
        deadline = time.time() + 5
        while not received and time.time() < deadline:
            time.sleep(0.1)
        assert len(received) == 1
        assert received[0].cid == post.cid
        assert received[0].verify()
    finally:
        stop.set()
        thread.join(timeout=5)
        assert not thread.is_alive()


def test_subscribe_syncs_existing_posts_first(two_nodes, author):
    a, b = two_nodes
    post = _make_post(author)
    a.publish(post)
    received: list[Post] = []
    stop = threading.Event()
    thread = threading.Thread(
        target=lambda: b.subscribe_to_peer(
            _ws_url(a), received.append, stop),
        daemon=True)
    thread.start()
    try:
        time.sleep(0.5)
        assert b.get_post(post.cid) is not None  # synced on subscribe
        # And a later publish still arrives live.
        later = _make_post(author, "Later post")
        a.publish(later)
        deadline = time.time() + 5
        while len(received) < 1 and time.time() < deadline:
            time.sleep(0.1)
        assert received and received[0].cid == later.cid
    finally:
        stop.set()
        thread.join(timeout=5)


def test_bad_hello_closes_the_session(two_nodes):
    a, _ = two_nodes
    with client_connect(f"{_ws_url(a)}/gossip") as conn:
        conn.send_text(json.dumps({"type": "hello"}))  # no cids list
        assert conn.recv_text(timeout=5) is None  # server closed (1002)


# ---------------------------------------------------------------------------
# wss:// gossip (TLS-wrapped WebSocket)
# ---------------------------------------------------------------------------

@needs_openssl
def test_wss_sync_with_self_signed_cert(tmp_path, author):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    generate_self_signed_cert(cert, key)
    port = _free_port()
    secure = VolunteerNode("secure", tmp_path / "secure", port=port,
                           tls_cert=cert, tls_key=key)
    secure.serve(host="localhost")
    plain = VolunteerNode("plain", tmp_path / "plain",
                          port=_free_port(), tls_cafile=cert)
    plain.serve()
    try:
        post = _make_post(author, "Over wss")
        secure.publish(post)
        assert plain.sync_with_peer(f"wss://localhost:{port}") == 1
        assert plain.get_post(post.cid) is not None
    finally:
        secure.stop()
        plain.stop()


@needs_openssl
def test_wss_sync_fails_closed_without_trust(tmp_path, author):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    generate_self_signed_cert(cert, key)
    port = _free_port()
    secure = VolunteerNode("secure", tmp_path / "secure", port=port,
                           tls_cert=cert, tls_key=key)
    secure.serve(host="localhost")
    untrusting = VolunteerNode("plain", tmp_path / "plain",
                               port=_free_port())
    untrusting.serve()
    try:
        secure.publish(_make_post(author))
        # No cafile: the self-signed peer is untrusted, sync nothing.
        assert untrusting.sync_with_peer(f"wss://localhost:{port}") == 0
        assert untrusting.post_count() == 0
    finally:
        secure.stop()
        untrusting.stop()
