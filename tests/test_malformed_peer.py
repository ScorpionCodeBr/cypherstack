"""Malformed peer input must never crash a node or a gossip round.

Peer JSON is untrusted. A listing that is a JSON list instead of an
object, a ``cids`` list holding unhashable items, a WebSocket message
that is not an object, or a POST with a non-numeric / negative
Content-Length used to raise AttributeError / TypeError / ValueError
out of the sync, the gossip handler, or the HTTP handler — one hostile
or broken peer could kill a whole gossip round (every other peer
included) and drop the connection with a traceback. ``verify()`` also
claimed "False for any failure" while crashing on wrong-typed fields.

Run with: .venv/bin/python -m pytest tests/ -v
"""

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cypherstack.directory import PeerDirectory
from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.tips import TipProfile
from cypherstack.websocket import client_connect


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def author():
    return Identity.generate()


def _hostile_peer(bodies: dict[str, bytes]) -> str:
    """A fake peer serving fixed raw bodies per path."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = bodies.get(self.path, b"{}")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}"


def _live_node(tmp_path, name):
    node = VolunteerNode(name, tmp_path / name, port=_free_port())
    node.serve()
    return node


# -- HTTP gossip listings ----------------------------------------------------

def test_sync_survives_non_object_post_listing(tmp_path):
    node = VolunteerNode("b", tmp_path / "b", port=_free_port())
    for body in (b"[]", b'"hello"', b"42", b"null", b"{not json"):
        peer = _hostile_peer({"/posts": body})
        assert node.sync_with_peer(peer) == 0


def test_sync_survives_unhashable_and_mixed_cids(tmp_path):
    node = VolunteerNode("b", tmp_path / "b", port=_free_port())
    listing = json.dumps(
        {"cids": [{"x": 1}, ["y"], 42, None, "cs1-missing"]}).encode()
    peer = _hostile_peer({"/posts": listing,
                          "/post/cs1-missing": b"[]"})
    assert node.sync_with_peer(peer) == 0
    # cids that is not a list at all (a string would iterate per char)
    peer = _hostile_peer({"/posts": b'{"cids": "cs1-abc"}'})
    assert node.sync_with_peer(peer) == 0


def test_sync_survives_non_object_tips_and_encrypted_listings(
        tmp_path, author):
    good = _live_node(tmp_path, "good")
    try:
        good.publish(Post.create(author, "Real", "A real post."))
        hostile = _hostile_peer({"/posts": b'{"cids": []}',
                                 "/tips": b"[]",
                                 "/encrypted": b'{"cids": [{"x": 1}]}'})
        node = VolunteerNode("b", tmp_path / "b", port=_free_port())
        node.add_peer(hostile)
        node.add_peer(good.base_url)
        results = node.gossip()  # the hostile peer must not kill the round
        assert results[hostile] == 0
        assert results[good.base_url] == 1
    finally:
        good.stop()


def test_sync_survives_non_object_post_body(tmp_path, author):
    post = Post.create(author, "Real", "A real post.")
    peer = _hostile_peer({
        "/posts": json.dumps({"cids": [post.cid]}).encode(),
        f"/post/{post.cid}": b"[]",
        "/tips": b'{"authors": []}',
        "/encrypted": b'{"cids": []}',
    })
    node = VolunteerNode("b", tmp_path / "b", port=_free_port())
    assert node.sync_with_peer(peer) == 0
    assert node.post_count() == 0


# -- HTTP POST ingress ---------------------------------------------------------

def _raw_post(port: int, headers: bytes, body: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(b"POST /post HTTP/1.1\r\nHost: x\r\n" + headers
                     + b"\r\n" + body)
        return sock.recv(4096)


def test_post_with_bad_content_length_gets_400_not_a_crash(
        tmp_path, author):
    node = _live_node(tmp_path, "a")
    try:
        for header in (b"Content-Length: banana\r\n",
                       b"Content-Length: -1\r\n",
                       b"Content-Length: 1.5\r\n"):
            response = _raw_post(node.port, header, b"{}")
            assert b"400" in response.split(b"\r\n", 1)[0], response
        # Non-object JSON body is a clean 400 too, and the node still works.
        response = _raw_post(node.port, b"Content-Length: 2\r\n", b"[]")
        assert b"400" in response.split(b"\r\n", 1)[0]
        post = Post.create(author, "Real", "A real post.")
        body = post.to_json().encode()
        response = _raw_post(
            node.port,
            f"Content-Length: {len(body)}\r\n".encode(), body)
        assert b"200" in response.split(b"\r\n", 1)[0]
        assert node.post_count() == 1
    finally:
        node.stop()


# -- WebSocket gossip ----------------------------------------------------------

def test_ws_hello_must_be_an_object(tmp_path):
    node = _live_node(tmp_path, "a")
    try:
        conn = client_connect(f"ws://127.0.0.1:{node.port}/gossip",
                              timeout=5)
        conn.send_text("[]")  # not an object: clean close, no crash
        assert conn.recv_text(timeout=5) is None
        conn.close()
        # Node is unharmed: a well-formed sync still works.
        other = VolunteerNode("b", tmp_path / "b", port=_free_port())
        assert other.sync_with_peer(f"ws://127.0.0.1:{node.port}") == 0
    finally:
        node.stop()


def test_ws_nonsense_message_is_ignored_then_bye_acks(tmp_path, author):
    node = _live_node(tmp_path, "a")
    try:
        node.publish(Post.create(author, "Real", "A real post."))
        conn = client_connect(f"ws://127.0.0.1:{node.port}/gossip",
                              timeout=5)
        conn.send_text(json.dumps(
            {"type": "hello", "cids": [{"x": 1}, 42]}))
        kinds = []
        while True:
            message = json.loads(conn.recv_text(timeout=5))
            kinds.append(message["type"])
            if message["type"] == "done":
                break
        assert kinds == ["have", "post", "done"]
        conn.send_text("[]")          # nonsense: ignored, session lives
        conn.send_text('"bye"')       # also not an object
        conn.send_text(json.dumps({"type": "bye"}))
        ack = json.loads(conn.recv_text(timeout=5))
        assert ack == {"type": "stored", "new": 0}
        conn.close()
    finally:
        node.stop()


# -- verify() is total ---------------------------------------------------------

def test_verify_returns_false_for_wrong_typed_fields(author):
    post = Post.create(author, "Real", "A real post.")
    for field, value in (("author", 123), ("title", None), ("body", []),
                         ("created_at", "soon"), ("tags", "x"),
                         ("cid", 42), ("signature", None)):
        broken = Post.from_dict(post.to_dict())
        setattr(broken, field, value)
        assert broken.verify() is False, field

    profile = TipProfile.create(
        author, [{"network": "bitcoin",
                  "address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"}])
    for field, value in (("author", 123), ("tid", None),
                         ("signature", 42)):
        broken = TipProfile.from_dict(profile.to_dict())
        setattr(broken, field, value)
        assert broken.verify() is False, field

    envelope, _key = EncryptedPost.create(author, "Locked", "secret body")
    for field, value in (("author", 123), ("cid", None),
                         ("signature", [])):
        broken = EncryptedPost.from_dict(envelope.to_dict())
        setattr(broken, field, value)
        assert broken.verify() is False, field

    directory = PeerDirectory.create(author, ["https://node.example"])
    for field, value in (("maintainer", 123), ("peers", "https://x"),
                         ("peers", [{"x": 1}]), ("directory_id", None)):
        broken = PeerDirectory.from_dict(directory.to_dict())
        setattr(broken, field, value)
        assert broken.verify() is False, field


def test_from_json_rejects_non_object():
    for cls in (Post, TipProfile, EncryptedPost, PeerDirectory):
        with pytest.raises(ValueError):
            cls.from_json("[]")


def test_node_starts_with_non_object_files_on_disk(tmp_path):
    data = tmp_path / "a"
    (data / "tips").mkdir(parents=True)
    (data / "encrypted").mkdir(parents=True)
    (data / "tips" / "broken.json").write_text("[]", encoding="utf-8")
    (data / "encrypted" / "broken.json").write_text("42", encoding="utf-8")
    (data / "cs1-broken.json").write_text("[]", encoding="utf-8")
    node = VolunteerNode("a", data, port=_free_port())
    assert node.post_count() == 0
    assert node.tip_authors() == []
    assert node.encrypted_count() == 0
    assert node.load_directory_json("[]") == 0
