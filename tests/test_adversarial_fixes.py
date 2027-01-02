"""Regression tests for the internal adversarial review of 2026-12-15.

Each test reproduces the reviewer's executed proof for its finding
(F1-F9) and pins the fix. This was an internal review, not an
independent one; these tests keep the holes it found closed.

Run with:  .venv/bin/python -m pytest tests/test_adversarial_fixes.py -v
"""

import json
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

import cypherstack.node as node_module
from cypherstack.antispam import AdmissionPolicy
from cypherstack.directory import PeerDirectory, compute_directory_id
from cypherstack.encrypted import EncryptedPost
from cypherstack.encrypted import compute_cid as envelope_cid
from cypherstack.feed import Feed
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post, compute_cid
from cypherstack.publication import (render_atom, render_post_page,
                                     render_publication_page, render_rss)
from cypherstack.store import ContentStore
from cypherstack.tips import TipAddress, TipProfile, compute_tid
from cypherstack.websocket import (MAX_MESSAGE_BYTES, WebSocketConnection,
                                   WebSocketError)

BTC = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def author():
    return Identity.generate()


def _crafted_post(identity, **overrides) -> Post:
    """A correctly signed post that bypasses Post.create's guards,
    the way an attacker with their own key would build it."""
    fields = {
        "author": identity.public_key_hex,
        "title": "Crafted",
        "body": "body",
        "created_at": int(time.time()),
        "tags": [],
    }
    fields.update(overrides)
    post = Post(**fields)
    post.cid = compute_cid(post._unsigned_payload())
    post.signature = identity.sign(post.cid.encode("utf-8")).hex()
    return post


def _crafted_envelope(author, **overrides) -> EncryptedPost:
    envelope, _key = EncryptedPost.create(author, "Locked", "secret")
    for key, value in overrides.items():
        setattr(envelope, key, value)
    envelope.cid = envelope_cid(envelope._unsigned_payload())
    envelope.signature = author.sign(envelope.cid.encode("utf-8")).hex()
    return envelope


def _crafted_tips(author, updated_at, address=BTC) -> TipProfile:
    profile = TipProfile(
        author=author.public_key_hex,
        addresses=[TipAddress(network="bitcoin", address=address)],
        updated_at=updated_at)
    profile.tid = compute_tid(profile._unsigned_payload())
    profile.signature = author.sign(profile.tid.encode("utf-8")).hex()
    return profile


def _crafted_directory(maintainer, peers, created_at, valid_until):
    directory = PeerDirectory(
        maintainer=maintainer.public_key_hex, peers=sorted(peers),
        created_at=created_at, valid_until=valid_until)
    directory.directory_id = compute_directory_id(
        directory._unsigned_payload())
    directory.signature = maintainer.sign(
        directory.directory_id.encode("utf-8")).hex()
    return directory


def _live_node(tmp_path, name="node"):
    node = VolunteerNode(name, tmp_path / name, port=_free_port())
    node.serve()
    return node


def _http(method, url, body=None):
    req = Request(url, data=body, method=method,
                  headers={"Content-Type": "application/json"})
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, resp.read()
    except HTTPError as exc:
        return exc.code, exc.read()


# -- F2: sync must not trust peer-listed identifiers -------------------------

def _fake_peer(bodies, hits):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            hits.append(self.path)
            body = bodies.get(self.path)
            if body is None and self.path.startswith("/post/"):
                body = b"{}"
            if body is None:
                self.send_response(404)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}", server


def test_f2_sync_validates_dedupes_and_caps_peer_listings(tmp_path, monkeypatch):
    monkeypatch.setattr(node_module, "MAX_SYNC_ITEMS", 50)
    missing = "cs1-" + "0" * 64
    listing = json.dumps({"cids": (
        ["../../info", "../tips", missing] * 200
        + [f"cs1-{i:064x}" for i in range(500)])}).encode()
    enc_listing = json.dumps({"cids": (
        ["cs1-enc-../../info"] * 50)}).encode()
    hits = []
    peer, server = _fake_peer({
        "/posts": listing,
        "/tips": b'{"authors": []}',
        "/encrypted": enc_listing,
    }, hits)
    try:
        node = VolunteerNode("b", tmp_path / "b", port=_free_port())
        assert node.sync_with_peer(peer) == 0
    finally:
        server.shutdown()
    post_hits = [h for h in hits if h.startswith("/post/")]
    # No traversal path was ever requested, the duplicated CID was
    # fetched once, and the round fetched at most the cap.
    assert all(".." not in h for h in hits)
    assert post_hits.count(f"/post/{missing}") == 1
    assert len(post_hits) <= 50
    assert not any(h.startswith("/encrypted/") for h in hits)


def test_f2_sync_refuses_oversized_listing_and_post(tmp_path, author):
    hits = []
    peer, server = _fake_peer({
        "/posts": b'{"cids": ["' + b"x" * (2 * 1024 * 1024) + b'"]}',
    }, hits)
    try:
        node = VolunteerNode("b", tmp_path / "b", port=_free_port())
        assert node.sync_with_peer(peer) == 0
        assert hits == ["/posts"]  # nothing fetched from the listing
    finally:
        server.shutdown()
    # A single post response over the byte bound is dropped whole.
    post = Post.create(author, "Real", "A real post.")
    hits = []
    peer, server = _fake_peer({
        "/posts": json.dumps({"cids": [post.cid]}).encode(),
        f"/post/{post.cid}": b"x" * (3 * 1024 * 1024),
        "/tips": b'{"authors": []}',
        "/encrypted": b'{"cids": []}',
    }, hits)
    try:
        assert node.sync_with_peer(peer) == 0
        assert node.post_count() == 0
    finally:
        server.shutdown()


# -- F3: WebSocket bounds -----------------------------------------------------

def _masked_frame(payload: bytes, opcode=0x1, fin=True) -> bytes:
    mask = b"\x01\x02\x03\x04"
    first = (0x80 if fin else 0) | opcode
    length = len(payload)
    if length < 126:
        header = bytes([first, 0x80 | length])
    elif length < 65536:
        header = bytes([first, 0x80 | 126]) + struct.pack("!H", length)
    else:
        header = bytes([first, 0x80 | 127]) + struct.pack("!Q", length)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return header + mask + masked


def test_f3_fragmented_message_cannot_exceed_cap():
    left, right = socket.socketpair()
    try:
        conn = WebSocketConnection(left, mask=False)
        fragment = b"x" * 900_000

        def send_fragments():
            try:
                right.sendall(_masked_frame(fragment, opcode=0x1, fin=False))
                for _ in range(5):
                    right.sendall(
                        _masked_frame(fragment, opcode=0x0, fin=False))
                right.sendall(_masked_frame(b"end", opcode=0x0, fin=True))
            except OSError:
                pass  # receiver refused and closed: the point

        sender = threading.Thread(target=send_fragments, daemon=True)
        sender.start()
        with pytest.raises(WebSocketError):
            conn.recv_text(timeout=5)
        sender.join(timeout=5)
    finally:
        left.close()
        right.close()
    # A fragmented message under the cap still reassembles.
    left, right = socket.socketpair()
    try:
        conn = WebSocketConnection(left, mask=False)
        right.sendall(_masked_frame(b"hel", opcode=0x1, fin=False))
        right.sendall(_masked_frame(b"lo", opcode=0x0, fin=True))
        assert conn.recv_text(timeout=5) == "hello"
        assert MAX_MESSAGE_BYTES == 1_048_576
    finally:
        left.close()
        right.close()


def test_f3_subscriber_queue_bounded_and_duplicate_not_repushed(
        tmp_path, author):
    # Author exempt from quota: this test floods one author on
    # purpose to prove the subscriber queue bound (anti-spam quota
    # is test_antispam.py). Since the spec v1 freeze the protocol
    # floor clamps disabled/looser caps, so exemption — the operator
    # trust decision the floor preserves — is the way to flood.
    node = VolunteerNode(
        "n", tmp_path / "n", port=_free_port(),
        admission_policy=AdmissionPolicy(
            exempt_authors=frozenset({author.public_key_hex})))
    subscriber = node._subscribe_ws()
    assert subscriber.maxsize == node_module.WS_SUBSCRIBER_QUEUE_SIZE
    post = Post.create(author, "Once", "only once")
    for _ in range(5):
        assert node.publish(post)
    assert subscriber.qsize() == 1  # duplicates are not re-pushed
    # A subscriber that never reads is dropped at the bound, with a
    # sentinel for its session thread, instead of growing forever.
    for i in range(node_module.WS_SUBSCRIBER_QUEUE_SIZE + 50):
        node.publish(Post.create(author, f"P{i}", "body"))
    assert subscriber not in node._ws_subscribers
    assert subscriber.qsize() <= node_module.WS_SUBSCRIBER_QUEUE_SIZE
    drained = []
    while not subscriber.empty():
        drained.append(subscriber.get_nowait())
    assert None in drained


# -- F4: deletion sticks under concurrency ------------------------------------

def test_f4_deny_wins_race_against_inflight_put(tmp_path, author):
    store = ContentStore(tmp_path / "store")
    started = threading.Event()
    release = threading.Event()

    class SlowPost(Post):
        def verify(self, now=None):
            started.set()
            release.wait(timeout=5)
            return super().verify(now)

    post = Post.create(author, "Delete me", "body")
    slow = SlowPost(**{**post.__dict__})
    result = {}
    thread = threading.Thread(
        target=lambda: result.setdefault("put", store.put(slow)))
    thread.start()
    assert started.wait(timeout=5)
    assert store.deny(post.cid)  # operator deletes mid-verification
    release.set()
    thread.join(timeout=5)
    assert result["put"] is False
    assert not store.has(post.cid)
    assert store.search("Delete") == []
    assert not (tmp_path / "store" / f"{post.cid}.json").exists()
    # Concurrent denies no longer collide on the tmp file.
    errors = []

    def deny_many():
        try:
            for i in range(25):
                store.deny("cs1-" + f"{i:064x}")
        except Exception as exc:  # noqa: BLE001 - collected for assert
            errors.append(exc)

    threads = [threading.Thread(target=deny_many) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert errors == []


# -- F1: size limits and ingress bounds ---------------------------------------

def test_f1_oversized_documents_do_not_verify(tmp_path, author):
    store = ContentStore(tmp_path / "store")
    cases = [
        _crafted_post(author, body="x" * (5 * 1024 * 1024)),
        _crafted_post(author, title="t" * 5000),
        _crafted_post(author, tags=[f"tag{i}" for i in range(100_000)]),
        _crafted_post(author, tags=["x" * 100_000]),
        _crafted_post(author, tags=["dup", "dup"]),
    ]
    for post in cases:
        assert post.verify() is False
        assert store.put(post) is False
    assert len(store) == 0
    envelope = _crafted_envelope(
        author, title="t" * (5 * 1024 * 1024),
        tags=["x" * 100_000] * 100)
    assert envelope.verify() is False
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    assert node.publish_encrypted(envelope) is False
    # The author-side constructors refuse the same shapes early.
    with pytest.raises(ValueError):
        Post.create(author, "t" * 5000, "body")
    with pytest.raises(ValueError):
        Post.create(author, "ok", "x" * (5 * 1024 * 1024))
    with pytest.raises(ValueError):
        EncryptedPost.create(author, "t" * 5000, "body")


def test_f1_http_body_cap_rate_limit_and_sync_cooldown(tmp_path, author):
    node = _live_node(tmp_path)
    try:
        # Declared 1 GB body: refused 413 without sending it.
        with socket.create_connection(("127.0.0.1", node.port),
                                      timeout=5) as sock:
            sock.sendall(
                b"POST /post HTTP/1.1\r\nHost: x\r\n"
                b"Content-Length: 1073741824\r\n\r\nx")
            response = sock.recv(4096)
        assert b"413" in response.split(b"\r\n", 1)[0]
        # Ingress rate limit counts attempts (the 413 above was one):
        # with a limit of 3, two posts pass and the next is 429.
        node.ingress_limit = 3
        statuses = []
        for i in range(3):
            post = Post.create(author, f"P{i}", "body")
            status, _ = _http("POST", f"{node.base_url}/post",
                              post.to_json().encode())
            statuses.append(status)
        assert statuses == [200, 200, 429]
        # /sync cannot be retriggered inside the cooldown.
        first, _ = _http("POST", f"{node.base_url}/sync", b"")
        second, _ = _http("POST", f"{node.base_url}/sync", b"")
        assert (first, second) == (200, 429)
    finally:
        node.stop()


def test_f1_sync_cooldown_allows_first_trigger_at_low_monotonic_uptime(
        tmp_path, monkeypatch):
    clock = {"now": 5.0}  # < SYNC_COOLDOWN_SECONDS (30.0), as on freshly booted VMs
    monkeypatch.setattr(node_module.time, "monotonic", lambda: clock["now"])
    node = _live_node(tmp_path)
    try:
        first, _ = _http("POST", f"{node.base_url}/sync", b"")
        second, _ = _http("POST", f"{node.base_url}/sync", b"")
        assert (first, second) == (200, 429)
        clock["now"] += node.sync_cooldown_seconds + 1.0
        third, _ = _http("POST", f"{node.base_url}/sync", b"")
        assert third == 200
    finally:
        node.stop()


# -- F7: tips/directory future-pinning and internal peers ---------------------

def test_f7_future_tips_cannot_pin_addresses(tmp_path, author):
    now = int(time.time())
    thief = _crafted_tips(author, now + 100 * 365 * 86_400)
    assert thief.verify() is False
    with pytest.raises(ValueError):
        TipProfile.create(
            author, [{"network": "bitcoin", "address": BTC}],
            updated_at=now + 100 * 365 * 86_400)
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    assert node.publish_tips(thief) is False
    legit = _crafted_tips(author, now)
    assert node.publish_tips(legit) is True
    assert node.get_tips(author.public_key_hex).tid == legit.tid


def test_f7_directory_refuses_internal_peers_and_absurd_validity(
        tmp_path, author, monkeypatch):
    now = int(time.time())
    internal = ["http://10.0.0.5:8777", "http://127.0.0.1:2379",
                "http://169.254.169.254", "http://[::1]:8777",
                "http://2130706433:8777", "http://localhost:8777"]
    for peer in internal:
        with pytest.raises(ValueError):
            PeerDirectory.create(author, [peer])
    crafted = _crafted_directory(
        author, internal, now, now + 100 * 365 * 86_400)
    assert crafted.verify() is False
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    assert node.load_directory(crafted) == 0
    assert node.peers == []
    # 100-year validity and 1,000 peers are refused even when signed.
    long_lived = _crafted_directory(
        author, ["https://node.example:8777"], now,
        now + 100 * 365 * 86_400)
    assert long_lived.verify() is False
    many = _crafted_directory(
        author, [f"https://n{i}.example:8777" for i in range(1000)],
        now, now + 86_400)
    assert many.verify() is False
    with pytest.raises(ValueError):
        PeerDirectory.create(author, ["https://node.example"],
                             valid_days=36500)
    # Peer cap and removal exist.
    monkeypatch.setattr(node_module, "MAX_NODE_PEERS", 2)
    assert node.add_peer("https://a.example:8777")
    assert node.add_peer("https://b.example:8777")
    assert node.add_peer("https://c.example:8777") is False
    assert node.remove_peer("https://a.example:8777") is True
    assert node.add_peer("https://c.example:8777")
    assert node.peers == ["https://b.example:8777",
                          "https://c.example:8777"]


# -- F8: author time cannot pin or crash --------------------------------------

def test_f8_future_post_refused_and_pages_survive(tmp_path, author):
    store = ContentStore(tmp_path / "store")
    future = _crafted_post(author, created_at=10**12)  # year 33658
    assert future.verify() is False
    assert store.put(future) is False
    negative = _crafted_post(author, created_at=-10**12)
    assert negative.verify() is False
    soon = _crafted_post(author, created_at=int(time.time()) + 3600)
    assert soon.verify() is True  # honest clock skew still works
    # Rendering an out-of-range date (e.g. stored before the bound)
    # must not raise: page, publication, RSS, and Atom all survive.
    legit = Post.create(author, "Legit", "body", created_at=1000)
    assert "date out of range" in render_post_page(future, "http://x")
    page = render_publication_page(
        author.public_key_hex, [legit, future], "http://x")
    assert "Legit" in page
    assert "Legit" in render_rss(
        author.public_key_hex, [legit, future], "http://x")
    assert "Legit" in render_atom(
        author.public_key_hex, [legit, future], "http://x")
    # Over HTTP the future post is refused at the door and the
    # author's page/feeds keep serving.
    node = _live_node(tmp_path)
    try:
        node.publish(legit)
        status, _ = _http("POST", f"{node.base_url}/post",
                          future.to_json().encode())
        assert status == 400
        for path in (f"/page/{legit.cid}",
                     f"/author/{author.public_key_hex}",
                     f"/author/{author.public_key_hex}/feed.xml",
                     f"/author/{author.public_key_hex}/atom.xml",
                     "/info"):
            status, _ = _http("GET", node.base_url + path)
            assert status == 200, path
    finally:
        node.stop()


# -- F5: denylist oracle --------------------------------------------------------

def test_f5_denied_post_gets_stored_response(tmp_path, author):
    node = _live_node(tmp_path)
    try:
        post = Post.create(author, "Court-ordered", "body")
        status, body = _http("POST", f"{node.base_url}/post",
                             post.to_json().encode())
        assert status == 200
        node.delete_post(post.cid)
        # Re-posting the denied (valid) post is indistinguishable
        # from posting a stored one; it is silently dropped.
        status2, body2 = _http("POST", f"{node.base_url}/post",
                               post.to_json().encode())
        assert (status2, body2) == (200, body)
        assert not node.store.has(post.cid)
        status, _ = _http("GET", f"{node.base_url}/post/{post.cid}")
        assert status == 404
        # A forgery still fails verification, as before.
        forged = _crafted_post(author, title="Forged")
        forged.body = "tampered"
        status, _ = _http("POST", f"{node.base_url}/post",
                          forged.to_json().encode())
        assert status == 400
    finally:
        node.stop()


# -- F9: canonical form ---------------------------------------------------------

def test_f9_identity_and_format_malleability_closed(tmp_path, author):
    upper = _crafted_post(author, author=author.public_key_hex.upper())
    assert upper.verify() is False
    spaced_key = " ".join(
        author.public_key_hex[i:i + 2]
        for i in range(0, 64, 2))
    spaced = _crafted_post(author, author=spaced_key)
    assert spaced.verify() is False
    versioned = _crafted_post(author)
    versioned.version = 999
    versioned.cid = compute_cid(versioned._unsigned_payload())
    versioned.signature = author.sign(
        versioned.cid.encode("utf-8")).hex()
    assert versioned.verify() is False
    assert _crafted_post(author, title="").verify() is False
    assert _crafted_post(author, body="").verify() is False
    good = Post.create(author, "Good", "body")
    data = good.to_dict()
    with pytest.raises(ValueError):
        Post.from_dict({**data, "extra": True})
    with pytest.raises(ValueError):
        Post.from_dict({**data, "created_at": float(data["created_at"])})
    with pytest.raises(ValueError):
        Post.from_dict({**data, "created_at": str(data["created_at"])})
    dup = ('{"version": 1, "author": "%s", "author": "%s"}'
           % (author.public_key_hex, author.public_key_hex))
    with pytest.raises(ValueError):
        Post.from_json(dup)
    # Reader-side normalisation: blocking/following the uppercase
    # spelling affects the canonical identity, and by_author finds it.
    feed = Feed()
    feed.block_author(author.public_key_hex.upper())
    assert feed.ingest(good)
    assert feed.entries(followed_only=False) == []
    store = ContentStore(tmp_path / "store")
    assert store.put(good)
    assert store.by_author(author.public_key_hex.upper()) == [good]
    assert store.by_author(spaced_key) == [good]
