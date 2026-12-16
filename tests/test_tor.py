"""Tests for Tor onion-service support (v0.2): SOCKS5 tunnelling,
.onion peer gossip, fail-closed behaviour, and /info reporting.

Run with:  .venv/bin/python -m pytest tests/ -v

Tor itself is not installed on this machine and is never started by
these tests. A small in-process SOCKS5 proxy stands in for the Tor
daemon: it performs a real SOCKS5 handshake and forwards the tunnel
to a local node, exactly as Tor would forward it to the onion
service — the only difference is that the test proxy maps the
.onion hostname to 127.0.0.1 instead of resolving it through the
Tor network.
"""

import json
import socket
import threading
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

import pytest

from cypherstack.directory import PeerDirectory
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode, publish_post
from cypherstack.post import Post
from cypherstack.tor import (Socks5Error, is_onion_host, is_onion_url,
                             open_via_socks5, parse_proxy, socks5_connect)

# A realistic-looking v3 onion address (56 base32 chars). It does not
# exist; the fake proxy maps it to a local node.
ONION_HOST = "a" * 56 + ".onion"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise OSError("connection closed")
        data += chunk
    return data


class FakeSocks5Proxy:
    """A minimal SOCKS5 proxy (RFC 1928, no-auth) for tests.

    Accepts CONNECT and forwards the tunnel to 127.0.0.1:<port> —
    standing in for Tor, which would resolve the .onion name and
    connect to the hidden service. Every CONNECT target is recorded
    in ``requests`` so tests can prove the .onion name was sent to
    the proxy, not to a clearnet DNS resolver. Set ``fail_reply`` to
    a SOCKS5 reply code (e.g. 0x05) to refuse connections.
    """

    def __init__(self):
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(32)
        self.port = self._sock.getsockname()[1]
        self.requests: list[tuple[str, int]] = []
        self.fail_reply: int | None = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def address(self) -> str:
        return f"127.0.0.1:{self.port}"

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass

    def wait_for_request(self, timeout: float = 5.0) -> bool:
        """Wait until at least one CONNECT arrived. Returns success."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.requests:
                return True
            time.sleep(0.02)
        return False

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                self._sock.settimeout(0.2)
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(client,),
                             daemon=True).start()

    def _handle(self, client: socket.socket) -> None:
        target = None
        try:
            version, nmethods = _recv_exact(client, 2)
            methods = _recv_exact(client, nmethods)
            if version != 5 or 0x00 not in methods:
                client.sendall(bytes([5, 0xFF]))
                return
            client.sendall(bytes([5, 0x00]))
            version, cmd, _rsv, atyp = _recv_exact(client, 4)
            if version != 5 or cmd != 0x01:
                client.sendall(bytes([5, 0x07, 0, 1, 0, 0, 0, 0, 0, 0]))
                return
            if atyp == 0x01:
                host = socket.inet_ntoa(_recv_exact(client, 4))
            elif atyp == 0x03:
                length = _recv_exact(client, 1)[0]
                host = _recv_exact(client, length).decode("idna")
            elif atyp == 0x04:
                host = socket.inet_ntop(socket.AF_INET6,
                                        _recv_exact(client, 16))
            else:
                client.sendall(bytes([5, 0x08, 0, 1, 0, 0, 0, 0, 0, 0]))
                return
            port = int.from_bytes(_recv_exact(client, 2), "big")
            self.requests.append((host, port))
            if self.fail_reply is not None:
                client.sendall(bytes([5, self.fail_reply, 0, 1,
                                      0, 0, 0, 0, 0, 0]))
                return
            # Test double for Tor's resolution: the hidden service
            # lives on this machine, so connect to localhost.
            target = socket.create_connection(("127.0.0.1", port), timeout=5)
            client.sendall(bytes([5, 0, 0, 1, 127, 0, 0, 1])
                           + port.to_bytes(2, "big"))
            self._relay(client, target)
        except (OSError, ValueError):
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            if target is not None:
                try:
                    target.close()
                except OSError:
                    pass

    @staticmethod
    def _relay(a: socket.socket, b: socket.socket) -> None:
        def _copy(src: socket.socket, dst: socket.socket) -> None:
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t1 = threading.Thread(target=_copy, args=(a, b), daemon=True)
        t2 = threading.Thread(target=_copy, args=(b, a), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()


@pytest.fixture()
def proxy():
    fake = FakeSocks5Proxy()
    yield fake
    fake.stop()


@pytest.fixture()
def author():
    return Identity.generate()


# ---------------------------------------------------------------------------
# Address detection and proxy parsing
# ---------------------------------------------------------------------------

def test_is_onion_host():
    assert is_onion_host("abc.onion")
    assert is_onion_host("ABC.ONION")  # case-insensitive
    assert is_onion_host(ONION_HOST)
    assert not is_onion_host("example.com")
    assert not is_onion_host("onion.example.com")
    assert not is_onion_host("")
    assert not is_onion_host(None)


def test_is_onion_url():
    assert is_onion_url(f"http://{ONION_HOST}:8777")
    assert is_onion_url(f"https://{ONION_HOST}/posts")
    assert not is_onion_url("http://127.0.0.1:8777")
    assert not is_onion_url("not a url")


def test_parse_proxy():
    assert parse_proxy("127.0.0.1:9050") == ("127.0.0.1", 9050)
    assert parse_proxy("localhost:9150") == ("localhost", 9150)
    assert parse_proxy("[::1]:9050") == ("::1", 9050)
    assert parse_proxy("  127.0.0.1:9050  ") == ("127.0.0.1", 9050)


def test_parse_proxy_rejects_bad_values():
    for bad in ("", "127.0.0.1", "127.0.0.1:", "127.0.0.1:abc",
                "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:9050:1",
                ":9050"):
        with pytest.raises(ValueError, match="proxy"):
            parse_proxy(bad)


# ---------------------------------------------------------------------------
# SOCKS5 handshake, through the fake proxy
# ---------------------------------------------------------------------------

def test_socks5_connect_tunnels_http(proxy, tmp_path):
    """A raw socket through the proxy speaks HTTP to a local node,
    and the proxy saw the .onion hostname (it was never resolved
    locally — the test double is what maps it to 127.0.0.1)."""
    node = VolunteerNode("onion-node", tmp_path / "data", port=_free_port())
    try:
        node.serve()
        sock = socks5_connect("127.0.0.1", proxy.port,
                              ONION_HOST, node.port, timeout=5)
        try:
            sock.sendall(
                f"GET /info HTTP/1.1\r\nHost: {ONION_HOST}:{node.port}\r\n"
                f"Connection: close\r\n\r\n".encode("utf-8"))
            raw = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw += chunk
        finally:
            sock.close()
        assert b"200" in raw.split(b"\r\n", 1)[0]
        assert b'"onion-node"' in raw
        assert proxy.wait_for_request()
        assert proxy.requests == [(ONION_HOST, node.port)]
    finally:
        node.stop()


def test_socks5_connect_refused_by_proxy(proxy):
    proxy.fail_reply = 0x05  # connection refused
    with pytest.raises(Socks5Error, match="refused"):
        socks5_connect("127.0.0.1", proxy.port,
                       ONION_HOST, 8777, timeout=5)


def test_socks5_connect_proxy_unreachable():
    dead_port = _free_port()  # nothing listening there
    with pytest.raises(OSError):
        socks5_connect("127.0.0.1", dead_port, ONION_HOST, 8777, timeout=5)


def test_open_via_socks5_returns_response(proxy, tmp_path):
    node = VolunteerNode("onion-node", tmp_path / "data", port=_free_port())
    try:
        node.serve()
        with open_via_socks5(f"http://{ONION_HOST}:{node.port}/info",
                             proxy=("127.0.0.1", proxy.port),
                             timeout=5) as resp:
            info = json.loads(resp.read().decode("utf-8"))
        assert info["node"] == "onion-node"
        assert proxy.requests == [(ONION_HOST, node.port)]
    finally:
        node.stop()


# ---------------------------------------------------------------------------
# Node gossip with .onion peers
# ---------------------------------------------------------------------------

def test_gossip_with_onion_peer_via_tor(proxy, tmp_path, author):
    """The headline case: a post published to an onion-service node
    is pulled by a peer that reaches it only through Tor."""
    a = VolunteerNode("a", tmp_path / "a", port=_free_port())
    b = VolunteerNode("b", tmp_path / "b", port=_free_port(),
                      tor_proxy=proxy.address)
    try:
        a.serve()
        b.serve()
        post = Post.create(author, "Over Tor",
                           "No exit node, no real IP anywhere.")
        assert a.publish(post)
        onion_url = f"http://{ONION_HOST}:{a.port}"
        b.add_peer(onion_url)
        assert b.sync_with_peer(onion_url) == 1
        assert b.get_post(post.cid).body == "No exit node, no real IP anywhere."
        # Six requests through the proxy: the /posts listing, then
        # the /post/<cid> fetch, then the /tips listing (v0.4: tip
        # profiles replicate over HTTP gossip like posts), then the
        # /encrypted listing (v0.4: encrypted envelopes replicate the
        # same way), then the /revocations listing (key revocation
        # statements replicate the same way), then the /retracts
        # listing (spec v1: signed retract tombstones replicate the
        # same way) — all six addressed to the .onion name, never to
        # clearnet DNS.
        assert proxy.requests == [(ONION_HOST, a.port)] * 6
    finally:
        a.stop()
        b.stop()


def test_onion_peer_without_proxy_fails_closed(tmp_path, author):
    """No Tor proxy means the .onion peer is unreachable — sync
    returns 0 and nothing is fetched, instead of the name leaking
    to a clearnet DNS resolver."""
    a = VolunteerNode("a", tmp_path / "a", port=_free_port())
    b = VolunteerNode("b", tmp_path / "b", port=_free_port())
    try:
        a.serve()
        b.serve()
        post = Post.create(author, "Hidden", "You cannot reach me.")
        assert a.publish(post)
        onion_url = f"http://{ONION_HOST}:{a.port}"
        assert b.sync_with_peer(onion_url) == 0
        assert b.get_post(post.cid) is None
    finally:
        a.stop()
        b.stop()


def test_onion_peer_with_dead_proxy_fails_closed(tmp_path, author):
    dead = f"127.0.0.1:{_free_port()}"  # nothing listening there
    a = VolunteerNode("a", tmp_path / "a", port=_free_port())
    b = VolunteerNode("b", tmp_path / "b", port=_free_port(),
                      tor_proxy=dead)
    try:
        a.serve()
        b.serve()
        post = Post.create(author, "Hidden", "Tor is down today.")
        assert a.publish(post)
        assert b.sync_with_peer(f"http://{ONION_HOST}:{a.port}") == 0
        assert b.get_post(post.cid) is None
    finally:
        a.stop()
        b.stop()


def test_publish_post_to_onion_node_via_tor(proxy, tmp_path, author):
    a = VolunteerNode("a", tmp_path / "a", port=_free_port())
    try:
        a.serve()
        post = Post.create(author, "Posted via Tor", "Anonymous byline.")
        assert publish_post(f"http://{ONION_HOST}:{a.port}", post,
                            tor_proxy=proxy.address)
        assert a.get_post(post.cid) is not None
        # Two CONNECTs, both to the .onion name through the proxy:
        # the publish POST and the read-back that confirms the node
        # holds the exact post (the door's answer alone cannot, as
        # a silent local-policy drop answers the same).
        assert proxy.requests == [(ONION_HOST, a.port)] * 2
    finally:
        a.stop()


def test_publish_post_to_onion_node_without_proxy_fails(tmp_path, author):
    a = VolunteerNode("a", tmp_path / "a", port=_free_port())
    try:
        a.serve()
        post = Post.create(author, "Nowhere", "No Tor, no publish.")
        assert publish_post(f"http://{ONION_HOST}:{a.port}", post) is False
        assert a.get_post(post.cid) is None
    finally:
        a.stop()


def test_clearnet_peer_unaffected_by_tor_proxy(proxy, tmp_path, author):
    """Configuring Tor must not break the existing clearnet network:
    plain peers still sync directly, not through the proxy."""
    a = VolunteerNode("a", tmp_path / "a", port=_free_port())
    b = VolunteerNode("b", tmp_path / "b", port=_free_port(),
                      tor_proxy=proxy.address)
    try:
        a.serve()
        b.serve()
        post = Post.create(author, "Clearnet", "Still works.")
        assert publish_post(a.base_url, post)
        b.add_peer(a.base_url)
        assert b.sync_with_peer(a.base_url) == 1
        assert proxy.requests == []  # the proxy was never used
    finally:
        a.stop()
        b.stop()


def test_directory_with_onion_peer_loads_into_node(proxy, tmp_path):
    """A signed directory may list .onion peers; a node with Tor
    configured adopts them like any other peer."""
    maintainer = Identity.generate()
    onion_url = f"http://{ONION_HOST}:8777"
    directory = PeerDirectory.create(
        maintainer, [onion_url, "http://203.0.113.10:8777"])
    node = VolunteerNode("n", tmp_path, tor_proxy=proxy.address)
    assert node.load_directory(directory) == 2
    assert onion_url in node.peers


# ---------------------------------------------------------------------------
# Configuration and /info
# ---------------------------------------------------------------------------

def test_node_rejects_bad_tor_config(tmp_path):
    with pytest.raises(ValueError, match="proxy"):
        VolunteerNode("n", tmp_path, tor_proxy="127.0.0.1")
    with pytest.raises(ValueError, match="onion"):
        VolunteerNode("n", tmp_path, onion_address="example.com")


def test_info_reports_tor_and_onion_address(proxy, tmp_path):
    node = VolunteerNode("onion-node", tmp_path / "data", port=_free_port(),
                         tor_proxy=proxy.address,
                         onion_address=ONION_HOST)
    assert node.tor_enabled
    assert node.onion_url == f"http://{ONION_HOST}:{node.port}"
    try:
        node.serve()
        with urlopen(f"{node.base_url}/info", timeout=5) as resp:
            info = json.loads(resp.read().decode("utf-8"))
        assert info["tor"] is True
        assert info["onion_address"] == ONION_HOST
        assert info["onion_url"] == f"http://{ONION_HOST}:{node.port}"
    finally:
        node.stop()


def test_info_reports_no_tor_by_default(tmp_path):
    node = VolunteerNode("plain-node", tmp_path / "data", port=_free_port())
    assert not node.tor_enabled
    assert node.onion_url is None
    try:
        node.serve()
        with urlopen(f"{node.base_url}/info", timeout=5) as resp:
            info = json.loads(resp.read().decode("utf-8"))
        assert info["tor"] is False
        assert "onion_address" not in info
    finally:
        node.stop()
