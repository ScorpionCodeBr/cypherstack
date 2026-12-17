"""The 2026-12-17 rigorous-client review, as regressions.

A hidden technical client graded 0.2.0 "do not publish" and
executed the holes: request smuggling through every desktop
refusal (a cross-origin page flipped the network switch and added
its own peer), the embedded node open on loopback with CORS ``*``
(offline texts readable, signed spam injectable), HTTPS with an
empty trust store, peer redirects dialed into the LAN, ``.onion.``
past the Tor fail-closed check, and a switch-off that waited for a
slow peer and let its post land anyway. Each attack is replayed
here against the real servers and must now fail; the cheap
findings (loopback spellings, coded traversal, environment proxy,
corrupt settings, CSP, disk budget, launcher proof, installer
overlap) are pinned beside them.
"""

from __future__ import annotations

import http.client
import json
import shutil
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import URLError

import pytest

from cypherstack import __version__
from cypherstack import winlauncher as wl
from cypherstack.desktop import AppError, DesktopApp, validate_peer_url
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode, publish_post
from cypherstack.post import Post
from cypherstack.tls import generate_self_signed_cert, load_client_context
from cypherstack.tor import is_onion_host
from cypherstack.transport import open_peer
from cypherstack.websocket import WebSocketError, client_connect

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def make_app(tmp_path):
    web = tmp_path / "web"
    (web / "assets").mkdir(parents=True)
    (web / "index.html").write_text(
        '<!doctype html><title>CypherStack</title>'
        '<script type="module" src="/assets/app.js"></script>\n')
    (web / "assets" / "app.js").write_text("console.log(1)\n")
    apps = []

    def make(name="app", **kwargs):
        kwargs.setdefault("web_dir", web)
        kwargs.setdefault("port", 0)
        kwargs.setdefault("sync_interval", 300)
        app = DesktopApp(tmp_path / name, **kwargs)
        app.start()
        apps.append(app)
        return app

    yield make
    for app in apps:
        app.stop()


class Spy:
    """A peer-shaped HTTP server that records every hit."""

    def __init__(self, handler, tls=None):
        self.hits = []
        spy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _go(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                spy.hits.append((self.command, self.path))
                handler(self, body)

            do_GET = _go
            do_POST = _go

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        if tls is not None:
            self.srv.socket = tls.wrap_socket(self.srv.socket,
                                              server_side=True)
        threading.Thread(target=self.srv.serve_forever,
                         daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


def send(h, code, body, extra=None):
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    elif isinstance(body, str):
        body = body.encode()
    h.send_response(code)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(body)))
    for key, value in (extra or {}).items():
        h.send_header(key, value)
    h.end_headers()
    h.wfile.write(body)


def empty_peer(h, body):
    if h.path in ("/posts", "/encrypted", "/retracts"):
        send(h, 200, {"cids": []})
    elif h.path in ("/tips", "/revocations"):
        send(h, 200, {"authors": []})
    elif h.command == "POST":
        send(h, 200, {"stored": True})
    else:
        send(h, 404, {"error": "no"})


def raw(port, data, wait=2.0):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.sendall(data)
    sock.settimeout(wait)
    out = b""
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            out += chunk
    except (socket.timeout, ConnectionResetError):
        pass
    sock.close()
    return out


def call(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    result = (resp.status, dict(resp.getheaders()), resp.read())
    conn.close()
    return result


def wait_for(predicate, seconds=10.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


# -- C1: request smuggling ----------------------------------------------------


def test_no_desktop_refusal_can_be_smuggled_through(make_app):
    app = make_app()
    host = f"127.0.0.1:{app.port}"
    inner_body = b'{"action":"enable"}'
    inner = (f"POST /app/network HTTP/1.1\r\nHost: {host}\r\n"
             f"X-CypherStack-App: 1\r\nContent-Type: application/json\r\n"
             f"Content-Length: {len(inner_body)}\r\n\r\n").encode() \
        + inner_body

    def outer(first, extra="", length=None, body=inner):
        n = len(body) if length is None else length
        return (f"{first} HTTP/1.1\r\nHost: {host}\r\n{extra}"
                f"Content-Length: {n}\r\n\r\n").encode() + body

    attacks = {
        # Exactly a cross-origin fetch() simple request.
        "origin": outer("POST /post",
                        "Origin: https://evil.example\r\n"
                        "Content-Type: text/plain\r\n"),
        "host": (f"POST /post HTTP/1.1\r\nHost: evil.example\r\n"
                 f"Content-Length: {len(inner)}\r\n\r\n").encode() + inner,
        "missing app header": outer("POST /app/network"),
        "unknown app route": outer("POST /app/anything",
                                   "X-CypherStack-App: 1\r\n"),
        "unknown route": outer("POST /nope"),
        "413 control": outer("POST /app/network",
                             "X-CypherStack-App: 1\r\n", length=99999),
        "413 sync": outer("POST /sync", length=99999),
        "413 post": outer("POST /post", length=99999999),
        "get with body": outer("GET /app/network"),
        "head with body": outer("HEAD /"),
        "unimplemented method": outer("PUT /app/network"),
        "chunked": (f"POST /post HTTP/1.1\r\nHost: {host}\r\n"
                    f"Transfer-Encoding: chunked\r\n\r\n").encode()
        + f"{len(inner):x}\r\n".encode() + inner + b"\r\n0\r\n\r\n",
        "duplicated length": (
            f"POST /post HTTP/1.1\r\nHost: {host}\r\n"
            f"Content-Length: 0\r\nContent-Length: {len(inner)}\r\n"
            f"\r\n").encode() + inner,
        "negative length": outer("POST /post", length=-5),
    }
    for name, data in attacks.items():
        out = raw(app.port, data)
        assert out.count(b"HTTP/1.1") <= 1, (name, out)
        assert app.enabled is False, name
        assert app.network_status()["peers"] == [], name
    # And the real door still works afterwards.
    status, _, _ = call(app.port, "GET", "/app/network")
    assert status == 200


def test_smuggled_add_peer_and_enable_land_nothing(make_app):
    app = make_app()
    host = f"127.0.0.1:{app.port}"

    def forged(payload):
        body = json.dumps(payload).encode()
        return (f"POST /app/network HTTP/1.1\r\nHost: {host}\r\n"
                f"X-CypherStack-App: 1\r\n"
                f"Content-Length: {len(body)}\r\n\r\n").encode() + body

    smuggled = forged({"action": "add_peer",
                       "url": "http://attacker.example:8777"}) \
        + forged({"action": "enable"})
    out = raw(app.port, (
        f"POST /sync HTTP/1.1\r\nHost: {host}\r\n"
        f"Origin: https://evil.example\r\nContent-Type: text/plain\r\n"
        f"Content-Length: {len(smuggled)}\r\n\r\n").encode() + smuggled)
    assert b"403" in out.split(b"\r\n")[0]
    assert app.enabled is False
    assert app.network_status()["peers"] == []


def test_public_node_refusals_close_the_connection_too(tmp_path):
    node = VolunteerNode("public", tmp_path / "n", port=0)
    node.serve()
    node.port = node._server.server_address[1]
    try:
        spam = Post.create(Identity.generate(), "spam", "INJECTED")
        body = spam.to_json().encode()
        inner = (f"POST /post HTTP/1.1\r\nHost: 127.0.0.1:{node.port}\r\n"
                 f"Content-Type: application/json\r\n"
                 f"Content-Length: {len(body)}\r\n\r\n").encode() + body
        for first in ("POST /unknown", "GET /posts", "POST /sync",
                      "PUT /post", "OPTIONS /post"):
            length = 999999 if first == "POST /sync" else len(inner)
            raw(node.port, (
                f"{first} HTTP/1.1\r\nHost: 127.0.0.1:{node.port}\r\n"
                f"Content-Length: {length}\r\n\r\n").encode() + inner)
            assert node.post_count() == 0, first
        # A plain /sync body is consumed, never parsed onward.
        raw(node.port, (
            f"POST /sync HTTP/1.1\r\nHost: 127.0.0.1:{node.port}\r\n"
            f"Content-Length: {len(inner)}\r\n\r\n").encode() + inner)
        assert node.post_count() == 0
    finally:
        node.stop()


# -- C2: the embedded node is not an open door ---------------------------------


def test_embedded_node_needs_the_per_run_secret(make_app):
    app = make_app()
    mine = Post.create(Identity.generate(), "offline", "OFFLINE-TEXT")
    app.node.publish(mine)
    evil = {"Origin": "https://evil.example"}
    for method, path, body in (
            ("GET", "/posts", None), ("GET", f"/post/{mine.cid}", None),
            ("GET", "/info", None), ("GET", "/status.json", None),
            ("OPTIONS", "/post", None), ("POST", "/sync", b"{}")):
        status, headers, data = call(app.node.port, method, path,
                                     body, evil)
        assert status == 403, (method, path)
        assert "Access-Control-Allow-Origin" not in headers
        assert b"OFFLINE-TEXT" not in data
    spam = Post.create(Identity.generate(), "spam", "INJECTED")
    status, _, _ = call(app.node.port, "POST", "/post",
                        spam.to_json().encode(),
                        {**evil, "Content-Type": "application/json"})
    assert status == 403
    assert app.node.post_count() == 1
    # A guessed secret, and the real one under a foreign Host, fail.
    assert call(app.node.port, "GET", "/posts", headers={
        "X-CypherStack-Internal": "guessed"})[0] == 403
    assert call(app.node.port, "GET", "/posts", headers={
        "X-CypherStack-Internal": app._node_token,
        "Host": "evil.example"})[0] == 403
    # The secret is in no answer the app gives out.
    for path in ("/app/network", "/info", "/status.json", "/posts"):
        assert app._node_token.encode() not in call(app.port, "GET",
                                                    path)[2]
    # The guarded proxy still serves the reader, without CORS.
    status, headers, data = call(app.port, "GET", f"/post/{mine.cid}")
    assert status == 200 and b"OFFLINE-TEXT" in data
    assert "Access-Control-Allow-Origin" not in headers


def test_public_volunteer_node_stays_public(tmp_path):
    node = VolunteerNode("public", tmp_path / "n", port=0)
    node.serve()
    node.port = node._server.server_address[1]
    try:
        post = Post.create(Identity.generate(), "open", "PUBLIC")
        node.publish(post)
        status, headers, data = call(
            node.port, "GET", "/posts",
            headers={"Origin": "https://reader.example"})
        assert status == 200 and post.cid.encode() in data
        assert headers["Access-Control-Allow-Origin"] == "*"
        info = json.loads(call(node.port, "GET", "/info")[2])
        assert info["version"] == f"cypherstack/{__version__}"
    finally:
        node.stop()


# -- A1: HTTPS verifies against the system store -------------------------------


@pytest.mark.skipif(shutil.which("openssl") is None,
                    reason="openssl CLI not available")
def test_https_peer_works_without_a_cafile(tmp_path, monkeypatch,
                                           make_app):
    # The test CA goes in through SSL_CERT_FILE — the system-store
    # path OpenSSL itself reads — and no cafile is passed anywhere:
    # exactly the publicly-trusted reverse-proxy setup that used to
    # fail against an empty trust store.
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    generate_self_signed_cert(cert, key)
    assert len(load_client_context().get_ca_certs()) > 0
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    peer = Spy(empty_peer, tls=context)
    try:
        url = f"https://127.0.0.1:{peer.port}"
        with open_peer(f"{url}/posts", timeout=5) as resp:
            assert resp.status == 200
        app = make_app()
        app.apply_action({"action": "add_peer", "url": url})
        app.apply_action({"action": "enable"})
        status = app.apply_action({"action": "sync_now"})
        assert status["peers"][0]["last_error"] is None
        assert status["peers"][0]["last_sync"] is not None
    finally:
        peer.stop()


# -- A2/A3: redirects, environment proxy, .onion. -------------------------------


def test_peer_redirect_is_never_dialed(make_app):
    lan = Spy(lambda h, b: send(h, 200, {"cids": []}))

    def redirecting(h, body):
        if h.path == "/posts":
            send(h, 302, b"",
                 extra={"Location": f"{lan.url}/admin/segredo"})
        else:
            empty_peer(h, body)

    peer = Spy(redirecting)
    try:
        app = make_app()
        app.apply_action({"action": "add_peer", "url": peer.url})
        app.apply_action({"action": "enable"})
        status = app.apply_action({"action": "sync_now"})
        assert lan.hits == []  # the LAN service was never touched
        assert status["peers"][0]["last_error"] == "http_302"
        # The publish helpers obey the same rule.
        post = Post.create(Identity.generate(), "x", "y")
        assert publish_post(peer.url, post, timeout=5) is False
        assert lan.hits == []
    finally:
        peer.stop()
        lan.stop()


def test_environment_proxy_gets_no_vote(monkeypatch):
    proxy = Spy(lambda h, b: send(h, 200, {"cids": ["via-proxy"]}))
    peer = Spy(empty_peer)
    try:
        for name in ("http_proxy", "https_proxy", "HTTP_PROXY"):
            monkeypatch.setenv(name, proxy.url)
        with open_peer(f"{peer.url}/posts", timeout=5) as resp:
            assert json.loads(resp.read()) == {"cids": []}
        assert proxy.hits == []
    finally:
        peer.stop()
        proxy.stop()


def test_onion_trailing_dot_fails_closed_everywhere():
    assert is_onion_host("x.onion.") and is_onion_host("x.ONION..")
    for url in ("http://x.onion.", "http://x.ONION.:8777"):
        with pytest.raises(AppError):
            validate_peer_url(url, tor_proxy=None)
        with pytest.raises(URLError):
            open_peer(f"{url}/posts", timeout=2)
    with pytest.raises(WebSocketError):
        client_connect("ws://x.onion.:8777/gossip", timeout=2)
    # With a proxy it normalises to the one spelling.
    onion = "a" * 56 + ".onion"
    assert validate_peer_url(f"http://{onion}.:8777",
                             tor_proxy="127.0.0.1:9050") \
        == f"http://{onion}:8777"


# -- A4: off means off, and time is bounded ------------------------------------


def test_disable_is_fast_and_the_slow_post_never_lands(make_app):
    slow = Post.create(Identity.generate(), "slow", "AFTER-OFF")

    def handler(h, body):
        if h.path == "/posts":
            send(h, 200, {"cids": [slow.cid]})
        elif h.path.startswith("/post/"):
            time.sleep(3)
            send(h, 200, slow.to_json())
        else:
            empty_peer(h, body)

    peer = Spy(handler)
    try:
        app = make_app()
        app.apply_action({"action": "add_peer", "url": peer.url})
        app.apply_action({"action": "enable"})
        assert wait_for(lambda: any(p.startswith("/post/")
                                    for _, p in peer.hits))
        began = time.monotonic()
        app.apply_action({"action": "disable"})
        assert time.monotonic() - began < 1.0  # not held by the peer
        time.sleep(3.5)  # the answer arrives, into a cancelled round
        assert app.node.post_count() == 0
        assert not app.node.store.has(slow.cid)
        # No later category was dialed after the switch.
        assert [p for _, p in peer.hits if p in
                ("/tips", "/encrypted", "/revocations")] == []
    finally:
        peer.stop()


def test_push_stops_when_switched_off(make_app):
    posts = [Post.create(Identity.generate(), f"p{i}", "body")
             for i in range(3)]

    def handler(h, body):
        if h.command == "POST" and h.path == "/post":
            time.sleep(2)
            send(h, 200, {"stored": True})
        else:
            empty_peer(h, body)

    peer = Spy(handler)
    try:
        app = make_app()
        for post in posts:
            app.node.publish(post)
        app.apply_action({"action": "add_peer", "url": peer.url})
        app.apply_action({"action": "enable"})
        assert wait_for(lambda: ("POST", "/post") in peer.hits)
        app.apply_action({"action": "disable"})
        time.sleep(3)
        assert peer.hits.count(("POST", "/post")) == 1
    finally:
        peer.stop()


def test_dripping_peer_hits_the_total_request_deadline():
    def drip(h, body):
        data = b'{"cids": []}'
        h.send_response(200)
        h.send_header("Content-Length", str(len(data)))
        h.end_headers()
        for i in range(0, len(data), 2):
            h.wfile.write(data[i:i + 2])
            h.wfile.flush()
            time.sleep(0.4)

    peer = Spy(drip)
    try:
        began = time.monotonic()
        with pytest.raises(TimeoutError):
            with open_peer(f"{peer.url}/posts", timeout=1.0) as resp:
                resp.read()
        assert time.monotonic() - began < 2.5
    finally:
        peer.stop()


def test_round_deadline_caps_a_mute_peer(make_app):
    def mute(h, body):
        time.sleep(10)
        empty_peer(h, body)

    peer = Spy(mute)
    try:
        app = make_app(peer_timeout=30, round_deadline=1.2)
        app.apply_action({"action": "add_peer", "url": peer.url})
        app.apply_action({"action": "enable"})
        began = time.monotonic()
        status = app.apply_action({"action": "sync_now"})
        assert time.monotonic() - began < 5
        assert status["peers"][0]["last_error"] == "timeout"
    finally:
        peer.stop()


def test_sync_disk_budget_is_an_honest_error(make_app):
    theirs = Post.create(Identity.generate(), "theirs", "body")

    def handler(h, body):
        if h.path == "/posts":
            send(h, 200, {"cids": [theirs.cid]})
        elif h.path.startswith("/post/"):
            send(h, 200, theirs.to_json())
        else:
            empty_peer(h, body)

    peer = Spy(handler)
    try:
        app = make_app(max_sync_disk_bytes=0)
        app.apply_action({"action": "add_peer", "url": peer.url})
        app.apply_action({"action": "enable"})
        status = app.apply_action({"action": "sync_now"})
        assert status["peers"][0]["last_error"] == "disk_full"
        assert app.node.post_count() == 0
        # The person's own writing is never capped by it.
        mine = Post.create(Identity.generate(), "mine", "still mine")
        assert call(app.port, "POST", "/post", mine.to_json().encode(),
                    {"Content-Type": "application/json"})[0] == 200
        assert app.node.store.has(mine.cid)
    finally:
        peer.stop()


# -- cheap findings --------------------------------------------------------------


def test_loopback_spellings_are_this_app(make_app):
    app = make_app()
    for host in ("2130706433", "127.1", "0x7f000001", "0177.0.0.1",
                 "127.0.0.2", "localhost.", "0", "[::ffff:127.0.0.1]",
                 "[0:0:0:0:0:0:0:1]"):
        with pytest.raises(AppError) as caught:
            app.apply_action({"action": "add_peer",
                              "url": f"http://{host}:{app.port}"})
        assert caught.value.code == "self_peer", host
    # Another local node is still a peer, written canonically.
    status = app.apply_action(
        {"action": "add_peer", "url": "http://127.1:8777"})
    assert status["peers"][0]["url"] == "http://127.0.0.1:8777"


@pytest.mark.parametrize("url", [
    "http://h.example/%2e%2e/%2e%2e/x", "http://h.example/..%2fadmin",
    "http://h.example/%252e%252e/x", "http://h.example/%0d%0aX:%20y",
    "http://%31%32%37.0.0.1:8777", "http://256.0.0.1",
    "http://h.example\\@evil.example", "http://h.example/..%5cadmin",
    "http://h.example:8777/..%c0%afadmin",
])
def test_coded_traversal_and_hosts_are_refused(url):
    with pytest.raises(AppError) as caught:
        validate_peer_url(url, tor_proxy=None)
    assert caught.value.code == "invalid_url"


def test_second_corrupt_settings_file_is_kept(tmp_path, make_app):
    data = tmp_path / "app"
    data.mkdir()
    (data / "app-settings.json.corrupt").write_text("ANTIGO")
    (data / "app-settings.json").write_text("{QUEBRADO-COM-PARES")
    app = make_app()
    app.apply_action({"action": "disable"})  # a save happens
    kept = sorted(p.name for p in data.glob("app-settings.json.corrupt*"))
    assert kept == ["app-settings.json.corrupt",
                    "app-settings.json.corrupt-2"]
    assert (data / "app-settings.json.corrupt-2").read_text() \
        == "{QUEBRADO-COM-PARES"


def test_bool_is_not_a_post_count(tmp_path, make_app):
    data = tmp_path / "app"
    data.mkdir()
    (data / "app-settings.json").write_text(json.dumps({
        "network_enabled": False,
        "peers": [{"url": "http://ok.example:8777",
                   "posts_received": True}]}))
    app = make_app()
    assert app.network_status()["peers"][0]["posts_received"] == 0


def test_reader_carries_a_content_security_policy(make_app):
    app = make_app()
    for path in ("/", "/assets/app.js", "/alguma/rota"):
        status, headers, _ = call(app.port, "GET", path)
        assert status == 200, path
        csp = headers["Content-Security-Policy"]
        assert "script-src 'self'" in csp
        assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
        assert "object-src 'none'" in csp
        assert "frame-ancestors 'none'" in csp


def test_state_file_never_adopts_a_foreign_program(tmp_path):
    data = tmp_path / "dados"
    data.mkdir()
    (data / wl.ORIGIN_NAME).write_text(
        json.dumps({"port": 23456, "instance": "mine"}))
    (data / wl.STATE_NAME).write_text(json.dumps(
        {"url": "http://127.0.0.1:23456/", "port": 23456, "pid": 1}))
    # A page that says CypherStack, another folder's app, and a
    # state file naming another port: none is adopted.
    assert wl.find_running_app(
        data, probe=lambda u, timeout=1.5: True,
        fetch_instance=lambda u: None) is None
    assert wl.find_running_app(
        data, probe=lambda u, timeout=1.5: True,
        fetch_instance=lambda u: "other-folder") is None
    assert wl.find_running_app(
        data, probe=lambda u, timeout=1.5: True,
        fetch_instance=lambda u: "mine") == "http://127.0.0.1:23456/"
    (data / wl.ORIGIN_NAME).unlink()
    assert wl.find_running_app(
        data, probe=lambda u, timeout=1.5: True,
        fetch_instance=lambda u: "mine") is None


def test_tor_proxy_reaches_the_installed_app(tmp_path):
    command = wl.desktop_command(
        tmp_path, tmp_path / "ready.json",
        env={"CYPHERSTACK_TOR_PROXY": "127.0.0.1:9050"})
    assert command[-2:] == ["--tor-proxy", "127.0.0.1:9050"]
    assert "--tor-proxy" not in wl.desktop_command(
        tmp_path, tmp_path / "ready.json", env={})


def test_installer_refuses_the_data_folder():
    nsi = (ROOT / "packaging" / "windows" / "cypherstack.nsi") \
        .read_text(encoding="utf-8")
    assert ".onVerifyInstDir" in nsi
    assert "$LOCALAPPDATA\\CypherStack" in nsi
    # The check runs in the section too (silent /D= installs), and
    # the uninstaller removes known files one by one when an old
    # install overlaps the data — the whole-folder RMDir is only
    # the non-overlapped path.
    assert nsi.count("VerificarSobreposicaoDados") >= 5
    assert 'Delete "$INSTDIR\\cypherstack.pyz"' in nsi
    assert "sobreposta" in nsi
