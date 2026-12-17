"""The desktop app: loopback origin, opt-in network, local security.

The contract under test is the one the reader, the installer and the
site are built against: ``python -m cypherstack.desktop`` with a
ready file, one origin serving reader + node API + ``/app/network``,
network off by default with zero outbound connections, and a local
surface a random web page cannot drive. The three-process A -> B -> C
proof lives in ``scripts/prove_network.py``; here the same paths run
in-process so every refusal can be pinned exactly.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from cypherstack.desktop import (
    AppError,
    DesktopApp,
    OriginPortError,
    find_web_dir,
    validate_peer_url,
)
from cypherstack.identity import Identity
from cypherstack.post import Post

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def web(tmp_path):
    directory = tmp_path / "web"
    (directory / "assets").mkdir(parents=True)
    (directory / "index.html").write_text("<h1>CypherStack reader</h1>\n")
    (directory / "assets" / "app-abc123.js").write_text("console.log(1)\n")
    (tmp_path / "secret.txt").write_text("never served\n")
    return directory


@pytest.fixture()
def make_app(tmp_path, web):
    apps = []

    def make(name="app", **kwargs):
        kwargs.setdefault("web_dir", web)
        app = DesktopApp(tmp_path / name, **kwargs)
        app.start()
        apps.append(app)
        return app

    yield make
    for app in apps:
        app.stop()


def request(app, method, path, payload=None, headers=None, raw=None):
    """One HTTP call with full header control (Host/Origin included)."""
    conn = http.client.HTTPConnection("127.0.0.1", app.port, timeout=30)
    body = raw
    sent = dict(headers or {})
    if payload is not None:
        body = json.dumps(payload).encode()
        sent.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=body, headers=sent)
    resp = conn.getresponse()
    data = resp.read()
    result = (resp.status, dict(resp.getheaders()), data)
    conn.close()
    return result


def as_json(result):
    return json.loads(result[2].decode())


def control(app, **payload):
    return request(app, "POST", "/app/network", payload,
                   {"X-CypherStack-App": "1"})


def publish(app, title="A post", body="Body."):
    post = Post.create(Identity.generate(), title, body)
    status, _, _ = request(app, "POST", "/post", post.to_dict())
    assert status == 200
    return post


def cids(app):
    return set(as_json(request(app, "GET", "/posts"))["cids"])


def closed_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# -- peer address validation -------------------------------------------------

@pytest.mark.parametrize("raw", [
    "", "   ", "not a url", "ftp://example.org", "ws://127.0.0.1:8777",
    "http://", "http://user:pass@example.org", "https://example.org/?x=1",
    "https://example.org/#frag", "http://example.org:99999",
    "http://example.org:0", "http://example.org/../etc",
    "http://" + "a" * 56 + ".onion:8777",  # onion without a Tor proxy
    42, None,
])
def test_peer_url_refusals(raw):
    with pytest.raises(AppError) as caught:
        validate_peer_url(raw, tor_proxy=None)
    assert caught.value.code == "invalid_url"


def test_peer_url_normalization():
    assert validate_peer_url("  HTTPS://Node.Example.org:8777/ ",
                             tor_proxy=None) \
        == "https://node.example.org:8777"
    # A volunteer node behind a reverse proxy under a subpath is real.
    assert validate_peer_url("https://example.org/cypherstack/",
                             tor_proxy=None) \
        == "https://example.org/cypherstack"
    onion = "http://" + "a" * 56 + ".onion:8777"
    assert validate_peer_url(onion, tor_proxy="127.0.0.1:9050") == onion


# -- contract shape and defaults ----------------------------------------------

def test_status_shape_and_off_by_default(make_app):
    app = make_app()
    status, headers, _ = result = request(app, "GET", "/app/network")
    assert status == 200
    assert as_json(result) == {"enabled": False, "peers": [],
                               "post_count": 0,
                               "node_name": "cypherstack-desktop",
                               "instance": app.instance}
    # No CORS grant: a cross-origin page cannot read this.
    assert "Access-Control-Allow-Origin" not in headers


def test_non_loopback_host_is_a_startup_error(tmp_path, web):
    with pytest.raises(ValueError, match="loopback only"):
        DesktopApp(tmp_path / "x", host="0.0.0.0", web_dir=web)


def test_unknown_app_route_is_404(make_app):
    app = make_app()
    assert request(app, "GET", "/app/anything")[0] == 404
    assert request(app, "POST", "/app/anything", {},
                   {"X-CypherStack-App": "1"})[0] == 404


@pytest.mark.parametrize("payload,code", [
    ({"action": "explode"}, "bad_action"),
    ({"nope": 1}, "bad_action"),
    ({"action": "sync_now"}, "network_off"),
    ({"action": "add_peer", "url": "ftp://x"}, "invalid_url"),
    ({"action": "remove_peer", "url": "http://127.0.0.1:9"},
     "unknown_peer"),
])
def test_control_errors_carry_stable_codes(make_app, payload, code):
    app = make_app()
    status, _, _ = result = control(app, **payload)
    assert status == 400
    body = as_json(result)
    assert body["error_code"] == code
    assert isinstance(body["message"], str) and body["message"]


def test_malformed_control_body(make_app):
    app = make_app()
    status, _, _ = result = request(
        app, "POST", "/app/network", raw=b"{not json",
        headers={"X-CypherStack-App": "1",
                 "Content-Type": "application/json"})
    assert status == 400
    assert as_json(result)["error_code"] == "bad_action"


def test_self_peer_refused_under_every_spelling(make_app):
    app = make_app()
    for url in (f"http://127.0.0.1:{app.port}",
                f"http://localhost:{app.port}/",
                f"https://127.0.0.1:{app.port}",
                f"http://127.0.0.1:{app.node.port}"):  # embedded node too
        status, _, _ = result = control(app, action="add_peer", url=url)
        assert status == 400, url
        assert as_json(result)["error_code"] == "self_peer", url


# -- local security: CSRF, rebinding, traversal --------------------------------

def test_control_post_requires_the_app_header(make_app):
    app = make_app()
    assert request(app, "POST", "/app/network",
                   {"action": "enable"})[0] == 403
    assert request(app, "POST", "/app/network", {"action": "enable"},
                   {"X-CypherStack-App": "yes"})[0] == 403
    assert app.enabled is False


def test_cross_origin_post_cannot_flip_the_switch_or_publish(make_app):
    app = make_app()
    evil = {"Origin": "https://evil.example",
             "X-CypherStack-App": "1"}
    assert request(app, "POST", "/app/network", {"action": "enable"},
                   evil)[0] == 403
    assert app.enabled is False
    post = Post.create(Identity.generate(), "Forged visit", "Body.")
    assert request(app, "POST", "/post", post.to_dict(),
                   {"Origin": "https://evil.example"})[0] == 403
    assert request(app, "POST", "/post", post.to_dict(),
                   {"Origin": "null"})[0] == 403
    assert cids(app) == set()
    # The app's own origin — the reader — works.
    own = {"Origin": f"http://127.0.0.1:{app.port}"}
    assert request(app, "POST", "/post", post.to_dict(), own)[0] == 200
    assert cids(app) == {post.cid}


def test_dns_rebinding_host_is_refused(make_app):
    app = make_app()
    for host in ("evil.example", f"evil.example:{app.port}",
                 f"127.0.0.1:{app.port + 1}", "127.0.0.1"):
        assert request(app, "GET", "/app/network",
                       headers={"Host": host})[0] == 403, host
        assert request(app, "GET", "/posts",
                       headers={"Host": host})[0] == 403, host
    assert request(app, "GET", "/posts",
                   headers={"Host": f"localhost:{app.port}"})[0] == 200


def test_static_paths_cannot_escape_the_web_dir(make_app):
    app = make_app()
    for path in ("/../secret.txt", "/%2e%2e/secret.txt",
                 "/assets/../../secret.txt", "/..%2fsecret.txt"):
        status, _, body = request(app, "GET", path)
        assert b"never served" not in body, path
        assert status in (200, 404), path  # SPA shell or 404, never the file


# -- reader + node on one origin ------------------------------------------------

def test_reader_assets_and_spa_fallback(make_app):
    app = make_app()
    status, headers, body = request(app, "GET", "/")
    assert status == 200 and b"CypherStack reader" in body
    assert headers["Content-Type"].startswith("text/html")
    status, _, body = request(app, "GET", "/author-page/some/route")
    assert status == 200 and b"CypherStack reader" in body  # SPA route
    status, headers, _ = request(app, "GET", "/assets/app-abc123.js")
    assert status == 200
    assert "javascript" in headers["Content-Type"]
    # A missing asset is a 404, not the shell hiding the breakage.
    assert request(app, "GET", "/assets/gone.js")[0] == 404


def test_node_api_is_proxied_verbatim(make_app):
    app = make_app()
    post = publish(app, "Proxied", "Through the desktop origin.")
    assert cids(app) == {post.cid}
    served = as_json(request(app, "GET", f"/post/{post.cid}"))
    assert Post.from_dict(served).verify()
    info = as_json(request(app, "GET", "/info"))
    assert info["node"] == "cypherstack-desktop" and info["posts"] == 1
    assert info["peers"] == []  # the embedded node never holds peers
    # Plain /gossip gets the node's own upgrade-required answer.
    assert request(app, "GET", "/gossip")[0] == 426
    # /sync while off: the node's shape, and no dialing.
    assert as_json(request(app, "POST", "/sync", {})) == {"synced": {}}
    # A refused post stays refused through the proxy.
    forged = dict(post.to_dict(), title="Tampered")
    request(app, "POST", "/post", forged)
    assert cids(app) == {post.cid}


def test_missing_web_assets_still_serve_the_node(tmp_path, monkeypatch):
    monkeypatch.setenv("CYPHERSTACK_WEB_DIR", str(tmp_path / "nowhere"))
    app = DesktopApp(tmp_path / "data", web_dir=None)
    app.web_dir = None  # whatever the checkout holds, test the absence
    app.start()
    try:
        status, _, body = request(app, "GET", "/")
        assert status == 200 and b"local node is running" in body
        assert request(app, "GET", "/posts")[0] == 200
    finally:
        app.stop()


def test_web_dir_env_override_wins(tmp_path, web, monkeypatch):
    monkeypatch.setenv("CYPHERSTACK_WEB_DIR", str(web))
    assert find_web_dir() == web
    monkeypatch.setenv("CYPHERSTACK_WEB_DIR", str(tmp_path / "nowhere"))
    assert find_web_dir() != tmp_path / "nowhere"  # falls through


# -- opt-in, persistence, sync ----------------------------------------------------

def test_add_peer_while_off_stores_without_connecting(make_app):
    source, app = make_app("source"), make_app("app")
    post = publish(source)
    status, _, _ = result = control(app, action="add_peer",
                                    url=source.url)
    assert status == 200
    body = as_json(result)
    assert body["enabled"] is False
    assert body["peers"] == [{"url": source.url.rstrip("/"),
                              "last_sync": None, "last_error": None,
                              "posts_received": 0}]
    time.sleep(0.3)
    assert cids(app) == set() and post.cid not in cids(app)
    # Even the node's status page cannot dial behind the switch:
    # the embedded peer list is empty by design.
    assert app.node.peers == []
    assert request(app, "GET", "/status.json")[0] == 200
    assert cids(app) == set()


def test_duplicate_add_is_idempotent_and_remove_works(make_app):
    app = make_app()
    url = "http://127.0.0.1:8777"
    control(app, action="add_peer", url=url + "/")
    body = as_json(control(app, action="add_peer", url=url))
    assert [p["url"] for p in body["peers"]] == [url]
    body = as_json(control(app, action="remove_peer", url=url))
    assert body["peers"] == []


def test_choice_and_peers_persist_across_restart(make_app, tmp_path, web):
    app = make_app("data")
    control(app, action="add_peer", url="https://node.example.org:8777")
    control(app, action="enable")
    app.stop()
    settings = json.loads((tmp_path / "data" / "app-settings.json")
                          .read_text())
    assert settings["network_enabled"] is True
    reopened = DesktopApp(tmp_path / "data", web_dir=web)
    try:
        status = reopened.network_status()
        assert status["enabled"] is True
        assert [p["url"] for p in status["peers"]] \
            == ["https://node.example.org:8777"]
    finally:
        reopened.stop()


def test_corrupt_settings_mean_off_and_are_preserved(tmp_path, web):
    data = tmp_path / "data"
    data.mkdir()
    (data / "app-settings.json").write_text("{torn write, peers: ...")
    app = DesktopApp(data, web_dir=web)
    try:
        assert app.network_status()["enabled"] is False
        assert app.network_status()["peers"] == []
        assert (data / "app-settings.json.corrupt").exists()
    finally:
        app.stop()


def test_sync_pulls_pushes_and_records_a_dead_peer(make_app):
    source, app = make_app("source"), make_app("app")
    theirs = publish(source, "From the peer", "Pulled.")
    mine = publish(app, "Written here", "Pushed.")
    dead = f"http://127.0.0.1:{closed_port()}"
    control(app, action="add_peer", url=dead)
    control(app, action="add_peer", url=source.url)
    control(app, action="enable")
    status, _, _ = result = control(app, action="sync_now")
    assert status == 200
    assert theirs.cid in cids(app)      # pull
    assert mine.cid in cids(source)     # bounded push
    peers = {p["url"]: p for p in as_json(result)["peers"]}
    assert peers[dead]["last_error"]    # recorded, app unharmed
    assert peers[dead]["last_sync"] is None
    good = peers[source.url.rstrip("/")]
    assert good["last_error"] is None and good["last_sync"]
    assert good["posts_received"] >= 1
    assert as_json(request(app, "GET", "/app/network"))["post_count"] == 2


def test_disable_stops_syncing_and_persists(make_app, tmp_path):
    source, app = make_app("source"), make_app("app")
    control(app, action="add_peer", url=source.url)
    control(app, action="enable")
    control(app, action="sync_now")
    control(app, action="disable")
    late = publish(source, "After off", "Must not arrive.")
    assert app.sync_round() == {}
    assert late.cid not in cids(app)
    settings = json.loads((tmp_path / "app" / "app-settings.json")
                          .read_text())
    assert settings["network_enabled"] is False


def test_periodic_sync_while_on(make_app):
    source = make_app("source")
    app = make_app("app", sync_interval=1.0)
    control(app, action="add_peer", url=source.url)
    control(app, action="enable")  # immediate round, then periodic
    post = publish(source, "Later", "Arrives without a manual sync.")
    deadline = time.time() + 15
    while time.time() < deadline and post.cid not in cids(app):
        time.sleep(0.25)
    assert post.cid in cids(app)


def test_retract_tombstone_pushes_to_the_peer(make_app):
    from cypherstack.retract import create_retract_statement
    source, app = make_app("source"), make_app("app")
    author = Identity.generate()
    post = Post.create(author, "Take it back", "Body.")
    request(app, "POST", "/post", post.to_dict())
    control(app, action="add_peer", url=source.url)
    control(app, action="enable")
    control(app, action="sync_now")
    assert post.cid in cids(source)
    statement = create_retract_statement(author, post.cid)
    assert request(app, "POST", "/retract",
                   statement.to_dict())[0] == 200
    control(app, action="sync_now")
    assert post.cid not in cids(source)  # the tombstone travelled


# -- the real command line ---------------------------------------------------------

def test_cli_ready_file_ephemeral_port_and_clean_terminate(tmp_path, web):
    ready = tmp_path / "ready.json"
    env = {**os.environ, "CYPHERSTACK_WEB_DIR": str(web),
           "PYTHONPATH": str(ROOT)}
    proc = subprocess.Popen(
        [sys.executable, "-m", "cypherstack.desktop",
         "--data", str(tmp_path / "data"), "--host", "127.0.0.1",
         "--port", "0", "--ready-file", str(ready)],
        cwd=ROOT, env=env, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True)
    try:
        for _ in range(300):
            if ready.exists():
                break
            assert proc.poll() is None, "desktop exited early"
            time.sleep(0.1)
        info = json.loads(ready.read_text())
        assert info["url"] == f"http://127.0.0.1:{info['port']}/"
        assert info["port"] > 0
        conn = http.client.HTTPConnection("127.0.0.1", info["port"],
                                          timeout=10)
        conn.request("GET", "/app/network")
        resp = conn.getresponse()
        assert resp.status == 200
        assert json.loads(resp.read())["enabled"] is False
        conn.close()
    finally:
        proc.terminate()
    assert proc.wait(timeout=15) == 0  # terminate is a clean stop


# -- the stable origin (identity lives under it) ------------------------------


def test_origin_is_chosen_once_and_reused_across_restarts(tmp_path, web):
    first = DesktopApp(tmp_path / "data", web_dir=web)
    url = first.start()
    port, instance = first.port, first.instance
    assert 20000 <= port <= 45000
    assert json.loads((tmp_path / "data" / "app-origin.json")
                      .read_text())["port"] == port
    first.stop()
    again = DesktopApp(tmp_path / "data", web_dir=web)
    try:
        # Same origin, so browser storage (identity, draft, caches)
        # is the same storage the person left behind.
        assert again.start() == url
        assert again.port == port and again.instance == instance
        status = as_json(request(again, "GET", "/app/network"))
        assert status["instance"] == instance
    finally:
        again.stop()


def test_held_stable_port_refuses_in_portuguese_never_moves(
        tmp_path, web):
    first = DesktopApp(tmp_path / "data", web_dir=web)
    first.start()
    port = first.port
    first.stop()
    squatter = socket.socket()
    squatter.bind(("127.0.0.1", port))
    squatter.listen(1)
    try:
        app = DesktopApp(tmp_path / "data", web_dir=web,
                         port_retry_seconds=0.3)
        with pytest.raises(OriginPortError) as caught:
            app.start()
        message = str(caught.value)
        assert str(port) in message
        assert "Não vou mudar o endereço" in message
        assert "nada foi perdido" in message
        # The persisted origin is untouched by the refusal.
        assert json.loads((tmp_path / "data" / "app-origin.json")
                          .read_text())["port"] == port
    finally:
        squatter.close()


def test_damaged_origin_file_refuses_instead_of_guessing(tmp_path, web):
    data = tmp_path / "data"
    data.mkdir()
    (data / "app-origin.json").write_text("{torn")
    app = DesktopApp(data, web_dir=web, port_retry_seconds=0.1)
    with pytest.raises(OriginPortError, match="danificado"):
        app.start()


def test_ephemeral_port_stays_available_for_proofs(tmp_path, web):
    app = DesktopApp(tmp_path / "data", web_dir=web, port=0)
    try:
        app.start()
        assert app.port > 0
        assert not (tmp_path / "data" / "app-origin.json").exists()
    finally:
        app.stop()


def test_peer_last_error_is_a_code_not_socket_text(make_app):
    app = make_app()
    dead = f"http://127.0.0.1:{closed_port()}"
    control(app, action="add_peer", url=dead)
    control(app, action="enable")
    body = as_json(control(app, action="sync_now"))
    (peer,) = body["peers"]
    assert peer["last_error"] == "unreachable"


def test_disable_returns_at_once_even_with_a_round_in_flight(make_app):
    # Contract rewritten 2026-12-17 (rigorous-client review): the
    # old one made disable wait for the round, so a slow peer held
    # the switch and the post it was dripping still landed after
    # the person said stop. Now off returns immediately; the round
    # is cancelled where it stands and nothing it carries lands
    # (proved against a slow peer in test_security_fixes.py).
    app = make_app()
    control(app, action="enable")
    with app._sync_lock:  # a round in flight
        began = time.monotonic()
        app.apply_action({"action": "disable"})
        assert time.monotonic() - began < 1.0
        assert app.enabled is False
