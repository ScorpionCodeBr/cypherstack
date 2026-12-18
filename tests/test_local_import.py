"""Local import: restoring your own work must not silently lose it.

The 2026-12-18 hidden-client round measured the failure on the exact
artifact: 60 old posts by one author restored through ``POST /post``
all answered ``200 {"stored": true}`` — the public door's deliberate
anti-oracle answer — while the node kept 20 (the 20/author/hour
anti-spam quota), and 200 posts hit the 120-a-minute ingress limit
with 80 429s. The rest never entered the node and never synced.

``POST /app/import-item`` is the desktop-only restore path: the same
guarded control surface as ``/app/network``, the node's in-process
archive-restore semantics (verified item by item, quota neither
applied nor charged, pruned lifted, denials and the author's own
tombstone never lifted), and the truthful per-item status a restore
needs. These tests pin both sides: the restore keeps everything and
says what happened, and the public node is unchanged — quota,
anti-oracle answer, ingress limit, and no import route at all.
"""

from __future__ import annotations

import http.client
import json
import socket
import time

import pytest

from cypherstack.desktop import DesktopApp, OriginPortError
from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.retract import create_retract_statement
from cypherstack.winlauncher import READY_TIMEOUT

APP = {"X-CypherStack-App": "1",
       "Content-Type": "application/json"}
OLD = 1_600_000_000  # 2020: an archive, not fresh ingress


@pytest.fixture()
def app(tmp_path):
    web = tmp_path / "web"
    web.mkdir()
    (web / "index.html").write_text("<h1>CypherStack</h1>\n")
    instance = DesktopApp(tmp_path / "data", web_dir=web, port=0)
    instance.start()
    yield instance
    instance.stop()


def call(port, method, path, payload=None, headers=None, raw=None,
         conn=None):
    own = conn is None
    conn = conn or http.client.HTTPConnection("127.0.0.1", port,
                                              timeout=30)
    body = raw
    sent = dict(headers or {})
    if payload is not None:
        body = json.dumps(payload).encode()
        sent.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=body, headers=sent)
    resp = conn.getresponse()
    data = resp.read()
    result = resp.status, json.loads(data) if data else {}
    if own:
        conn.close()
    return result


def import_item(app, kind, document, conn=None, headers=None):
    return call(app.port, "POST", "/app/import-item",
                {"kind": kind, "document": document},
                APP if headers is None else headers, conn=conn)


def old_posts(author, count, start=0):
    return [Post.create(author, f"Old text {i}",
                        f"Body of old text {i}.",
                        created_at=OLD + i * 86_400)
            for i in range(start, start + count)]


def test_sixty_old_posts_restore_whole_and_charge_no_quota(app):
    author = Identity.generate()
    posts = old_posts(author, 60)
    conn = http.client.HTTPConnection("127.0.0.1", app.port, timeout=30)
    try:
        results = [import_item(app, "post", p.to_dict(), conn=conn)
                   for p in posts]
        # 60/60, not the quota's 20 — and each answer is the truth.
        assert results == [(200, {"status": "new"})] * 60
        assert app.node.post_count() == 60
        again = [import_item(app, "post", p.to_dict(), conn=conn)
                 for p in posts]
        assert again == [(200, {"status": "present"})] * 60
    finally:
        conn.close()
    # The restore charged no admission quota: a brand-new post by the
    # same author, the same hour, is admitted at the public door and
    # really held (read back, since that door's 200 proves nothing).
    fresh = Post.create(author, "Written today", "After the restore.")
    assert call(app.port, "POST", "/post", fresh.to_dict())[0] == 200
    assert call(app.port, "GET", f"/post/{fresh.cid}")[0] == 200
    _, listing = call(app.port, "GET", "/posts")
    assert len(listing["cids"]) == 61


def test_two_hundred_items_in_a_minute_meet_no_429(app):
    # The measured failure was 120 accepted + 80 x 429. The import
    # path never touches the node's HTTP ingress, so there is no
    # window to exhaust; all 200 land in one sitting.
    author = Identity.generate()
    conn = http.client.HTTPConnection("127.0.0.1", app.port, timeout=30)
    try:
        results = [import_item(app, "post", p.to_dict(), conn=conn)
                   for p in old_posts(author, 200)]
    finally:
        conn.close()
    assert [status for status, _ in results] == [200] * 200
    assert {body["status"] for _, body in results} == {"new"}
    assert app.node.post_count() == 200


def test_forged_malformed_and_unknown_kind_are_400_and_store_nothing(app):
    author = Identity.generate()
    post = old_posts(author, 1)[0]
    forged = post.to_dict()
    forged["signature"] = ("0" if forged["signature"][0] != "0"
                           else "1") + forged["signature"][1:]
    assert import_item(app, "post", forged)[0] == 400
    tampered = post.to_dict()
    tampered["body"] = "Words the author never signed."
    assert import_item(app, "post", tampered)[0] == 400
    assert import_item(app, "post", {"cid": post.cid})[0] == 400
    assert import_item(app, "tips", post.to_dict())[0] == 400
    assert call(app.port, "POST", "/app/import-item",
                {"kind": "post"}, APP)[0] == 400
    assert call(app.port, "POST", "/app/import-item",
                raw=b"{not json", headers=APP)[0] == 400
    # A duplicated key is one clean refusal, never two readings.
    assert call(app.port, "POST", "/app/import-item",
                raw=b'{"kind": "post", "kind": "encrypted",'
                    b' "document": {}}', headers=APP)[0] == 400
    assert app.node.post_count() == 0
    assert call(app.port, "GET", f"/post/{post.cid}")[0] == 404


def test_denied_and_tombstoned_refused_pruned_lifted(app):
    author = Identity.generate()
    denied, retracted, pruned = old_posts(author, 3)
    app.node.delete_content(denied.cid)
    assert app.node.publish_retract(
        create_retract_statement(author, retracted.cid))
    app.node.store.remember_pruned([pruned.cid])
    # Restore semantics, said out loud: an operator denial and the
    # author's own tombstone stay refused; pruning is the one memory
    # an explicit restore lifts.
    assert import_item(app, "post", denied.to_dict()) == \
        (200, {"status": "refused"})
    assert import_item(app, "post", retracted.to_dict()) == \
        (200, {"status": "refused"})
    assert import_item(app, "post", pruned.to_dict()) == \
        (200, {"status": "new"})
    assert app.node.post_count() == 1


def test_import_sits_behind_the_control_guards(app):
    post = old_posts(Identity.generate(), 1)[0]
    payload = {"kind": "post", "document": post.to_dict()}
    # No app header, a wrong one, another origin, a foreign Host:
    # the quota-exempt path is never easier to reach than the switch.
    assert call(app.port, "POST", "/app/import-item", payload)[0] == 403
    assert call(app.port, "POST", "/app/import-item", payload,
                {"X-CypherStack-App": "yes"})[0] == 403
    assert call(app.port, "POST", "/app/import-item", payload,
                {**APP, "Origin": "https://example.org"})[0] == 403
    assert call(app.port, "POST", "/app/import-item", payload,
                {**APP, "Host": "example.org"})[0] == 403
    assert app.node.post_count() == 0


def test_encrypted_envelope_import_and_forgery(app):
    author = Identity.generate()
    envelope, _key = EncryptedPost.create(
        author, "Sealed old text", "Only key-holders read this.",
        created_at=OLD)
    assert import_item(app, "encrypted", envelope.to_dict()) == \
        (200, {"status": "new"})
    assert import_item(app, "encrypted", envelope.to_dict()) == \
        (200, {"status": "present"})
    assert app.node.get_encrypted(envelope.cid) is not None
    forged, _ = EncryptedPost.create(
        author, "Another", "Sealed.", created_at=OLD + 86_400)
    document = forged.to_dict()
    document["signature"] = ("0" if document["signature"][0] != "0"
                             else "1") + document["signature"][1:]
    assert import_item(app, "encrypted", document)[0] == 400
    assert app.node.get_encrypted(forged.cid) is None


def _declared_length_status(port, path, length, headers=b""):
    """Status for a declared-but-unsent body (refused before reading)."""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.sendall(
            f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            .encode() + headers
            + f"Content-Length: {length}\r\n\r\nx".encode())
        response = sock.recv(4096)
    return int(response.split(b" ", 2)[1])


def test_oversized_bodies_are_413_never_502(app):
    # A 3 MB post used to come back 502 "local node did not answer":
    # the node refused without reading and the proxy read a dead
    # node into it. The proxy now enforces the node's own per-route
    # cap first, and the import path caps at one document + wrapper.
    assert _declared_length_status(app.port, "/post",
                                   3 * 1024 * 1024) == 413
    assert _declared_length_status(
        app.port, "/app/import-item", 3 * 1024 * 1024,
        b"X-CypherStack-App: 1\r\n") == 413
    assert _declared_length_status(app.port, "/retract",
                                   1024 * 1024) == 413


def test_control_json_is_strict(app):
    # /app/network parses through the same strict loader as every
    # other door: a duplicated key cannot mean two actions.
    assert call(app.port, "POST", "/app/network",
                raw=b'{"action": "disable", "action": "enable"}',
                headers=APP)[0] == 400
    assert app.enabled is False


def test_public_node_unchanged_quota_oracle_rate_and_no_import(tmp_path):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    node = VolunteerNode("public", tmp_path / "public", port=port)
    node.serve()
    try:
        author = Identity.generate()
        posts = old_posts(author, 21)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            results = [call(port, "POST", "/post", p.to_dict(),
                            conn=conn) for p in posts]
        finally:
            conn.close()
        # Default policy, exactly as before: 20 held, the 21st refused
        # by the quota behind the identical anti-oracle answer.
        assert results == [(200, {"stored": True, "cid": p.cid})
                           for p in posts]
        assert node.post_count() == 20
        assert call(port, "GET", f"/post/{posts[20].cid}")[0] == 404
        # No import route on the public surface, header or not.
        assert call(port, "POST", "/app/import-item",
                    {"kind": "post",
                     "document": posts[20].to_dict()}, APP)[0] == 404
        assert node.post_count() == 20
        # The ingress limit still fires (21 attempts already counted;
        # test_adversarial_fixes pins the window itself).
        node.ingress_limit = 21
        assert call(port, "POST", "/post",
                    Post.create(Identity.generate(), "Late",
                                "Over the limit.").to_dict())[0] == 429
    finally:
        node.stop()


def test_second_copy_says_already_open_at_once(tmp_path):
    web = tmp_path / "web"
    web.mkdir()
    (web / "index.html").write_text("<h1>CypherStack</h1>\n")
    first = DesktopApp(tmp_path / "data", web_dir=web)
    first.start()
    try:
        second = DesktopApp(tmp_path / "data", web_dir=web,
                            port_retry_seconds=10.0)
        started = time.monotonic()
        with pytest.raises(OriginPortError) as caught:
            second.start()
        # Named for what it is, without waiting out the retry in
        # silence and then blaming another program.
        assert "já está aberto" in str(caught.value)
        assert time.monotonic() - started < 5.0
    finally:
        first.stop()


def test_ready_timeout_covers_a_large_library():
    assert READY_TIMEOUT == 120.0
