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

``publish_revocation_statement`` follows the same read-back rule
for the opposite failure too: an older node answers an exact
replay 400 even though it holds and serves that statement, so
trusting the POST alone told the author "no node accepted it"
about a live revoke on a retry after a timeout. The read-back is
the whole verdict there — True only for the exact verified
statement served back, whatever the POST answered.

The read-back is the whole verdict for every kind, not only
revocation and retract: a post, envelope or tip profile whose
POST answer was lost (timeout, connection drop after the node
stored it), or that an older/stricter node answers non-200
while already holding the exact document, must not be reported
"not published" — for a tip-profile retraction that false
negative tells the author their old, possibly compromised
addresses are still served when the node already serves the
retraction, and for an encrypted post it sends the author back
to republish the draft into a fresh envelope and key. So all
five helpers read back whatever the POST answered; a forged,
superseded or silently dropped document still confirms nothing.

``publish_retract_statement`` was the last helper trusting the
POST alone, on the theory that its door has no silent drop. It
has a quieter one: a node holding a stranger's pre-tombstone for
content it has never seen answers the author's own tombstone
200 ("present" — one tombstone per CID) while still holding only
the stranger's, which retracts nothing, and the post can still
arrive and be served there. The helper now confirms by reading
back a verified tombstone for the same CID signed by the same
author, whatever the POST answered.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import shutil
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from cypherstack.antispam import AdmissionPolicy
from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.node import (
    VolunteerNode,
    publish_encrypted_post,
    publish_post,
    publish_retract_statement,
    publish_revocation_statement,
    publish_tips,
)
from cypherstack.post import Post
from cypherstack.retract import (
    RetractStatement,
    create_retract_statement,
)
from cypherstack.revocation import (
    RevocationStatement,
    create_commit_statement,
    create_revoke_statement,
)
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
    statement = create_revoke_statement(author, seq=1)
    tombstone = create_retract_statement(author, post.cid)
    dead = f"http://127.0.0.1:{_free_port()}"
    onion = f"http://{'a' * 56}.onion:{serving_node.port}"
    for helper, document in ((publish_post, post),
                             (publish_encrypted_post, envelope),
                             (publish_tips, profile),
                             (publish_revocation_statement, statement),
                             (publish_retract_statement, tombstone)):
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


def test_publish_revocation_confirmed_only_when_exact_held(
        serving_node):
    author = Identity.generate()
    successor = Identity.generate()
    commit = create_commit_statement(author, successor, seq=1)
    assert publish_revocation_statement(serving_node.base_url, commit)
    # Retrying the exact statement after a timeout is True, not a
    # false "no node accepted it".
    assert publish_revocation_statement(serving_node.base_url, commit)

    revoke = create_revoke_statement(author, successor, seq=2)
    assert publish_revocation_statement(serving_node.base_url, revoke)
    # Exact commit and revoke replays after the committed rotation
    # still confirm: the node holds and serves both.
    assert publish_revocation_statement(serving_node.base_url, commit)
    assert publish_revocation_statement(serving_node.base_url, revoke)

    # A different statement at an equal or lower seq confirms
    # nothing and never replaces the held one.
    rival_commit = create_commit_statement(
        author, Identity.generate(), seq=1)
    assert not publish_revocation_statement(
        serving_node.base_url, rival_commit)
    rival_revoke = create_revoke_statement(
        author, Identity.generate(), seq=2)
    assert not publish_revocation_statement(
        serving_node.base_url, rival_revoke)
    held = serving_node.get_revocation_statements(
        author.public_key_hex)
    assert [st.rid for st in held] == [commit.rid, revoke.rid]

    # A forged statement is False even though the node holds a
    # genuine statement for the author.
    forged = revoke.to_dict()
    forged["signature"] = "00" * 64
    assert not publish_revocation_statement(
        serving_node.base_url, RevocationStatement.from_dict(forged))


def _revocation_stub(post_status, served_statements):
    """A stub node answering the revocation POST with
    ``post_status`` and the read-back with ``served_statements``."""
    class StubHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep the test output clean
            pass

        def _answer(self, status, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802 - http.server naming
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self._answer(post_status, {"stored": post_status == 200})

        def do_GET(self):  # noqa: N802 - http.server naming
            self._answer(200, {"statements": served_statements})

    server = ThreadingHTTPServer(("127.0.0.1", 0), StubHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def test_publish_revocation_lying_and_older_nodes():
    author = Identity.generate()
    successor = Identity.generate()
    revoke = create_revoke_statement(author, successor, seq=1)

    # Lying node: answers 200 but serves nothing back — or serves a
    # different signature for the RID. Neither confirms anything.
    tampered = {**revoke.to_dict(), "signature": "00" * 64}
    for served in ([], [tampered]):
        server, url = _revocation_stub(200, served)
        try:
            assert not publish_revocation_statement(url, revoke)
        finally:
            server.shutdown()
            server.server_close()

    # Older node: refuses the exact replay with 400 but holds and
    # serves that exact statement. The retry is truthfully True.
    server, url = _revocation_stub(400, [revoke.to_dict()])
    try:
        assert publish_revocation_statement(url, revoke)
    finally:
        server.shutdown()
        server.server_close()

    # But a 400 with only a different statement served back (the
    # node holds a rival at the same seq) stays False.
    rival = create_revoke_statement(author, Identity.generate(), seq=1)
    server, url = _revocation_stub(400, [rival.to_dict()])
    try:
        assert not publish_revocation_statement(url, revoke)
    finally:
        server.shutdown()
        server.server_close()


def test_publish_retract_stranger_pre_tombstone_is_false(serving_node):
    """The false-retracted gap: a stranger's pre-tombstone occupies
    the one-per-CID slot for content the node has never seen, so
    the door answers the author's own tombstone 200 ("present")
    while holding only the stranger's. The helper must say False
    — the post can still arrive and be served there — until the
    node holds the content, when the author's tombstone replaces
    the stranger's and the same publish confirms."""
    author, stranger = Identity.generate(), Identity.generate()
    post = Post.create(author, "Mine", "body")
    stranger_statement = create_retract_statement(stranger, post.cid)
    assert serving_node.publish_retract_status(
        stranger_statement) == "stored"

    statement = create_retract_statement(author, post.cid)
    assert not publish_retract_statement(
        serving_node.base_url, statement)
    held = serving_node.get_retract(post.cid)
    assert held is not None
    assert held.author == stranger.public_key_hex

    # Nothing was retracted: the post still arrives and is served
    # (a stranger's pre-tombstone never blocks the author).
    assert serving_node.publish(post)
    assert serving_node.get_post(post.cid) is not None

    # Once the node holds the content, the author's tombstone
    # replaces the stranger's, removes the post, and confirms.
    assert publish_retract_statement(serving_node.base_url, statement)
    assert serving_node.get_post(post.cid) is None
    held = serving_node.get_retract(post.cid)
    assert held is not None and held.rid == statement.rid

    # A retry that signs a fresh statement (the reader does this
    # on every attempt) still confirms: an author-signed
    # tombstone for the CID is already held, even though the RID
    # differs from the one submitted.
    fresh = create_retract_statement(
        author, post.cid, created_at=int(time.time()) - 60)
    assert fresh.rid != statement.rid
    assert publish_retract_statement(serving_node.base_url, fresh)


def _retract_stub(post_status, served):
    """A stub node answering the retract POST with ``post_status``
    and the read-back with ``served`` (a statement dict, or None
    for a 404)."""
    class StubHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep the test output clean
            pass

        def _answer(self, status, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802 - http.server naming
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self._answer(post_status, {"stored": post_status == 200})

        def do_GET(self):  # noqa: N802 - http.server naming
            if served is None:
                self._answer(404, {"error": "no tombstone"})
            else:
                self._answer(200, served)

    server = ThreadingHTTPServer(("127.0.0.1", 0), StubHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def test_publish_retract_lying_and_older_nodes():
    author, stranger = Identity.generate(), Identity.generate()
    post = Post.create(author, "Mine", "body")
    statement = create_retract_statement(author, post.cid)
    stranger_statement = create_retract_statement(stranger, post.cid)
    tampered = {**statement.to_dict(), "signature": "00" * 64}

    # Lying node: answers 200 but serves nothing back, only a
    # stranger's tombstone, or a tampered author tombstone.
    # None of them confirms anything.
    for served in (None, stranger_statement.to_dict(), tampered):
        server, url = _retract_stub(200, served)
        try:
            assert not publish_retract_statement(url, statement)
        finally:
            server.shutdown()
            server.server_close()

    # A POST whose answer was refused or lost still confirms when
    # the node serves the author's tombstone back (it landed, or
    # an earlier attempt did).
    server, url = _retract_stub(400, statement.to_dict())
    try:
        assert publish_retract_statement(url, statement)
    finally:
        server.shutdown()
        server.server_close()

    # But a 400 with only a stranger's tombstone served back
    # stays False.
    server, url = _retract_stub(400, stranger_statement.to_dict())
    try:
        assert not publish_retract_statement(url, statement)
    finally:
        server.shutdown()
        server.server_close()

    # A forged submission is False even when the node serves a
    # genuine author tombstone for the CID.
    forged = RetractStatement.from_dict(tampered)
    assert not forged.verify()
    server, url = _retract_stub(200, statement.to_dict())
    try:
        assert not publish_retract_statement(url, forged)
    finally:
        server.shutdown()
        server.server_close()


def _document_stub(post_status, served):
    """A stub node answering a document POST with ``post_status``
    (an int, or None to drop the connection without answering —
    the lost-answer case, where the document may still have
    landed) and the read-back GET with ``served`` (a document
    dict, or None for a 404)."""
    class StubHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep the test output clean
            pass

        def _answer(self, status, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802 - http.server naming
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if post_status is None:
                # Stored, then the answer was lost on the way back.
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)
                self.connection.close()
                return
            self._answer(post_status,
                         {"stored": post_status == 200})

        def do_GET(self):  # noqa: N802 - http.server naming
            if served is None:
                self._answer(404, {"error": "not held"})
            else:
                self._answer(200, served)

    server = ThreadingHTTPServer(("127.0.0.1", 0), StubHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def _stub_result(post_status, served, helper, document):
    server, url = _document_stub(post_status, served)
    try:
        return helper(url, document)
    finally:
        server.shutdown()
        server.server_close()


def test_publish_post_lost_or_refused_answer_confirms_when_held():
    author = Identity.generate()
    post = Post.create(author, "Hello", "body")
    tampered = {**post.to_dict(), "signature": "00" * 64}

    # The exact post is served back: a refused answer and a lost
    # answer both confirm — it landed, or was already held.
    for post_status in (400, 500, None):
        assert _stub_result(post_status, post.to_dict(),
                            publish_post, post)
    # But a refused/lost answer with nothing, or only a tampered
    # document, served back confirms nothing.
    for post_status, served in ((400, None), (None, None),
                                (400, tampered), (200, None)):
        assert not _stub_result(post_status, served,
                                publish_post, post)


def test_publish_encrypted_lost_or_refused_answer_confirms_when_held():
    author = Identity.generate()
    envelope, _key = EncryptedPost.create(author, "Locked", "secret")
    tampered = {**envelope.to_dict(), "signature": "00" * 64}

    # The exact envelope is served back: a refused answer and a
    # lost answer both confirm, so the author is not told to
    # republish the draft into a fresh envelope and key.
    for post_status in (400, None):
        assert _stub_result(post_status, envelope.to_dict(),
                            publish_encrypted_post, envelope)
    # A lying node (200 with nothing or a tampered envelope
    # served back) and a refused answer holding nothing confirm
    # nothing.
    for post_status, served in ((200, None), (200, tampered),
                                (400, None), (None, tampered)):
        assert not _stub_result(post_status, served,
                                publish_encrypted_post, envelope)


def test_publish_tips_lost_or_refused_answer_confirms_when_held():
    author = Identity.generate()
    profile = TipProfile.create(author, [BTC], updated_at=1000)
    retraction = TipProfile.create(author, [], updated_at=2000)
    tampered = {**retraction.to_dict(), "signature": "00" * 64}

    # The exact retraction is served back: a refused answer and
    # a lost answer both confirm — the author is not falsely
    # told the old addresses are still served.
    for post_status in (400, None):
        assert _stub_result(post_status, retraction.to_dict(),
                            publish_tips, retraction)
    # Superseded: the node holds the newer retraction, so the
    # replayed pre-retraction profile confirms nothing whatever
    # the POST answered.
    for post_status in (200, 400, None):
        assert not _stub_result(post_status, retraction.to_dict(),
                                publish_tips, profile)
    # A lying node (200 with nothing or a tampered profile
    # served back) and a refused answer holding nothing confirm
    # nothing.
    for post_status, served in ((200, None), (200, tampered),
                                (400, None)):
        assert not _stub_result(post_status, served,
                                publish_tips, retraction)

ROOT = Path(__file__).resolve().parent.parent


def test_frontend_publish_confirmation_check_script():
    """The frontend publish paths follow the same rule: the
    read-back is the whole verdict for post, envelope and tip
    profile, whatever the POST answered. Drives
    ``scripts/publish_check.py``, which compiles the real
    ``frontend/src/lib/api.ts`` and runs it in Node against a
    fake fetch. Skipped where node or the frontend toolchain is
    unavailable."""
    if shutil.which("node") is None:
        pytest.skip("node is not on PATH")
    if not (ROOT / "frontend" / "node_modules" / ".bin"
            / "tsc").exists():
        pytest.skip("frontend dependencies not installed "
                    "(run `npm ci` in frontend/)")
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "publish_check.py")],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS: publish confirmation verified" in result.stdout
    assert ("[ok] post: lost POST answer + exact read-back "
            "confirms") in result.stdout
    assert ("[ok] envelope: refused POST + exact read-back "
            "confirms") in result.stdout
    assert ("[ok] tips: lost POST answer + exact retraction "
            "read-back confirms") in result.stdout
    assert ("[ok] tips: superseded profile confirms nothing "
            "(lost)") in result.stdout
