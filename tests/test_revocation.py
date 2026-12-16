"""Tests for key revocation and rotation (v1.0 milestone, finding C3).

A stolen author key used to mean permanent impersonation. Now an
author can pre-commit to a successor key while safe (``commit``) and
later revoke/rotate (``revoke``); a rotation matching the earlier
commitment is *committed*, any other revoke is recorded but labelled
*uncommitted*, because a thief holding the key could have signed it.
The tests below pin both the guarantees and the honest limits:
revocation never proves theft, posts from a revoked key are not
refused or deleted, and sequence/timestamp are author-asserted.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import hashlib
import json
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode, publish_revocation_statement
from cypherstack.post import Post
from cypherstack.publication import render_publication_page
from cypherstack.revocation import (
    RevocationStatement,
    create_commit_statement,
    create_revoke_statement,
    resolve_status,
    successor_commitment,
    verify_statement,
)

NOW = 1_700_000_000


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def author():
    return Identity.generate()


@pytest.fixture()
def successor():
    return Identity.generate()


@pytest.fixture()
def live_node(tmp_path):
    node = VolunteerNode("revocation", tmp_path / "node",
                         port=_free_port())
    node.serve()
    yield node
    node.stop()


def _get(node, path):
    try:
        with urlopen(f"http://127.0.0.1:{node.port}{path}") as resp:
            return resp.status, resp.read().decode("utf-8")
    except HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


def _post_json(node, path, payload):
    req = Request(f"http://127.0.0.1:{node.port}{path}",
                  data=json.dumps(payload).encode("utf-8"),
                  headers={"Content-Type": "application/json"},
                  method="POST")
    try:
        with urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# Creation, verification, tampering
# ---------------------------------------------------------------------------

def test_commit_round_trip(author, successor):
    statement = create_commit_statement(author, successor, seq=1,
                                        created_at=NOW)
    assert statement.kind == "commit"
    assert statement.rid.startswith("cs1-rev-")
    assert statement.successor_commit == hashlib.sha256(
        successor.public_key).hexdigest()
    assert statement.successor is None
    assert statement.verify(now=NOW)
    rebuilt = RevocationStatement.from_json(statement.to_json())
    assert rebuilt == statement
    assert rebuilt.verify(now=NOW)
    assert verify_statement(statement.to_dict(), now=NOW)
    assert verify_statement(statement.to_json(), now=NOW)


def test_revoke_round_trip_with_and_without_successor(author, successor):
    rotated = create_revoke_statement(author, successor.public_key_hex,
                                      seq=2, created_at=NOW)
    assert rotated.successor == successor.public_key_hex
    assert rotated.verify(now=NOW)
    retired = create_revoke_statement(author, seq=2, created_at=NOW)
    assert retired.successor is None
    assert retired.verify(now=NOW)
    assert RevocationStatement.from_dict(retired.to_dict()) == retired


def test_tampered_statement_never_verifies(author, successor):
    statement = create_revoke_statement(author, successor, seq=1,
                                        created_at=NOW)
    for field, value in [("successor", Identity.generate().public_key_hex),
                         ("seq", 99),
                         ("created_at", NOW - 10),
                         ("author", Identity.generate().public_key_hex),
                         ("signature", "00" * 64),
                         ("rid", "cs1-rev-" + "00" * 32)]:
        data = statement.to_dict()
        data[field] = value
        assert not RevocationStatement.from_dict(data).verify(now=NOW), field
        assert not verify_statement(data, now=NOW), field


def test_strict_schema_rejects_unknown_and_missing_fields(author, successor):
    statement = create_commit_statement(author, successor, seq=1,
                                        created_at=NOW)
    data = statement.to_dict()
    data["note"] = "trust me"
    with pytest.raises(ValueError):
        RevocationStatement.from_dict(data)
    data = statement.to_dict()
    del data["seq"]
    with pytest.raises(ValueError):
        RevocationStatement.from_dict(data)
    # A commit may not smuggle the successor key itself.
    data = statement.to_dict()
    data["successor"] = successor.public_key_hex
    with pytest.raises(ValueError):
        RevocationStatement.from_dict(data)
    data = statement.to_dict()
    data["kind"] = "unrevoke"
    with pytest.raises(ValueError):
        RevocationStatement.from_dict(data)
    data = statement.to_dict()
    data["seq"] = "1"  # no coercion
    with pytest.raises(ValueError):
        RevocationStatement.from_dict(data)


def test_successor_must_be_a_different_valid_key(author, successor):
    with pytest.raises(ValueError):
        create_revoke_statement(author, author, seq=1)
    with pytest.raises(ValueError):
        create_commit_statement(author, author.public_key_hex, seq=1)
    for bad in ["xyz", "ab" * 16, "zz" * 32, "", None]:
        with pytest.raises(ValueError):
            create_commit_statement(author, bad, seq=1)
    # Uppercase reader input is normalised author-side...
    statement = create_revoke_statement(
        author, successor.public_key_hex.upper(), seq=1, created_at=NOW)
    assert statement.successor == successor.public_key_hex
    assert statement.verify(now=NOW)
    # ...but a non-canonical successor on the wire never verifies.
    data = statement.to_dict()
    data["successor"] = successor.public_key_hex.upper()
    assert not RevocationStatement.from_dict(data).verify(now=NOW)


def test_commit_hash_must_be_64_hex(author, successor):
    statement = create_commit_statement(author, successor, seq=1,
                                        created_at=NOW)
    for bad in ["ab" * 16, "AB" * 32, "zz" * 32, successor.public_key_hex]:
        data = statement.to_dict()
        data["successor_commit"] = bad
        # Even re-addressed and re-signed by the author, a malformed
        # commitment (or a commitment to a revealed key that is not
        # the hash) is refused on form.
        assert not RevocationStatement.from_dict(data).verify(now=NOW), bad
    with pytest.raises(ValueError):
        successor_commitment("not-a-key")


def test_seq_must_be_a_positive_integer(author, successor):
    for bad in [0, -1, True, "1", 1.5, 2**63]:
        with pytest.raises(ValueError):
            create_commit_statement(author, successor, seq=bad)


def test_future_dated_statement_is_refused(author, successor):
    future = int(time.time()) + 10 * 86_400
    with pytest.raises(ValueError):
        create_revoke_statement(author, successor, seq=1,
                                created_at=future)
    # A statement signed elsewhere with a far-future date does not
    # verify now (F7/F8 future-pinning), but verifies once real
    # time catches up.
    statement = create_revoke_statement(author, successor, seq=1,
                                        created_at=NOW + 10 * 86_400)
    assert not statement.verify(now=NOW)
    assert statement.verify(now=NOW + 10 * 86_400)


# ---------------------------------------------------------------------------
# Status resolution: committed vs uncommitted
# ---------------------------------------------------------------------------

def test_status_active_and_committed(author, successor):
    assert resolve_status([], author=author.public_key_hex).state == "active"
    commit = create_commit_statement(author, successor, seq=1,
                                     created_at=NOW)
    status = resolve_status([commit], now=NOW)
    assert status.state == "committed"
    assert not status.is_revoked
    assert status.successor is None  # hash only; successor not revealed
    assert status.successor_commit == successor_commitment(
        successor.public_key_hex)


def test_committed_rotation(author, successor):
    commit = create_commit_statement(author, successor, seq=1,
                                     created_at=NOW)
    revoke = create_revoke_statement(author, successor, seq=2,
                                     created_at=NOW)
    status = resolve_status([revoke, commit], now=NOW)  # order-free
    assert status.state == "rotated"
    assert status.committed
    assert status.is_revoked
    assert status.successor == successor.public_key_hex


def test_uncommitted_rotation_and_retirement(author, successor):
    revoke = create_revoke_statement(author, successor, seq=1,
                                     created_at=NOW)
    status = resolve_status([revoke], now=NOW)
    assert status.state == "rotated"
    assert not status.committed
    retired = create_revoke_statement(author, seq=1, created_at=NOW)
    status = resolve_status([retired], now=NOW)
    assert status.state == "revoked"
    assert status.successor is None
    assert not status.committed


def test_commit_after_revoke_does_not_make_it_committed(author, successor):
    revoke = create_revoke_statement(author, successor, seq=1,
                                     created_at=NOW)
    late_commit = create_commit_statement(author, successor, seq=2,
                                          created_at=NOW)
    status = resolve_status([revoke, late_commit], now=NOW)
    assert status.state == "rotated"  # revoke is terminal
    assert not status.committed


def test_rotation_to_other_key_than_committed_is_uncommitted(
        author, successor):
    commit = create_commit_statement(author, successor, seq=1,
                                     created_at=NOW)
    other = Identity.generate()
    revoke = create_revoke_statement(author, other, seq=2, created_at=NOW)
    status = resolve_status([commit, revoke], now=NOW)
    assert status.state == "rotated"
    assert not status.committed
    assert status.successor == other.public_key_hex


def test_resolver_ignores_invalid_and_foreign_statements(author, successor):
    foreign = create_revoke_statement(successor, author, seq=5,
                                      created_at=NOW)
    forged = create_revoke_statement(author, successor, seq=5,
                                     created_at=NOW).to_dict()
    forged["seq"] = 6  # breaks the RID/signature
    status = resolve_status([foreign, forged],
                            author=author.public_key_hex, now=NOW)
    assert status.state == "active"


# ---------------------------------------------------------------------------
# Node storage: seq monotonicity, terminal revoke, persistence
# ---------------------------------------------------------------------------

def test_node_seq_monotonicity_per_slot(tmp_path, author, successor):
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    newer = create_commit_statement(author, successor, seq=2,
                                    created_at=NOW)
    older = create_commit_statement(author, Identity.generate(), seq=1,
                                    created_at=NOW)
    assert node.publish_revocation(newer)
    assert not node.publish_revocation(older)   # older never replaces
    assert node.publish_revocation_status(older) == "not_newer"
    # Re-publishing the exact held statement is idempotent: present,
    # True, and still exactly one stored statement — a retry after a
    # lost answer must not read as "no node accepted it".
    assert node.publish_revocation_status(newer) == "present"
    assert node.publish_revocation(newer)
    # A *different* statement at the same seq is not present and
    # never replaces the held one.
    rival = create_commit_statement(author, Identity.generate(), seq=2,
                                    created_at=NOW)
    assert rival.rid != newer.rid
    assert node.publish_revocation_status(rival) == "not_newer"
    assert not node.publish_revocation(rival)
    stored = node.get_revocation_statements(author.public_key_hex)
    assert [s.rid for s in stored] == [newer.rid]
    # The revoke slot is independent: a revoke with a lower seq than
    # the commit is still recorded (it is terminal), just uncommitted.
    revoke = create_revoke_statement(author, successor, seq=1,
                                     created_at=NOW)
    assert node.publish_revocation(revoke)
    status = node.revocation_status(author.public_key_hex)
    assert status.state == "rotated"
    assert not status.committed


def test_node_late_commit_upgrades_to_committed(tmp_path, author, successor):
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    revoke = create_revoke_statement(author, successor, seq=2,
                                     created_at=NOW)
    commit = create_commit_statement(author, successor, seq=1,
                                     created_at=NOW)
    assert node.publish_revocation(revoke)
    assert not node.revocation_status(author.public_key_hex).committed
    # The pre-commitment gossips in late: accepted, status upgrades.
    assert node.publish_revocation(commit)
    status = node.revocation_status(author.public_key_hex)
    assert status.state == "rotated" and status.committed


def test_node_committed_rotation_is_final(tmp_path, author, successor):
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    commit = create_commit_statement(author, successor, seq=1,
                                     created_at=NOW)
    revoke = create_revoke_statement(author, successor, seq=2,
                                     created_at=NOW)
    assert node.publish_revocation(commit)
    assert node.publish_revocation(revoke)
    thief = Identity.generate()
    # A later uncommitted revoke (what a thief would sign) and a
    # later commit (erasing the evidence) are both refused.
    assert node.publish_revocation_status(
        create_revoke_statement(author, thief, seq=3,
                                created_at=NOW)) == "refused"
    assert not node.publish_revocation(
        create_revoke_statement(author, thief, seq=3, created_at=NOW))
    assert not node.publish_revocation(
        create_commit_statement(author, thief, seq=3, created_at=NOW))
    # But re-publishing the exact commit and the exact revoke this
    # node already holds is present/True, not refused: the
    # committed-final rule bars different statements, not a retry
    # of the rotation itself. Still exactly two stored statements.
    assert node.publish_revocation_status(commit) == "present"
    assert node.publish_revocation_status(revoke) == "present"
    assert node.publish_revocation(commit)
    assert node.publish_revocation(revoke)
    assert len(node.get_revocation_statements(
        author.public_key_hex)) == 2
    status = node.revocation_status(author.public_key_hex)
    assert status.committed
    assert status.successor == successor.public_key_hex


def test_node_rejects_unverified_statement(tmp_path, author, successor):
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    data = create_revoke_statement(author, successor, seq=1,
                                   created_at=NOW).to_dict()
    data["successor"] = Identity.generate().public_key_hex
    assert not node.publish_revocation(RevocationStatement.from_dict(data))
    assert node.revocation_authors() == []


def test_persistence_across_restart(tmp_path, author, successor):
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    assert node.publish_revocation(
        create_commit_statement(author, successor, seq=1, created_at=NOW))
    assert node.publish_revocation(
        create_revoke_statement(author, successor, seq=2, created_at=NOW))
    restarted = VolunteerNode("n", tmp_path / "n", port=_free_port())
    status = restarted.revocation_status(author.public_key_hex)
    assert status.state == "rotated" and status.committed
    assert len(restarted.get_revocation_statements(
        author.public_key_hex)) == 2
    # A damaged file is skipped at startup, never trusted.
    (tmp_path / "n" / "revocations" / "junk.json").write_text("{nope")
    again = VolunteerNode("n", tmp_path / "n", port=_free_port())
    assert again.revocation_status(author.public_key_hex).committed


def test_posts_from_revoked_key_are_not_refused(tmp_path, author, successor):
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    assert node.publish_revocation(
        create_revoke_statement(author, successor, seq=1, created_at=NOW))
    post = Post.create(author, "Still here", "Revocation is not a "
                       "takedown.", created_at=NOW)
    assert node.publish(post)
    assert node.get_post(post.cid) is not None


# ---------------------------------------------------------------------------
# HTTP routes, gossip, publication banner
# ---------------------------------------------------------------------------

def test_http_post_get_and_listing(live_node, author, successor):
    commit = create_commit_statement(author, successor, seq=1)
    status, body = _post_json(live_node, "/revocation", commit.to_dict())
    assert status == 200 and body["stored"] and body["rid"] == commit.rid
    assert body["status"]["state"] == "committed"
    # Replaying the exact held statement is idempotent: 200, the
    # same stored answer, and still one stored statement — a retry
    # after a lost answer must not read as a refusal.
    status, body = _post_json(live_node, "/revocation", commit.to_dict())
    assert status == 200 and body["stored"] and body["rid"] == commit.rid
    assert len(live_node.get_revocation_statements(
        author.public_key_hex)) == 1
    # A different statement at the same seq does not advance state
    # and never replaces the held one: 400.
    rival = create_commit_statement(author, Identity.generate(), seq=1)
    assert _post_json(live_node, "/revocation", rival.to_dict())[0] == 400
    assert [s.rid for s in live_node.get_revocation_statements(
        author.public_key_hex)] == [commit.rid]
    status, raw = _get(live_node, "/revocations")
    assert status == 200
    assert json.loads(raw)["authors"] == [author.public_key_hex]
    status, raw = _get(live_node,
                       f"/author/{author.public_key_hex}/revocation")
    payload = json.loads(raw)
    assert status == 200
    assert payload["status"]["state"] == "committed"
    assert [s["rid"] for s in payload["statements"]] == [commit.rid]
    # Unknown author and malformed key are 404.
    unknown = Identity.generate().public_key_hex
    assert _get(live_node, f"/author/{unknown}/revocation")[0] == 404
    assert _get(live_node, "/author/not-a-key/revocation")[0] == 404
    # Invalid statement is 400, never stored.
    bad = commit.to_dict()
    bad["seq"] = 7
    assert _post_json(live_node, "/revocation", bad)[0] == 400
    # The remote publish helper speaks the same route, and
    # retrying the exact revoke after the committed rotation is
    # True — the node holds and serves that very statement.
    revoke = create_revoke_statement(author, successor, seq=2)
    assert publish_revocation_statement(
        f"http://127.0.0.1:{live_node.port}", revoke)
    assert publish_revocation_statement(
        f"http://127.0.0.1:{live_node.port}", revoke)
    assert publish_revocation_statement(
        f"http://127.0.0.1:{live_node.port}", commit)
    status = live_node.revocation_status(author.public_key_hex)
    assert status.state == "rotated" and status.committed


def test_http_gossip_replication_between_two_nodes(
        tmp_path, author, successor):
    source = VolunteerNode("source", tmp_path / "a", port=_free_port())
    target = VolunteerNode("target", tmp_path / "b", port=_free_port())
    source.serve()
    target.serve()
    try:
        assert source.publish_revocation(
            create_commit_statement(author, successor, seq=1))
        assert source.publish_revocation(
            create_revoke_statement(author, successor, seq=2))
        target.sync_with_peer(f"http://127.0.0.1:{source.port}")
        status = target.revocation_status(author.public_key_hex)
        assert status.state == "rotated" and status.committed
        assert status.successor == successor.public_key_hex
        assert len(target.get_revocation_statements(
            author.public_key_hex)) == 2
        # A second round is a no-op, not an error.
        target.sync_with_peer(f"http://127.0.0.1:{source.port}")
        assert target.revocation_status(
            author.public_key_hex).committed
    finally:
        source.stop()
        target.stop()


def test_websocket_gossip_replication_both_directions(
        tmp_path, author, successor):
    # Revocation statements travel over WebSocket gossip too, in
    # both directions of one session: the client sends what the
    # server lacks and stores what the server sends.
    a = VolunteerNode("a", tmp_path / "a", port=_free_port())
    b = VolunteerNode("b", tmp_path / "b", port=_free_port())
    a.serve()
    b.serve()
    try:
        # A holds the commit; B holds only the (uncommitted) revoke.
        assert a.publish_revocation(
            create_commit_statement(author, successor, seq=1))
        assert b.publish_revocation(
            create_revoke_statement(author, successor, seq=2))
        assert not b.revocation_status(author.public_key_hex).committed
        # B syncs with A over ws://: B receives the commit (status
        # upgrades to committed) and A receives the revoke.
        b.sync_with_peer(f"ws://127.0.0.1:{a.port}")
        for node in (a, b):
            status = node.revocation_status(author.public_key_hex)
            assert status.state == "rotated" and status.committed
            assert len(node.get_revocation_statements(
                author.public_key_hex)) == 2
        # A second round is a no-op, not an error.
        b.sync_with_peer(f"ws://127.0.0.1:{a.port}")
        assert b.revocation_status(author.public_key_hex).committed
    finally:
        a.stop()
        b.stop()


def test_websocket_live_push_delivers_revocation(
        tmp_path, author, successor):
    # A statement published to a node reaches its live WebSocket
    # subscribers at once, and a subscribing node stores it.
    a = VolunteerNode("a", tmp_path / "a", port=_free_port())
    b = VolunteerNode("b", tmp_path / "b", port=_free_port())
    a.serve()
    b.serve()
    stop = threading.Event()
    thread = threading.Thread(
        target=lambda: b.subscribe_to_peer(
            f"ws://127.0.0.1:{a.port}", lambda post: None, stop),
        daemon=True)
    thread.start()
    try:
        time.sleep(0.5)  # let the hello/have/done exchange finish
        assert a.publish_revocation(
            create_revoke_statement(author, successor, seq=1))
        deadline = time.time() + 5
        while time.time() < deadline:
            if b.revocation_status(
                    author.public_key_hex).state == "rotated":
                break
            time.sleep(0.1)
        assert b.revocation_status(
            author.public_key_hex).state == "rotated"
    finally:
        stop.set()
        thread.join(timeout=5)
        a.stop()
        b.stop()


def test_websocket_tampered_revocation_is_rejected(
        tmp_path, author, successor):
    # A statement altered after signing is refused at the door,
    # exactly as over HTTP; malformed summaries never break gossip.
    from cypherstack.websocket import client_connect
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    node.serve()
    try:
        tampered = create_revoke_statement(
            author, successor, seq=1).to_dict()
        tampered["seq"] = 9  # signature no longer matches
        with client_connect(f"ws://127.0.0.1:{node.port}/gossip") as conn:
            conn.send_text(json.dumps({
                "type": "hello", "cids": [],
                "revocations": [{"author": "junk"}, "nonsense",
                                {"author": author.public_key_hex,
                                 "kind": "revoke", "seq": True}]}))
            conn.recv_text(timeout=5)  # have
            conn.recv_text(timeout=5)  # done (nothing to send us)
            conn.send_text(json.dumps(
                {"type": "revocation", "statement": tampered}))
            conn.send_text(json.dumps({"type": "bye"}))
            ack = json.loads(conn.recv_text(timeout=5))
            assert ack["type"] == "stored" and ack["new"] == 0
        assert node.get_revocation_statements(
            author.public_key_hex) == []
    finally:
        node.stop()


def test_publication_banner_committed_and_uncommitted(
        tmp_path, author, successor):
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    post = Post.create(author, "Hello", "Body.", created_at=NOW)
    assert node.publish(post)
    assert node.publish_revocation(
        create_commit_statement(author, successor, seq=1, created_at=NOW))
    assert node.publish_revocation(
        create_revoke_statement(author, successor, seq=2, created_at=NOW))
    page = render_publication_page(
        author.public_key_hex, [post], "http://node.example",
        revocation=node.revocation_status(author.public_key_hex).to_dict())
    assert "revoked and rotated" in page
    assert "committed rotation" in page
    assert f"/author/{successor.public_key_hex}" in page
    assert "Hello" in page  # posts remain listed: not a takedown

    other_author, other_successor = Identity.generate(), Identity.generate()
    status = resolve_status(
        [create_revoke_statement(other_author, other_successor, seq=1,
                                 created_at=NOW)], now=NOW)
    page = render_publication_page(
        other_author.public_key_hex, [], "http://node.example",
        revocation=status.to_dict())
    assert "uncommitted rotation" in page
    assert "verify the successor" in page


def test_publication_banner_escapes_and_validates_successor(author):
    # A hand-built status dict with a hostile successor must not
    # inject markup or a link.
    page = render_publication_page(
        author.public_key_hex, [], "http://node.example",
        revocation={"state": "rotated", "committed": False,
                    "successor": '"><script>alert(1)</script>'})
    assert "<script>" not in page
    assert "This key has been revoked" in page
    # No revocation, no banner.
    page = render_publication_page(author.public_key_hex, [],
                                   "http://node.example")
    assert "revoked" not in page


def test_live_publication_page_shows_banner(live_node, author, successor):
    post = Post.create(author, "Hello", "Body.")
    assert live_node.publish(post)
    assert live_node.publish_revocation(
        create_revoke_statement(author, successor, seq=1))
    status, page = _get(live_node, f"/author/{author.public_key_hex}")
    assert status == 200
    assert "revoked and rotated" in page
    assert "uncommitted rotation" in page
    # A revoked key with no posts still gets a page, so readers
    # following the old key learn where the author went.
    lonely = Identity.generate()
    assert live_node.publish_revocation(
        create_revoke_statement(lonely, successor, seq=1))
    status, page = _get(live_node, f"/author/{lonely.public_key_hex}")
    assert status == 200
    assert "revoked and rotated" in page


# ---------------------------------------------------------------------------
# TypeScript mirror check
# ---------------------------------------------------------------------------

def test_revocation_typescript_check_script():
    """End-to-end check of frontend/src/lib/revocation.ts against Python.

    The check compiles the real module with the project's own ``tsc``
    and runs it in Node: same content IDs and signatures as Python
    for a fixed identity, statements verify in both directions,
    tampered/forged/malformed statements rejected, and key-status
    resolution agrees case by case. Skipped where node or the
    frontend toolchain is unavailable.
    """
    root = Path(__file__).resolve().parent.parent
    if shutil.which("node") is None:
        pytest.skip("node is not on PATH")
    if not (root / "frontend" / "node_modules" / ".bin" / "tsc").exists():
        pytest.skip("frontend dependencies not installed (run `npm ci` in frontend/)")
    result = subprocess.run(
        [sys.executable, str(root / "scripts" / "revocation_check.py")],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS: revocation verified" in result.stdout
    assert "[ok] commit content ID matches Python" in result.stdout
    assert "[ok] forged signature rejected" in result.stdout
    assert "[ok] resolveKeyStatus agrees with Python (committed rotation" in result.stdout
    assert "[ok] TypeScript statements verify in Python" in result.stdout
