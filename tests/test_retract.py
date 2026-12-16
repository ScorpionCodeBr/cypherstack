"""Tests for author-signed retract in the reader (frontend parity).

The tombstone itself froze into spec v1 with Python/node/gossip
coverage (``tests/test_spec_freeze.py``,
``tests/test_websocket_retract.py``); these tests pin the reader
half: the TypeScript mirror agrees with Python byte for byte, and
the exact HTTP flow the reader uses (``POST /retract``,
``GET /retracts``, ``GET /retract/<cid>``) accepts the author's
tombstone and refuses a stranger's. They also pin the Python
author's remote publish helper (``publish_retract_statement``),
the counterpart of the helpers for posts, envelopes, tip profiles
and revocation statements.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode, publish_retract_statement
from cypherstack.post import Post
from cypherstack.retract import (
    RetractStatement,
    create_retract_statement,
)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def serving_node(tmp_path):
    node = VolunteerNode("reader", tmp_path / "reader",
                         port=_free_port())
    node.serve()
    yield node
    node.stop()


def _post_json(url, payload):
    request = Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8"))


def _get_json(url):
    try:
        with urlopen(url) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as error:
        return error.code, json.loads(error.read().decode("utf-8"))


def test_reader_retract_flow_over_http(serving_node):
    """The reader's flow: sign locally, POST the tombstone, and the
    node stops serving the post while the tombstone itself stays
    fetchable and verifiable for other readers."""
    author = Identity.generate()
    post = Post.create(author, "Retract me", "body")
    assert serving_node.publish(post)
    statement = create_retract_statement(author, post.cid)

    status, body = _post_json(f"{serving_node.base_url}/retract",
                              statement.to_dict())
    assert status == 200
    assert body == {"stored": True, "rid": statement.rid,
                    "cid": post.cid}

    status, listing = _get_json(f"{serving_node.base_url}/posts")
    assert status == 200 and post.cid not in listing["cids"]
    status, retracts = _get_json(f"{serving_node.base_url}/retracts")
    assert status == 200 and retracts == {"cids": [post.cid]}

    # Another reader fetches the statement and verifies it locally
    # before hiding anything: it must verify, name the post, and be
    # signed by the post's own author key.
    status, fetched = _get_json(
        f"{serving_node.base_url}/retract/{post.cid}")
    assert status == 200
    rebuilt = RetractStatement.from_dict(fetched)
    assert rebuilt.verify()
    assert rebuilt.cid == post.cid
    assert rebuilt.author == post.author

    # Re-publishing the same tombstone is accepted (already known),
    # so a reader retrying after a timeout does not error.
    status, _ = _post_json(f"{serving_node.base_url}/retract",
                           statement.to_dict())
    assert status == 200


def test_stranger_tombstone_refused_over_http(serving_node):
    """Anyone can sign a tombstone naming someone else's CID; the
    node refuses it for a held post and keeps serving the post."""
    author, stranger = Identity.generate(), Identity.generate()
    post = Post.create(author, "Mine", "body")
    assert serving_node.publish(post)
    statement = create_retract_statement(stranger, post.cid)
    assert statement.verify()  # valid signature, wrong key

    status, _ = _post_json(f"{serving_node.base_url}/retract",
                           statement.to_dict())
    assert status == 400

    status, listing = _get_json(f"{serving_node.base_url}/posts")
    assert status == 200 and post.cid in listing["cids"]
    status, retracts = _get_json(f"{serving_node.base_url}/retracts")
    assert status == 200 and retracts == {"cids": []}
    status, _ = _get_json(f"{serving_node.base_url}/retract/{post.cid}")
    assert status == 404


def test_publish_retract_statement_remote_helper(serving_node):
    """A Python author retracts on a remote node through the helper,
    like every other signed kind: stored, replay-safe, and the node
    stops serving the post while keeping the tombstone to gossip."""
    author = Identity.generate()
    post = Post.create(author, "Retract me remotely", "body")
    assert serving_node.publish(post)
    statement = create_retract_statement(author, post.cid)

    # A trailing slash on the node URL is accepted, as with the
    # other publish helpers.
    assert publish_retract_statement(
        f"{serving_node.base_url}/", statement)
    assert serving_node.get_post(post.cid) is None
    held = serving_node.get_retract(post.cid)
    assert held is not None and held.rid == statement.rid
    assert held.verify()

    # Retrying after a timeout does not error: already known is True.
    assert publish_retract_statement(serving_node.base_url, statement)


def test_publish_retract_statement_refusals(serving_node):
    """The helper reports False — never raises, never half-stores —
    for a stranger's tombstone, a forged one, an unreachable node,
    and a .onion node without a Tor proxy (fails closed)."""
    author, stranger = Identity.generate(), Identity.generate()
    post = Post.create(author, "Mine", "body")
    assert serving_node.publish(post)

    stranger_statement = create_retract_statement(stranger, post.cid)
    assert not publish_retract_statement(
        serving_node.base_url, stranger_statement)

    forged = RetractStatement.from_dict({
        **create_retract_statement(author, post.cid).to_dict(),
        "created_at": 1,
    })
    assert not forged.verify()
    assert not publish_retract_statement(serving_node.base_url, forged)

    # The post is untouched and no tombstone was stored.
    assert serving_node.get_post(post.cid) is not None
    assert serving_node.get_retract(post.cid) is None

    statement = create_retract_statement(author, post.cid)
    assert not publish_retract_statement(
        f"http://127.0.0.1:{_free_port()}", statement, timeout=2)
    # No proxy: the .onion name must never reach clearnet DNS.
    assert not publish_retract_statement(
        f"http://{'a' * 56}.onion:{serving_node.port}", statement)
    assert serving_node.get_post(post.cid) is not None


def test_retract_typescript_check_script():
    """End-to-end check of frontend/src/lib/retract.ts against Python.

    The check compiles the real module with the project's own ``tsc``
    and runs it in Node: same content ID and signature as Python
    for a fixed identity, statements verify in both directions,
    tampered/forged/malformed statements rejected, and only the
    post's own author key retracts it. Skipped where node or the
    frontend toolchain is unavailable.
    """
    root = Path(__file__).resolve().parent.parent
    if shutil.which("node") is None:
        pytest.skip("node is not on PATH")
    if not (root / "frontend" / "node_modules" / ".bin" / "tsc").exists():
        pytest.skip("frontend dependencies not installed (run `npm ci` in frontend/)")
    result = subprocess.run(
        [sys.executable, str(root / "scripts" / "retract_check.py")],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS: retract verified" in result.stdout
    assert "[ok] retract content ID matches Python" in result.stdout
    assert "[ok] forged signature rejected" in result.stdout
    assert "[ok] stranger's tombstone retracts nothing" in result.stdout
    assert "[ok] TypeScript statement verifies in Python" in result.stdout
    assert "[ok] envelope retract statement identical to Python" in result.stdout
    assert "[ok] author's tombstone retracts the envelope" in result.stdout
    assert "[ok] stranger's tombstone retracts no envelope" in result.stdout
    assert "[ok] create rejects a tip-profile CID" in result.stdout
    assert "[ok] TypeScript envelope statement verifies in Python" in result.stdout
