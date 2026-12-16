"""Author-signed retract tombstones for encrypted envelopes.

Post-v1.0 hardening (2026-12-16): a tombstone's ``cid`` may name
an encrypted envelope (``cs1-enc-…``) as well as a plain post —
same version 1, same RID/signature construction. These tests pin
the node half: the author's tombstone removes a held envelope and
refuses re-admission (even after an operator undelete or a
copy-back plus restart), a stranger's tombstone removes nothing
and a stranger's pre-tombstone for an unseen envelope does not
block the real author's envelope, and the tombstone propagates
over HTTP and WebSocket gossip. Tip-profile TIDs stay
not retract-able. The reader half is pinned by
``scripts/retract_check.py`` / ``scripts/offline_check.py`` (see
``tests/test_retract.py``, ``tests/test_offline.py``).

Honest limit, by design: an older node rejects an envelope
tombstone as invalid and keeps serving the envelope, and
retracting an envelope does not unshare a key already sold or
shared — ciphertext copies elsewhere stay decryptable by key
holders (see ``docs/DELETION.md``).

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import socket
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from cypherstack.antispam import AdmissionPolicy
from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.retract import (
    RetractStatement,
    compute_rid,
    create_retract_statement,
    is_retractable_cid,
)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _node(tmp_path, name="node", **kwargs):
    return VolunteerNode(name, tmp_path / name, port=_free_port(),
                         **kwargs)


def _envelope(author, title="Locked"):
    envelope, _key = EncryptedPost.create(author, title, "sealed body")
    return envelope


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


def test_envelope_tombstone_verifies_and_tip_tid_rejected():
    author = Identity.generate()
    envelope = _envelope(author)
    statement = create_retract_statement(author, envelope.cid)
    assert statement.verify()
    rebuilt = RetractStatement.from_json(statement.to_json())
    assert rebuilt.verify() and rebuilt.cid == envelope.cid
    assert is_retractable_cid(envelope.cid)
    assert is_retractable_cid("cs1-" + "a" * 64)
    assert not is_retractable_cid("cs1-tip-" + "a" * 64)
    assert not is_retractable_cid(statement.rid)

    # A tip-profile TID is never retract-able: creation refuses it,
    # and even a hand-signed statement naming one (correct RID,
    # correct signature) does not verify.
    tip_tid = "cs1-tip-" + "a" * 64
    with pytest.raises(ValueError):
        create_retract_statement(author, tip_tid)
    forged = RetractStatement(
        author=author.public_key_hex, cid=tip_tid,
        created_at=statement.created_at)
    forged.rid = compute_rid(forged._unsigned_payload())
    forged.signature = author.sign(forged.rid.encode("utf-8")).hex()
    assert not forged.verify()


def test_author_tombstone_removes_held_envelope(tmp_path):
    author = Identity.generate()
    envelope = _envelope(author)
    node = _node(tmp_path)
    assert node.publish_encrypted(envelope)
    envelope_file = (tmp_path / "node" / "encrypted"
                     / f"{envelope.cid}.json")
    assert envelope_file.exists()

    statement = create_retract_statement(author, envelope.cid)
    assert node.publish_retract_status(statement) == "stored"
    assert node.get_encrypted(envelope.cid) is None
    assert not envelope_file.exists()
    assert node.retract_cids() == [envelope.cid]
    assert node.store.is_denied(envelope.cid)

    # Re-admission is refused, and an operator undelete does not
    # resurrect it: the tombstone itself keeps refusing.
    assert node.publish_encrypted_status(envelope) == "refused"
    assert node.undelete_content(envelope.cid)
    assert node.publish_encrypted_status(envelope) == "refused"
    assert node.get_encrypted(envelope.cid) is None

    # Re-publishing the same tombstone is a no-op, not an error.
    assert node.publish_retract_status(statement) == "present"


def test_stranger_tombstone_for_held_envelope_refused(tmp_path):
    author, stranger = Identity.generate(), Identity.generate()
    envelope = _envelope(author)
    node = _node(tmp_path)
    assert node.publish_encrypted(envelope)

    statement = create_retract_statement(stranger, envelope.cid)
    assert statement.verify()  # valid signature, wrong key
    assert node.publish_retract_status(statement) == "refused"
    assert node.get_encrypted(envelope.cid) is not None
    assert node.retract_cids() == []
    assert not node.store.is_denied(envelope.cid)


def test_unseen_author_tombstone_refuses_envelope_without_quota(tmp_path):
    author = Identity.generate()
    envelope = _envelope(author)
    # One post per author per hour: if the refused envelope
    # consumed quota, the author's next envelope would be over it.
    node = _node(tmp_path, admission_policy=AdmissionPolicy(
        max_posts_per_author_per_hour=1))
    assert node.publish_retract(
        create_retract_statement(author, envelope.cid))

    assert node.publish_encrypted_status(envelope) == "refused"
    assert node.get_encrypted(envelope.cid) is None
    other = _envelope(author, "Still allowed")
    assert node.publish_encrypted_status(other) == "new"


def test_stranger_pre_tombstone_does_not_block_author_envelope(tmp_path):
    author, stranger = Identity.generate(), Identity.generate()
    envelope = _envelope(author)
    node = _node(tmp_path)
    # Stored while unseen (nobody can tell yet whose envelope it
    # names), but it must not block the real author's envelope.
    assert node.publish_retract(
        create_retract_statement(stranger, envelope.cid))
    assert node.publish_encrypted_status(envelope) == "new"
    assert node.get_encrypted(envelope.cid) is not None

    # Once the node holds the envelope, the author's own tombstone
    # replaces the stranger's in the one-per-CID slot and removes
    # the envelope.
    statement = create_retract_statement(author, envelope.cid)
    assert node.publish_retract_status(statement) == "stored"
    assert node.get_encrypted(envelope.cid) is None
    held = node.get_retract(envelope.cid)
    assert held is not None and held.author == author.public_key_hex
    assert node.publish_encrypted_status(envelope) == "refused"


def test_retracted_envelope_copy_back_not_served_after_restart(tmp_path):
    author = Identity.generate()
    envelope = _envelope(author)
    node = _node(tmp_path)
    assert node.publish_encrypted(envelope)
    assert node.publish_retract(
        create_retract_statement(author, envelope.cid))
    # The operator lifts the denial and the envelope file is copied
    # back by hand: the stored tombstone still wins at startup.
    assert node.undelete_content(envelope.cid)
    envelope_file = (tmp_path / "node" / "encrypted"
                     / f"{envelope.cid}.json")
    envelope_file.parent.mkdir(parents=True, exist_ok=True)
    envelope_file.write_text(envelope.to_json(), encoding="utf-8")

    reopened = _node(tmp_path)
    assert reopened.get_encrypted(envelope.cid) is None
    assert not envelope_file.exists()
    assert reopened.retract_cids() == [envelope.cid]
    assert reopened.publish_encrypted_status(envelope) == "refused"


def test_envelope_tombstone_propagates_over_http_gossip(tmp_path):
    author = Identity.generate()
    envelope = _envelope(author)
    source = _node(tmp_path, "source")
    target = _node(tmp_path, "target")
    source.serve()
    target.serve()
    try:
        assert source.publish_encrypted(envelope)
        assert target.publish_encrypted(envelope)
        statement = create_retract_statement(author, envelope.cid)
        status, body = _post_json(f"{source.base_url}/retract",
                                  statement.to_dict())
        assert status == 200
        assert body == {"stored": True, "rid": statement.rid,
                        "cid": envelope.cid}
        assert source.get_encrypted(envelope.cid) is None

        # The tombstone is fetchable by envelope CID, like a post's.
        status, fetched = _get_json(
            f"{source.base_url}/retract/{envelope.cid}")
        assert status == 200
        assert RetractStatement.from_dict(fetched).verify()

        target.sync_with_peer(source.base_url)
        assert target.retract_cids() == [envelope.cid]
        assert target.get_encrypted(envelope.cid) is None
        assert target.publish_encrypted_status(envelope) == "refused"

        # The HTTP envelope door answers a retracted envelope
        # exactly like a stored one (no retract oracle) and still
        # does not hold it afterwards.
        status, body = _post_json(f"{target.base_url}/encrypted-post",
                                  envelope.to_dict())
        assert status == 200 and body == {"stored": True,
                                          "cid": envelope.cid}
        assert target.get_encrypted(envelope.cid) is None
    finally:
        source.stop()
        target.stop()


def test_envelope_tombstone_propagates_over_websocket_gossip(tmp_path):
    author = Identity.generate()
    envelope = _envelope(author)
    source = _node(tmp_path, "source")
    target = _node(tmp_path, "target")
    source.serve()
    target.serve()
    try:
        assert target.publish_encrypted(envelope)
        # Source holds only the tombstone; the envelope CID in its
        # retract summaries must survive validation so the
        # tombstone is sent to the peer still serving the envelope.
        assert source.publish_retract(
            create_retract_statement(author, envelope.cid))

        target.sync_with_peer(f"ws://127.0.0.1:{source.port}")
        assert target.retract_cids() == [envelope.cid]
        assert target.get_encrypted(envelope.cid) is None
        assert target.publish_encrypted_status(envelope) == "refused"

        # And the other direction: a fresh holder syncing with the
        # target (now tombstone-only) stops serving it too.
        holder = _node(tmp_path, "holder")
        holder.serve()
        try:
            assert holder.publish_encrypted(envelope)
            holder.sync_with_peer(f"ws://127.0.0.1:{target.port}")
            assert holder.retract_cids() == [envelope.cid]
            assert holder.get_encrypted(envelope.cid) is None
        finally:
            holder.stop()
    finally:
        source.stop()
        target.stop()
