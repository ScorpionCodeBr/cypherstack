"""Tests for local anti-spam admission (v1.0 milestone, finding C1).

Free identities plus gossip amplification meant one spammer could fill
every volunteer's disk. The local half of the answer: a per-author
quota and a new-author budget, keyed on node-observed receipt time,
enforced on every ingress path, silent at the door. The tests below
pin both the guarantees and the honest limits: this is local policy
over the spec v1 protocol floor, not consensus — Sybil identities
are bounded, not eliminated, and stronger protocol-wide mechanisms
are post-v1 options.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import socket
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from cypherstack.antispam import (ADMISSION_STATE_FILE,
                                  ADMISSION_STATE_FORMAT,
                                  AdmissionLedger, AdmissionPolicy)
from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.pruning import PrunePolicy
from cypherstack.websocket import client_connect

T0 = 1_700_000_000.0


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def author():
    return Identity.generate()


def _node(tmp_path, name="n", policy=None, **kwargs):
    return VolunteerNode(name, tmp_path / name, port=_free_port(),
                         admission_policy=policy, **kwargs)


def _post(author, title, **kwargs):
    return Post.create(author, title, f"Body of {title}.", **kwargs)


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
# Policy and ledger units
# ---------------------------------------------------------------------------

def test_policy_defaults_and_validation(author):
    policy = AdmissionPolicy()
    assert policy.max_posts_per_author_per_hour == 20
    assert policy.max_posts_per_author_per_day == 50
    assert policy.max_new_authors_per_day == 100
    assert policy.exempt_authors == frozenset()
    assert not policy.is_unlimited
    assert AdmissionPolicy(None, None, None).is_unlimited
    with pytest.raises(ValueError):
        AdmissionPolicy(max_posts_per_author_per_hour=-1)
    with pytest.raises(ValueError):
        AdmissionPolicy(max_new_authors_per_day="many")
    with pytest.raises(ValueError):
        AdmissionPolicy(exempt_authors=frozenset({"not-a-key"}))
    # Exempt keys are normalised; /info gets a count, never the list.
    policy = AdmissionPolicy(
        exempt_authors=frozenset({author.public_key_hex.upper()}))
    assert policy.exempt_authors == frozenset({author.public_key_hex})
    assert policy.to_dict()["exempt_authors"] == 1
    assert author.public_key_hex not in json.dumps(policy.to_dict())


def test_ledger_hour_cap(author):
    ledger = AdmissionLedger(AdmissionPolicy(
        max_posts_per_author_per_hour=2,
        max_posts_per_author_per_day=None,
        max_new_authors_per_day=None))
    key = author.public_key_hex
    assert ledger.admit(key, is_new_author=True, now=T0)
    assert ledger.admit(key, is_new_author=False, now=T0 + 60)
    assert not ledger.admit(key, is_new_author=False, now=T0 + 120)
    assert ledger.refused_count == 1
    # Another author has their own window.
    other = Identity.generate().public_key_hex
    assert ledger.admit(other, is_new_author=True, now=T0 + 120)


def test_ledger_day_cap_is_separate_from_hour(author):
    ledger = AdmissionLedger(AdmissionPolicy(
        max_posts_per_author_per_hour=None,
        max_posts_per_author_per_day=2,
        max_new_authors_per_day=None))
    key = author.public_key_hex
    assert ledger.admit(key, is_new_author=True, now=T0)
    # Hours later the hour window is irrelevant; the day cap binds.
    assert ledger.admit(key, is_new_author=False, now=T0 + 7200)
    assert not ledger.admit(key, is_new_author=False, now=T0 + 7300)


def test_ledger_window_expiry_with_injected_clock(author):
    ledger = AdmissionLedger(AdmissionPolicy(
        max_posts_per_author_per_hour=1,
        max_posts_per_author_per_day=1,
        max_new_authors_per_day=None))
    key = author.public_key_hex
    assert ledger.admit(key, is_new_author=True, now=T0)
    assert not ledger.admit(key, is_new_author=False, now=T0 + 3601)
    # A refusal records nothing, so once the day window slides past
    # the one admitted post, the author is admitted again.
    assert ledger.admit(key, is_new_author=False, now=T0 + 86401)


def test_ledger_new_author_budget(author):
    ledger = AdmissionLedger(AdmissionPolicy(
        max_posts_per_author_per_hour=None,
        max_posts_per_author_per_day=None,
        max_new_authors_per_day=1))
    first = author.public_key_hex
    second = Identity.generate().public_key_hex
    assert ledger.admit(first, is_new_author=True, now=T0)
    assert not ledger.admit(second, is_new_author=True, now=T0 + 60)
    # Established authors are unaffected by the budget, and are never
    # charged as new twice even if the caller still says "new".
    assert ledger.admit(first, is_new_author=True, now=T0 + 120)
    assert ledger.is_known(first, now=T0 + 120)
    # The refused author consumed no budget: after the day window
    # slides, they can start publishing.
    assert ledger.admit(second, is_new_author=True, now=T0 + 86401)


def test_ledger_exempt_and_disabled_caps(author):
    key = author.public_key_hex
    ledger = AdmissionLedger(AdmissionPolicy(
        max_posts_per_author_per_hour=0,
        max_posts_per_author_per_day=0,
        max_new_authors_per_day=0,
        exempt_authors=frozenset({key})))
    for i in range(5):
        assert ledger.admit(key, is_new_author=True, now=T0 + i)
    assert ledger.tracked_authors == 0  # exempt authors are not counted
    assert not ledger.admit(Identity.generate().public_key_hex,
                            is_new_author=True, now=T0)
    unlimited = AdmissionLedger(AdmissionPolicy(None, None, None))
    for i in range(50):
        assert unlimited.admit(key, is_new_author=True, now=T0 + i)
    assert unlimited.refused_count == 0


def test_ledger_prunes_expired_authors():
    ledger = AdmissionLedger(AdmissionPolicy(
        max_posts_per_author_per_hour=5,
        max_posts_per_author_per_day=5,
        max_new_authors_per_day=None))
    keys = [Identity.generate().public_key_hex for _ in range(20)]
    for key in keys:
        assert ledger.admit(key, is_new_author=True, now=T0)
    assert ledger.tracked_authors == 20
    # A day later, one admission sweeps every expired author: memory
    # is bounded by the window, not by the life of the process.
    assert ledger.admit(keys[0], is_new_author=False, now=T0 + 90000)
    assert ledger.tracked_authors == 1
    assert not ledger.is_known(keys[1], now=T0 + 90000)


def test_ledger_windows_survive_restart(tmp_path, author):
    # A restart must not hand back a fresh quota or new-author
    # budget: state persists on every admission.
    state = tmp_path / ADMISSION_STATE_FILE
    policy = AdmissionPolicy(max_posts_per_author_per_hour=2,
                             max_posts_per_author_per_day=None,
                             max_new_authors_per_day=1)
    key = author.public_key_hex
    ledger = AdmissionLedger(policy, state_path=state, now=T0)
    assert ledger.admit(key, is_new_author=True, now=T0)
    assert ledger.admit(key, is_new_author=False, now=T0 + 60)
    restarted = AdmissionLedger(policy, state_path=state, now=T0 + 120)
    assert not restarted.admit(key, is_new_author=False, now=T0 + 120)
    # The new-author budget survived too, and the established author
    # is still known (never charged as new twice).
    assert restarted.is_known(key, now=T0 + 120)
    assert not restarted.admit(Identity.generate().public_key_hex,
                               is_new_author=True, now=T0 + 120)
    # A rollback is persisted as well: quota freed before a restart
    # stays freed after it.
    assert restarted.admit(key, is_new_author=False, now=T0 + 7200)
    restarted.rollback(key, is_new_author=False, now=T0 + 7200)
    again = AdmissionLedger(policy, state_path=state, now=T0 + 7260)
    assert again.admit(key, is_new_author=False, now=T0 + 7260)


def test_ledger_state_load_drops_expired_and_clamps_future(
        tmp_path, author):
    state = tmp_path / ADMISSION_STATE_FILE
    key = author.public_key_hex
    state.write_text(json.dumps({
        "format": ADMISSION_STATE_FORMAT,
        # One expired event (dropped) and one a year in the future
        # (clamped to load time, so it counts now but cannot lock
        # the author out past load time + the window).
        "events": {key: [T0 - 90000, T0 + 365 * 86400]},
        "new_author_events": [T0 - 90000],
        "known": {key: T0 - 90000},
    }), encoding="utf-8")
    ledger = AdmissionLedger(
        AdmissionPolicy(max_posts_per_author_per_hour=1,
                        max_posts_per_author_per_day=None,
                        max_new_authors_per_day=1),
        state_path=state, now=T0)
    assert not ledger.is_known(key, now=T0)  # expired known dropped
    assert not ledger.admit(key, is_new_author=False, now=T0)
    # The clamped event expires a day after load, not a year later.
    assert ledger.admit(key, is_new_author=False, now=T0 + 90000)


def test_ledger_corrupt_state_resets_and_bad_entries_drop(
        tmp_path, author):
    state = tmp_path / ADMISSION_STATE_FILE
    policy = AdmissionPolicy(max_posts_per_author_per_hour=1,
                             max_posts_per_author_per_day=None,
                             max_new_authors_per_day=None)
    key = author.public_key_hex
    # Whole-file corruption resets instead of bricking the node.
    state.write_text("{not json", encoding="utf-8")
    ledger = AdmissionLedger(policy, state_path=state, now=T0)
    assert ledger.admit(key, is_new_author=True, now=T0)
    # Malformed entries drop individually; valid windows survive.
    other = Identity.generate().public_key_hex
    state.write_text(json.dumps({
        "format": ADMISSION_STATE_FORMAT,
        "events": {key: [T0], "not-a-key": [T0], other: ["soon", True]},
        "new_author_events": [T0, "soon"],
        "known": {key: T0, other: "soon"},
    }), encoding="utf-8")
    ledger = AdmissionLedger(policy, state_path=state, now=T0 + 60)
    assert not ledger.admit(key, is_new_author=False, now=T0 + 60)
    assert ledger.admit(other, is_new_author=True, now=T0 + 60)
    assert ledger.tracked_authors == 2


def test_node_quota_survives_restart(tmp_path, author):
    policy = AdmissionPolicy(max_posts_per_author_per_hour=2,
                             max_posts_per_author_per_day=None,
                             max_new_authors_per_day=None)
    node = _node(tmp_path, policy=policy)
    assert node.publish_status(_post(author, "One")) == "new"
    assert node.publish_status(_post(author, "Two")) == "new"
    # Same data directory, new process object: the window is still
    # full, so restarting in a loop buys no extra quota.
    restarted = _node(tmp_path, policy=policy)
    assert restarted.publish_status(_post(author, "Three")) == "quota"
    assert (tmp_path / "n" / ADMISSION_STATE_FILE).exists()


# ---------------------------------------------------------------------------
# Node admission
# ---------------------------------------------------------------------------

def test_node_per_author_quota(tmp_path, author):
    node = _node(tmp_path, policy=AdmissionPolicy(
        max_posts_per_author_per_hour=2,
        max_posts_per_author_per_day=None,
        max_new_authors_per_day=None))
    assert node.publish_status(_post(author, "One")) == "new"
    assert node.publish(_post(author, "Two"))
    third = _post(author, "Three")
    assert node.publish_status(third) == "quota"
    assert not node.publish(third)
    assert node.get_post(third.cid) is None
    assert node.quota_refused == 2
    # A different author is unaffected.
    assert node.publish_status(_post(Identity.generate(), "Other")) == "new"


def test_backdating_and_future_dating_do_not_evade_quota(tmp_path, author):
    node = _node(tmp_path, policy=AdmissionPolicy(
        max_posts_per_author_per_hour=1,
        max_posts_per_author_per_day=None,
        max_new_authors_per_day=None))
    # Receipt time keys the window; created_at is never read.
    assert node.publish_status(
        _post(author, "Backdated", created_at=1000)) == "new"
    assert node.publish_status(
        _post(author, "Also backdated", created_at=2000)) == "quota"
    assert node.publish_status(_post(
        author, "Future dated",
        created_at=int(time.time()) + 3600)) == "quota"


def test_present_refused_and_invalid_consume_no_quota(tmp_path, author):
    node = _node(tmp_path, policy=AdmissionPolicy(
        max_posts_per_author_per_hour=1,
        max_posts_per_author_per_day=None,
        max_new_authors_per_day=None))
    forged = Post.from_dict(
        {**_post(author, "Forged").to_dict(), "body": "tampered"})
    assert node.publish_status(forged) == "invalid"
    denied = _post(author, "Deleted here")
    node.delete_post(denied.cid)
    assert node.publish_status(denied) == "refused"
    # Neither consumed the one slot.
    kept = _post(author, "Kept")
    assert node.publish_status(kept) == "new"
    # Already-present consumes nothing and still answers "present"
    # even with the quota now full.
    assert node.publish_status(kept) == "present"
    assert node.publish_status(_post(author, "Over")) == "quota"
    assert node.publish_status(kept) == "present"


def test_pinned_author_is_exempt(tmp_path, author):
    node = _node(
        tmp_path,
        policy=AdmissionPolicy(0, 0, 0),
        prune_policy=PrunePolicy(
            pinned_authors=frozenset({author.public_key_hex})))
    assert node.admission_policy.exempt_authors == frozenset(
        {author.public_key_hex})
    for i in range(3):
        assert node.publish_status(_post(author, f"Pinned {i}")) == "new"
    assert node.publish_status(
        _post(Identity.generate(), "Stranger")) == "quota"


def test_new_author_budget_at_the_node(tmp_path, author):
    node = _node(tmp_path, policy=AdmissionPolicy(
        max_posts_per_author_per_hour=None,
        max_posts_per_author_per_day=None,
        max_new_authors_per_day=1))
    assert node.publish_status(_post(author, "First")) == "new"
    stranger = Identity.generate()
    assert node.publish_status(_post(stranger, "Stranger")) == "quota"
    # The established author keeps publishing.
    assert node.publish_status(_post(author, "Second")) == "new"
    assert node.publish_status(
        _post(Identity.generate(), "Another")) == "quota"


def test_encrypted_envelopes_share_the_quota(tmp_path, author):
    node = _node(tmp_path, policy=AdmissionPolicy(
        max_posts_per_author_per_hour=1,
        max_posts_per_author_per_day=None,
        max_new_authors_per_day=None))
    envelope, _key = EncryptedPost.create(author, "Sealed", "secret")
    assert node.publish_encrypted_status(envelope) == "new"
    # Already-present is a no-op that consumes nothing.
    assert node.publish_encrypted_status(envelope) == "present"
    assert node.publish_encrypted(envelope)
    # The envelope used the author's one slot: a plain post is over.
    assert node.publish_status(_post(author, "Plain")) == "quota"
    # And the reverse direction for another author.
    other = Identity.generate()
    assert node.publish_status(_post(other, "Plain first")) == "new"
    sealed, _key = EncryptedPost.create(other, "Sealed", "secret")
    assert node.publish_encrypted_status(sealed) == "quota"
    assert not node.publish_encrypted(sealed)
    assert node.get_encrypted(sealed.cid) is None
    forged = EncryptedPost.from_dict(
        {**sealed.to_dict(), "title": "tampered teaser"})
    assert node.publish_encrypted_status(forged) == "invalid"


def test_concurrent_publishes_respect_the_cap(tmp_path, author):
    node = _node(tmp_path, policy=AdmissionPolicy(
        max_posts_per_author_per_hour=5,
        max_posts_per_author_per_day=None,
        max_new_authors_per_day=None))
    posts = [_post(author, f"Race {i}") for i in range(20)]
    results = []
    threads = [threading.Thread(
        target=lambda p=post: results.append(node.publish_status(p)))
        for post in posts]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count("new") == 5
    assert results.count("quota") == 15
    assert node.post_count() == 5


def test_restart_seeds_established_authors(tmp_path, author):
    policy = AdmissionPolicy(
        max_posts_per_author_per_hour=2,
        max_posts_per_author_per_day=None,
        max_new_authors_per_day=1)
    first = _node(tmp_path, policy=policy)
    assert first.publish_status(_post(author, "Before restart")) == "new"
    # Same data dir, new process state: the established author is not
    # charged as new again, but neither window reset — the persisted
    # per-author count still binds after two posts, and the one
    # new-author slot spent before the restart stays spent.
    restarted = _node(tmp_path, policy=policy)
    assert restarted.publish_status(
        _post(author, "After restart")) == "new"
    assert restarted.publish_status(
        _post(author, "One too many")) == "quota"
    assert restarted.publish_status(
        _post(Identity.generate(), "Genuinely new")) == "quota"


# ---------------------------------------------------------------------------
# Gossip and HTTP doors
# ---------------------------------------------------------------------------

def test_http_gossip_respects_quota(tmp_path, author):
    source = _node(tmp_path, "source", policy=AdmissionPolicy(None, None, None))
    target = _node(tmp_path, "target", policy=AdmissionPolicy(
        max_posts_per_author_per_hour=1,
        max_posts_per_author_per_day=None,
        max_new_authors_per_day=None))
    for i in range(3):
        assert source.publish(_post(author, f"Flood {i}"))
    source.serve()
    target.serve()
    try:
        assert target.sync_with_peer(source.base_url) == 1
        assert target.post_count() == 1
        assert target.quota_refused == 2
        # Gossip offers the refused posts again next round; they are
        # re-downloaded (bounded by the sync caps) but never stored.
        assert target.sync_with_peer(source.base_url) == 0
        assert target.post_count() == 1
    finally:
        source.stop()
        target.stop()


def test_websocket_quota_counts_as_accepted(tmp_path, author):
    node = _node(tmp_path, policy=AdmissionPolicy(
        max_posts_per_author_per_hour=1,
        max_posts_per_author_per_day=None,
        max_new_authors_per_day=None))
    node.serve()
    try:
        posts = [_post(author, f"WS flood {i}") for i in range(3)]
        forged = Post.from_dict(
            {**_post(author, "Forged").to_dict(), "body": "tampered"})
        with client_connect(f"ws://127.0.0.1:{node.port}/gossip") as conn:
            conn.send_text(json.dumps({"type": "hello", "cids": []}))
            # Drain have/done.
            for _ in range(2):
                message = json.loads(conn.recv_text(timeout=5))
                assert message["type"] in ("have", "done")
            for post in posts:
                conn.send_text(json.dumps(
                    {"type": "post", "post": post.to_dict()}))
            conn.send_text(json.dumps(
                {"type": "post", "post": forged.to_dict()}))
            conn.send_text(json.dumps({"type": "bye"}))
            ack = json.loads(conn.recv_text(timeout=5))
        # One stored, two over quota: all three valid posts count as
        # accepted (no quota oracle); the invalid one does not.
        assert ack == {"type": "stored", "new": 3}
        assert node.post_count() == 1
        assert node.quota_refused == 2
    finally:
        node.stop()


def test_http_quota_response_is_indistinguishable_and_info(tmp_path, author):
    node = _node(tmp_path, policy=AdmissionPolicy(
        max_posts_per_author_per_hour=1,
        max_posts_per_author_per_day=None,
        max_new_authors_per_day=None))
    node.serve()
    try:
        stored = _post(author, "Stored")
        status, body = _post_json(node, "/post", stored.to_dict())
        assert (status, body) == (200, {"stored": True, "cid": stored.cid})
        over = _post(author, "Over quota")
        status, body = _post_json(node, "/post", over.to_dict())
        # Exactly the stored response: no quota oracle.
        assert (status, body) == (200, {"stored": True, "cid": over.cid})
        assert _get(node, f"/post/{over.cid}")[0] == 404
        status, raw = _get(node, "/info")
        assert status == 200
        info = json.loads(raw)
        assert info["admission_policy"] == {
            "max_posts_per_author_per_hour": 1,
            # Spec v1 protocol floor: disabled caps clamp to floor.
            "max_posts_per_author_per_day": 50,
            "max_new_authors_per_day": 100,
            "exempt_authors": 0,
        }
        assert info["quota_refused"] == 1
        assert author.public_key_hex not in raw
    finally:
        node.stop()


def test_http_encrypted_quota_response_is_stored_like(tmp_path, author):
    node = _node(tmp_path, policy=AdmissionPolicy(
        max_posts_per_author_per_hour=1,
        max_posts_per_author_per_day=None,
        max_new_authors_per_day=None))
    assert node.publish(_post(author, "Uses the slot"))
    node.serve()
    try:
        envelope, _key = EncryptedPost.create(author, "Sealed", "secret")
        status, body = _post_json(
            node, "/encrypted-post", envelope.to_dict())
        assert (status, body) == (
            200, {"stored": True, "cid": envelope.cid})
        assert _get(node, f"/encrypted/{envelope.cid}")[0] == 404
        forged = {**envelope.to_dict(), "title": "tampered teaser"}
        status, _body = _post_json(node, "/encrypted-post", forged)
        assert status == 400
    finally:
        node.stop()
