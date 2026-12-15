"""Spec v1 freeze decisions (maintainer, 2026-12-15).

The three formerly-open gate decisions, pinned as code:

1. Anti-spam is hybrid: a protocol floor every node enforces, with
   operator policy allowed to tighten but never loosen below it.
2. Author-signed retract exists as a tombstone: nodes stop serving
   the post, refuse re-admission, and propagate the tombstone —
   without claiming copies already downloaded are erased.
3. Reliable time is hybrid: the local min(created_at, first_seen)
   rule, optionally tightened by signed time receipts (median of
   distinct witnesses), never requiring them.
"""

import socket

from cypherstack.antispam import (
    PROTOCOL_FLOOR_MAX_NEW_AUTHORS_PER_DAY,
    PROTOCOL_FLOOR_MAX_POSTS_PER_AUTHOR_PER_DAY,
    PROTOCOL_FLOOR_MAX_POSTS_PER_AUTHOR_PER_HOUR,
    AdmissionPolicy,
)
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.retract import (
    RetractStatement,
    create_retract_statement,
)
from cypherstack.timekeeping import (
    TimeReceipt,
    create_time_receipt,
    effective_time_with_receipts,
    receipt_bound,
)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _node(tmp_path, name="n", **kwargs):
    return VolunteerNode(name, tmp_path / name, port=_free_port(),
                         **kwargs)


# -- 1. anti-spam protocol floor ------------------------------------------

def test_protocol_floor_clamps_unlimited_and_loose_policies():
    floored = AdmissionPolicy(None, None, None).with_protocol_floor()
    assert floored.max_posts_per_author_per_hour == \
        PROTOCOL_FLOOR_MAX_POSTS_PER_AUTHOR_PER_HOUR
    assert floored.max_posts_per_author_per_day == \
        PROTOCOL_FLOOR_MAX_POSTS_PER_AUTHOR_PER_DAY
    assert floored.max_new_authors_per_day == \
        PROTOCOL_FLOOR_MAX_NEW_AUTHORS_PER_DAY
    loose = AdmissionPolicy(10_000, 10_000, 10_000).with_protocol_floor()
    assert loose == floored


def test_protocol_floor_keeps_tighter_operator_policy():
    tight = AdmissionPolicy(2, 3, 4).with_protocol_floor()
    assert (tight.max_posts_per_author_per_hour,
            tight.max_posts_per_author_per_day,
            tight.max_new_authors_per_day) == (2, 3, 4)


def test_node_enforces_floor_even_when_operator_disables_caps(tmp_path):
    node = _node(tmp_path, admission_policy=AdmissionPolicy(
        None, None, None))
    assert not node.admission_policy.is_unlimited
    author = Identity.generate()
    for i in range(PROTOCOL_FLOOR_MAX_POSTS_PER_AUTHOR_PER_HOUR):
        assert node.publish(Post.create(author, f"t{i}", "body"))
    over = Post.create(author, "over the floor", "body")
    assert node.publish_status(over) == "quota"
    assert node.get_post(over.cid) is None


# -- 2. author-signed retract tombstone ------------------------------------

def test_retract_statement_verifies_and_tampering_fails():
    author = Identity.generate()
    post = Post.create(author, "hello", "body")
    statement = create_retract_statement(author, post.cid)
    assert statement.verify()
    rebuilt = RetractStatement.from_json(statement.to_json())
    assert rebuilt.verify()
    rebuilt.cid = Post.create(author, "other", "body").cid
    assert not rebuilt.verify()


def test_node_stops_serving_and_refuses_readmission(tmp_path):
    author = Identity.generate()
    post = Post.create(author, "retract me", "body")
    node = _node(tmp_path)
    assert node.publish(post)
    assert node.publish_retract(create_retract_statement(
        author, post.cid))
    assert node.get_post(post.cid) is None
    assert node.publish_status(post) == "refused"
    assert node.retract_cids() == [post.cid]


def test_only_the_author_key_can_retract_a_held_post(tmp_path):
    author, stranger = Identity.generate(), Identity.generate()
    post = Post.create(author, "mine", "body")
    node = _node(tmp_path)
    assert node.publish(post)
    assert not node.publish_retract(create_retract_statement(
        stranger, post.cid))
    assert node.get_post(post.cid) is not None


def test_tombstone_for_unseen_post_blocks_later_gossip(tmp_path):
    author = Identity.generate()
    post = Post.create(author, "never seen here", "body")
    node = _node(tmp_path)
    assert node.publish_retract(create_retract_statement(
        author, post.cid))
    assert node.publish_status(post) == "refused"
    # The tombstone persists across a restart of the node object.
    reopened = _node(tmp_path)
    assert reopened.retract_cids() == [post.cid]
    assert reopened.publish_status(post) == "refused"


def test_tombstone_propagates_via_push(tmp_path):
    author = Identity.generate()
    post = Post.create(author, "spread the word", "body")
    source, target = _node(tmp_path, "a"), _node(tmp_path, "b")
    assert source.publish(post) and target.publish(post)
    assert source.publish_retract(create_retract_statement(
        author, post.cid))
    source.push_to(target)
    assert target.get_post(post.cid) is None
    assert target.retract_cids() == [post.cid]


# -- 3. signed time receipts ------------------------------------------------

def test_time_receipt_verifies_and_tampering_fails():
    witness, author = Identity.generate(), Identity.generate()
    post = Post.create(author, "timed", "body")
    receipt = create_time_receipt(witness, post.cid,
                                  observed_at=post.created_at)
    assert receipt.verify()
    rebuilt = TimeReceipt.from_json(receipt.to_json())
    assert rebuilt.verify()
    rebuilt.observed_at -= 3600
    assert not rebuilt.verify()


def test_receipt_bound_is_median_of_distinct_witnesses():
    author = Identity.generate()
    post = Post.create(author, "timed", "body")
    base = post.created_at
    witnesses = [Identity.generate() for _ in range(3)]
    receipts = [
        create_time_receipt(witnesses[0], post.cid,
                            observed_at=base - 10_000),  # liar, early
        create_time_receipt(witnesses[1], post.cid,
                            observed_at=base + 100),
        create_time_receipt(witnesses[2], post.cid,
                            observed_at=base + 200),
        # Same witness again must not count twice.
        create_time_receipt(witnesses[0], post.cid,
                            observed_at=base - 20_000),
    ]
    assert receipt_bound(receipts, post.cid) == base + 100


def test_receipts_tighten_but_never_replace_local_bound():
    author, witness = Identity.generate(), Identity.generate()
    post = Post.create(author, "timed", "body")
    created = post.created_at
    # No receipts: pure local rule.
    assert effective_time_with_receipts(
        created, created + 500, [], post.cid) == created
    # A receipt earlier than first_seen tightens the bound.
    receipt = create_time_receipt(witness, post.cid,
                                  observed_at=created - 50)
    assert effective_time_with_receipts(
        created, created + 500, [receipt], post.cid) == created - 50
    # A late receipt cannot loosen the local bound.
    late = create_time_receipt(witness, post.cid,
                               observed_at=created + 5_000)
    assert effective_time_with_receipts(
        created, created + 500, [late], post.cid) == created
