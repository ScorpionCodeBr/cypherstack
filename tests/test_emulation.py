"""Multi-node emulation tests (see docs/EMULATION.md).

Real VolunteerNode objects gossip through a modelled network with
loss, delay, reordering, duplication, partitions that heal, and
nodes going offline. Plain posts, encrypted envelopes, and the
signed statements (tip profiles, revocations, retract tombstones)
gossip alike; envelopes travel as ciphertext only, with no key
involved.
These tests prove gossip-logic properties under those modelled
conditions — not anything about real networks, hardware,
adversaries, or scale.
"""

import copy

import pytest

from cypherstack.emulation import EmulatedNetwork
from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.retract import create_retract_statement
from cypherstack.revocation import (create_commit_statement,
                                    create_revoke_statement)
from cypherstack.tips import TipProfile


def _nodes(tmp_path, count):
    return [VolunteerNode(f"node-{i}", tmp_path / f"node-{i}", port=0)
            for i in range(count)]


def _posts(author, count, start=0):
    return [Post.create(author, f"Post {i}", f"body {i}",
                        created_at=1000 + i)
            for i in range(start, start + count)]


def _envelopes(author, count, start=0):
    # Fixed key and per-envelope nonce, so the envelopes are
    # reproducible; the key is discarded here and never reaches a
    # node or the network — only the sealed envelope travels.
    envelopes = []
    for i in range(start, start + count):
        envelope, _key = EncryptedPost.create(
            author, f"Sealed {i}", f"sealed body {i}",
            key=bytes.fromhex("33" * 32),
            created_at=1700000000 + i,
            nonce=bytes([i + 1]) * 24)
        envelopes.append(envelope)
    return envelopes


@pytest.fixture()
def author():
    return Identity.from_seed(bytes(range(32)))


def test_ring_propagation_converges_across_hops(tmp_path, author):
    nodes = _nodes(tmp_path, 6)
    posts = _posts(author, 3)
    for post in posts:
        nodes[0].publish(post)
    net = EmulatedNetwork(nodes, seed=1)
    used = net.run_until_converged(max_rounds=20)
    assert used is not None and used <= 4  # ring diameter is 3 hops
    for node in nodes:
        assert node.post_count() == 3


def test_partition_blocks_then_heal_converges(tmp_path, author):
    nodes = _nodes(tmp_path, 6)
    left, right = _posts(author, 2), _posts(author, 2, start=10)
    for post in left:
        nodes[0].publish(post)
    for post in right:
        nodes[3].publish(post)
    net = EmulatedNetwork(nodes, seed=2)
    net.partition([{0, 1, 2}, {3, 4, 5}])
    assert net.run_until_converged(max_rounds=10) is None
    assert net.metrics.dropped_partition > 0
    # Each side converged internally, neither crossed the boundary.
    assert nodes[2].post_count() == 2
    assert nodes[5].post_count() == 2
    net.heal()
    assert net.run_until_converged(max_rounds=20) is not None
    for node in nodes:
        assert node.post_count() == 4


def test_heavy_loss_still_converges_by_reoffering(tmp_path, author):
    nodes = _nodes(tmp_path, 5)
    for post in _posts(author, 4):
        nodes[0].publish(post)
    net = EmulatedNetwork(nodes, seed=3, loss_rate=0.5)
    assert net.run_until_converged(max_rounds=60) is not None
    assert net.metrics.dropped_loss > 0
    for node in nodes:
        assert node.post_count() == 4


def test_delay_postpones_but_does_not_lose(tmp_path, author):
    nodes = _nodes(tmp_path, 2)
    post = _posts(author, 1)[0]
    net = EmulatedNetwork(nodes, seed=4, max_delay_rounds=3)
    net.inject(1, post, delay_rounds=3)
    net.step()
    net.step()
    assert nodes[1].post_count() == 0  # still in flight
    net.step()
    assert nodes[1].post_count() == 1  # landed, not lost
    assert net.metrics.delivered_new == 1
    # And delayed gossip offers still converge.
    nodes[0].publish(post)
    assert net.run_until_converged(max_rounds=10) is not None


def test_duplicates_and_reordering_do_not_corrupt(tmp_path, author):
    nodes = _nodes(tmp_path, 4)
    posts = _posts(author, 5)
    for post in posts:
        nodes[0].publish(post)
    net = EmulatedNetwork(nodes, seed=5, duplicate_rate=1.0,
                          max_delay_rounds=2)
    assert net.run_until_converged(max_rounds=30) is not None
    for node in nodes:
        assert node.post_count() == 5
        assert {p.cid for p in node.list_posts()} == {p.cid for p in posts}
    assert net.metrics.delivered_present > 0  # duplicates were absorbed


def test_offline_node_misses_then_catches_up(tmp_path, author):
    nodes = _nodes(tmp_path, 4)
    for post in _posts(author, 2):
        nodes[0].publish(post)
    net = EmulatedNetwork(nodes, seed=6)
    net.set_offline(3)
    assert net.run_until_converged(max_rounds=20) is not None
    assert nodes[3].post_count() == 0
    assert net.metrics.dropped_offline > 0
    net.set_online(3)
    assert net.run_until_converged(max_rounds=20) is not None
    assert nodes[3].post_count() == 2


def test_origin_death_after_first_hop_still_converges(tmp_path, author):
    nodes = _nodes(tmp_path, 6)
    for post in _posts(author, 2):
        nodes[0].publish(post)
    net = EmulatedNetwork(nodes, seed=7)
    net.step()  # neighbours of the origin now hold copies
    assert nodes[1].post_count() == 2 or nodes[5].post_count() == 2
    net.set_offline(0)  # origin never comes back
    assert net.run_until_converged(max_rounds=20) is not None
    for node in nodes[1:]:
        assert node.post_count() == 2


def test_deleted_post_does_not_resurrect_across_healed_partition(
        tmp_path, author):
    nodes = _nodes(tmp_path, 4)
    post = _posts(author, 1)[0]
    nodes[0].publish(post)
    nodes[2].delete_post(post.cid)  # operator deletion before it arrives
    net = EmulatedNetwork(nodes, seed=8)
    net.partition([{0, 1}, {2, 3}])
    net.run_until_converged(max_rounds=10)
    net.heal()
    # Everyone except the deleting node converges on the post; the
    # deleting node refuses it forever, by design.
    assert net.run_until_converged(max_rounds=20,
                                   expected={post.cid}) is None
    assert nodes[2].post_count() == 0
    assert net.metrics.delivered_refused > 0
    for i in (0, 1, 3):
        assert nodes[i].post_count() == 1


def test_tampered_post_in_flight_is_refused(tmp_path, author):
    nodes = _nodes(tmp_path, 3)
    post = _posts(author, 1)[0]
    forged = copy.deepcopy(post)
    forged.body = "altered in flight"
    net = EmulatedNetwork(nodes, seed=9)
    net.inject(1, forged)
    net.step()
    assert nodes[1].post_count() == 0
    assert net.metrics.delivered_invalid == 1


def test_same_seed_reproduces_same_run(tmp_path, author):
    def run(base):
        nodes = _nodes(base, 5)
        for post in _posts(author, 3):
            nodes[0].publish(post)
        net = EmulatedNetwork(nodes, seed=42, loss_rate=0.4,
                              max_delay_rounds=2, duplicate_rate=0.5)
        used = net.run_until_converged(max_rounds=60)
        return used, net.metrics

    used_a, metrics_a = run(tmp_path / "a")
    used_b, metrics_b = run(tmp_path / "b")
    assert used_a == used_b
    assert metrics_a == metrics_b


def test_invalid_conditions_are_rejected(tmp_path):
    nodes = _nodes(tmp_path, 2)
    with pytest.raises(ValueError):
        EmulatedNetwork(nodes, loss_rate=1.0)
    net = EmulatedNetwork(nodes)
    with pytest.raises(ValueError):
        net.partition([{0}])  # does not cover every node


def test_envelope_ring_propagation_converges_across_hops(tmp_path, author):
    nodes = _nodes(tmp_path, 6)
    envelopes = _envelopes(author, 2)
    for envelope in envelopes:
        nodes[0].publish_encrypted(envelope)
    net = EmulatedNetwork(nodes, seed=11)
    used = net.run_until_converged(max_rounds=20)
    assert used is not None and used <= 4  # ring diameter is 3 hops
    for i, node in enumerate(nodes):
        assert node.encrypted_count() == 2
        assert net.held_cids(i) == {e.cid for e in envelopes}
    # Each envelope was stored as new exactly once per other node.
    assert net.metrics.delivered_new == 2 * 5


def test_envelope_partition_blocks_then_heal_converges(tmp_path, author):
    nodes = _nodes(tmp_path, 6)
    left = _envelopes(author, 1)
    right = _envelopes(author, 1, start=10)
    nodes[0].publish_encrypted(left[0])
    nodes[3].publish_encrypted(right[0])
    net = EmulatedNetwork(nodes, seed=12)
    net.partition([{0, 1, 2}, {3, 4, 5}])
    assert net.run_until_converged(max_rounds=10) is None
    assert net.metrics.dropped_partition > 0
    # Each side converged internally, neither crossed the boundary.
    assert nodes[2].encrypted_cids() == [left[0].cid]
    assert nodes[5].encrypted_cids() == [right[0].cid]
    net.heal()
    assert net.run_until_converged(max_rounds=20) is not None
    for node in nodes:
        assert node.encrypted_count() == 2


def test_envelope_heavy_loss_still_converges_by_reoffering(
        tmp_path, author):
    nodes = _nodes(tmp_path, 5)
    for envelope in _envelopes(author, 3):
        nodes[0].publish_encrypted(envelope)
    net = EmulatedNetwork(nodes, seed=13, loss_rate=0.5)
    assert net.run_until_converged(max_rounds=60) is not None
    assert net.metrics.dropped_loss > 0
    for node in nodes:
        assert node.encrypted_count() == 3


def test_deleted_envelope_does_not_resurrect_across_healed_partition(
        tmp_path, author):
    nodes = _nodes(tmp_path, 4)
    envelope = _envelopes(author, 1)[0]
    nodes[0].publish_encrypted(envelope)
    # Operator deletion before it arrives: delete_content covers
    # envelope CIDs, and the refusal is remembered persistently.
    nodes[2].delete_content(envelope.cid)
    net = EmulatedNetwork(nodes, seed=14)
    net.partition([{0, 1}, {2, 3}])
    net.run_until_converged(max_rounds=10)
    net.heal()
    # Everyone except the deleting node converges on the envelope;
    # the deleting node refuses it at its door forever, by design.
    assert net.run_until_converged(max_rounds=20,
                                   expected={envelope.cid}) is None
    assert nodes[2].encrypted_count() == 0
    assert nodes[2].get_encrypted(envelope.cid) is None
    assert net.metrics.delivered_refused > 0
    for i in (0, 1, 3):
        assert nodes[i].encrypted_count() == 1


def test_tampered_envelope_in_flight_is_refused(tmp_path, author):
    nodes = _nodes(tmp_path, 3)
    envelope = _envelopes(author, 1)[0]
    forged = copy.deepcopy(envelope)
    # Flip the ciphertext in flight: the CID no longer matches the
    # content, so verification at the door must refuse it. No key
    # is needed to see that — the node never decrypts.
    first = "A" if forged.ciphertext[0] != "A" else "B"
    forged.ciphertext = first + forged.ciphertext[1:]
    net = EmulatedNetwork(nodes, seed=15)
    net.inject_encrypted(1, forged)
    net.step()
    assert nodes[1].encrypted_count() == 0
    assert net.metrics.delivered_invalid == 1


def test_mixed_posts_and_envelopes_converge_together(tmp_path, author):
    nodes = _nodes(tmp_path, 6)
    posts = _posts(author, 2)
    envelopes = _envelopes(author, 2)
    for post in posts:
        nodes[0].publish(post)
    for envelope in envelopes:
        nodes[0].publish_encrypted(envelope)
    net = EmulatedNetwork(nodes, seed=16)
    used = net.run_until_converged(max_rounds=20)
    assert used is not None and used <= 4  # ring diameter is 3 hops
    expected = {p.cid for p in posts} | {e.cid for e in envelopes}
    for i, node in enumerate(nodes):
        assert node.post_count() == 2
        assert node.encrypted_count() == 2
        assert net.held_cids(i) == expected
    # Metrics cover both kinds together: 4 items stored as new on
    # each of the 5 nodes that did not start with them.
    assert net.metrics.delivered_new == 4 * 5


# -- signed statements: tip profiles, revocations, tombstones --------------
#
# The three statement kinds gossip through the same modelled network
# as posts and envelopes, under their real gossip rules (newer-wins
# tips, per-slot revocation seq, tombstone-by-CID), landing through
# the real publish_*_status doors.

_TIP_ADDRESSES = [
    {"network": "bitcoin",
     "address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
     "label": "tips"},
    {"network": "ethereum",
     "address": "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"},
]


def _tips(author, updated_at=1700000000, addresses=None):
    return TipProfile.create(
        author,
        addresses if addresses is not None else _TIP_ADDRESSES,
        updated_at=updated_at)


def _successor():
    return Identity.from_seed(bytes([7]) * 32)


def test_statements_ring_propagation_converges_across_hops(
        tmp_path, author):
    nodes = _nodes(tmp_path, 6)
    post = _posts(author, 1)[0]
    unseen = _posts(author, 1, start=10)[0]  # retracted, never held
    profile = _tips(author)
    commit = create_commit_statement(
        author, _successor(), seq=1, created_at=1700000000)
    tombstone = create_retract_statement(
        author, unseen.cid, created_at=1700000000)
    nodes[0].publish(post)
    nodes[0].publish_tips(profile)
    nodes[0].publish_revocation(commit)
    nodes[0].publish_retract(tombstone)
    net = EmulatedNetwork(nodes, seed=21)
    used = net.run_until_converged(max_rounds=20)
    assert used is not None and used <= 4  # ring diameter is 3 hops
    expected = {profile.tid, commit.rid, tombstone.rid}
    for i, node in enumerate(nodes):
        assert net.held_cids(i) == {post.cid}
        assert net.held_statement_ids(i) == expected
        assert node.get_tips(author.public_key_hex).tid == profile.tid
        assert node.revocation_status(
            author.public_key_hex).state == "committed"
        assert node.get_retract(unseen.cid).rid == tombstone.rid
    # Each of the four items was stored as new once per other node.
    assert net.metrics.delivered_new == 4 * 5


def test_partition_blocks_revocation_and_tombstone_then_heal(
        tmp_path, author):
    nodes = _nodes(tmp_path, 6)
    post = _posts(author, 1)[0]
    nodes[0].publish(post)
    net = EmulatedNetwork(nodes, seed=22)
    assert net.run_until_converged(max_rounds=20) is not None
    revoke = create_revoke_statement(
        author, _successor(), seq=1, created_at=1700000000)
    tombstone = create_retract_statement(
        author, post.cid, created_at=1700000000)
    nodes[0].publish_revocation(revoke)
    nodes[0].publish_retract(tombstone)
    assert nodes[0].post_count() == 0  # tombstone stops serving here
    net.partition([{0, 1, 2}, {3, 4, 5}])
    statements = {revoke.rid, tombstone.rid}
    assert net.run_until_converged(
        max_rounds=10, expected=set(),
        expected_statements=statements) is None
    assert net.metrics.dropped_partition > 0
    # The far side still serves the post and sees an active key:
    # neither safety-critical statement crossed the boundary.
    for node in nodes[3:]:
        assert node.post_count() == 1
        assert node.get_retract(post.cid) is None
        assert node.revocation_status(
            author.public_key_hex).state == "active"
    net.heal()
    assert net.run_until_converged(
        max_rounds=20, expected=set(),
        expected_statements=statements) is not None
    for i, node in enumerate(nodes):
        # The tombstone converged and the retracted post is gone
        # everywhere; the content union shrank to nothing, by design.
        assert node.post_count() == 0
        assert net.held_cids(i) == set()
        assert net.held_statement_ids(i) == statements
        assert node.revocation_status(
            author.public_key_hex).state == "rotated"
    # Re-offering the retracted post after the heal is refused at
    # the door; it does not resurrect.
    refused_before = net.metrics.delivered_refused
    net.inject(5, post)
    net.step()
    assert nodes[5].post_count() == 0
    assert net.metrics.delivered_refused == refused_before + 1


def test_newer_tip_profile_replaces_older_and_stale_replay_ignored(
        tmp_path, author):
    nodes = _nodes(tmp_path, 5)
    older = _tips(author, updated_at=1700000000)
    nodes[0].publish_tips(older)
    net = EmulatedNetwork(nodes, seed=23)
    assert net.run_until_converged(
        max_rounds=20, expected=set(),
        expected_statements={older.tid}) is not None
    newer = _tips(author, updated_at=1700000100,
                  addresses=_TIP_ADDRESSES[1:])
    nodes[0].publish_tips(newer)
    assert net.run_until_converged(
        max_rounds=20, expected=set(),
        expected_statements={newer.tid}) is not None
    for node in nodes:
        assert node.get_tips(author.public_key_hex).tid == newer.tid
    # A stale replay of the older profile is absorbed as already
    # known (present, not invalid) and never rolls a node back.
    present_before = net.metrics.delivered_present
    invalid_before = net.metrics.delivered_invalid
    net.inject_tips(3, older)
    net.step()
    assert nodes[3].get_tips(author.public_key_hex).tid == newer.tid
    assert net.metrics.delivered_present == present_before + 1
    assert net.metrics.delivered_invalid == invalid_before


def test_late_commit_upgrades_uncommitted_rotation_after_heal(
        tmp_path, author):
    nodes = _nodes(tmp_path, 6)
    successor = _successor()
    commit = create_commit_statement(
        author, successor, seq=1, created_at=1700000000)
    revoke = create_revoke_statement(
        author, successor, seq=2, created_at=1700000100)
    net = EmulatedNetwork(nodes, seed=24)
    net.partition([{0, 1, 2}, {3, 4, 5}])
    nodes[0].publish_revocation(commit)   # pre-commitment, left side
    nodes[3].publish_revocation(revoke)   # rotation, right side
    net.run_until_converged(max_rounds=10, expected=set(),
                            expected_statements={commit.rid, revoke.rid})
    # Right side rotated without seeing the commitment: uncommitted.
    status = nodes[5].revocation_status(author.public_key_hex)
    assert status.state == "rotated" and not status.committed
    net.heal()
    # The commit (seq 1) is older than the revoke (seq 2) but its
    # own slot is empty on the right, so it is still offered — and
    # landing there upgrades the rotation to committed everywhere.
    assert net.run_until_converged(
        max_rounds=20, expected=set(),
        expected_statements={commit.rid, revoke.rid}) is not None
    for node in nodes:
        status = node.revocation_status(author.public_key_hex)
        assert status.state == "rotated" and status.committed


def test_forged_statements_in_flight_are_refused(tmp_path, author):
    nodes = _nodes(tmp_path, 3)
    post = _posts(author, 1)[0]
    forged_tips = copy.deepcopy(_tips(author))
    forged_tips.addresses[0].label = "altered in flight"
    forged_revocation = copy.deepcopy(create_revoke_statement(
        author, _successor(), seq=1, created_at=1700000000))
    forged_revocation.seq = 99
    forged_retract = copy.deepcopy(create_retract_statement(
        author, post.cid, created_at=1700000000))
    forged_retract.created_at += 1
    net = EmulatedNetwork(nodes, seed=25)
    net.inject_tips(1, forged_tips)
    net.inject_revocation(1, forged_revocation)
    net.inject_retract(1, forged_retract)
    net.step()
    assert net.metrics.delivered_invalid == 3
    assert net.metrics.delivered_new == 0
    # Refused at the door means never stored, so gossip has nothing
    # forged to propagate on later rounds either.
    net.step()
    net.step()
    for i in range(3):
        assert net.held_statement_ids(i) == set()


def test_denied_tip_profile_is_not_advertised_or_stored(
        tmp_path, author):
    profile = _tips(author)
    # Source side: the profile is stored but its TID is denied here
    # (the restored-file corner — delete_content would also remove
    # the profile). It must never be advertised or sent.
    nodes = _nodes(tmp_path / "a", 3)
    nodes[0].publish_tips(profile)
    nodes[0].store.deny(profile.tid)
    net = EmulatedNetwork(nodes, seed=26)
    for _ in range(3):
        net.step()
    assert net.metrics.offered == 0
    assert net.held_statement_ids(0) == set()
    for node in nodes[1:]:
        assert node.get_tips(author.public_key_hex) is None
    # Receiving side: a node that operator-deleted the TID before
    # it arrives is still offered it (the denylist never gossips)
    # and refuses it at the door, counted as refused, not invalid.
    nodes = _nodes(tmp_path / "b", 3)
    nodes[0].publish_tips(profile)
    nodes[1].delete_content(profile.tid)
    net = EmulatedNetwork(nodes, seed=27)
    net.step()
    assert nodes[1].get_tips(author.public_key_hex) is None
    assert nodes[2].get_tips(author.public_key_hex).tid == profile.tid
    assert net.metrics.delivered_refused >= 1
    assert net.metrics.delivered_invalid == 0


def test_statements_survive_loss_delay_and_duplication(
        tmp_path, author):
    nodes = _nodes(tmp_path, 5)
    post = _posts(author, 1, start=10)[0]  # retracted, never held
    profile = _tips(author)
    revoke = create_revoke_statement(
        author, _successor(), seq=1, created_at=1700000000)
    tombstone = create_retract_statement(
        author, post.cid, created_at=1700000000)
    nodes[0].publish_tips(profile)
    nodes[0].publish_revocation(revoke)
    nodes[0].publish_retract(tombstone)
    net = EmulatedNetwork(nodes, seed=28, loss_rate=0.4,
                          max_delay_rounds=2, duplicate_rate=1.0)
    statements = {profile.tid, revoke.rid, tombstone.rid}
    assert net.run_until_converged(
        max_rounds=60, expected=set(),
        expected_statements=statements) is not None
    assert net.metrics.dropped_loss > 0
    # Duplicated statement deliveries were absorbed as already
    # known, never as invalid.
    assert net.metrics.delivered_present > 0
    assert net.metrics.delivered_invalid == 0
    for i in range(5):
        assert net.held_statement_ids(i) == statements


def test_statement_status_doors_classify_outcomes(tmp_path, author):
    # The status doors the emulation classifies by, directly: an
    # exact replay is present, a different stale statement is
    # not_newer, a terminal rule is refused, a forgery is invalid —
    # and the bool wrappers answer True for stored-or-already-known
    # (revocation and retract alike), so a duplicated delivery is
    # delivered_present, never refused or invalid.
    node = _nodes(tmp_path, 1)[0]
    successor = _successor()
    commit = create_commit_statement(
        author, successor, seq=1, created_at=1700000000)
    assert node.publish_revocation_status(commit) == "stored"
    assert node.publish_revocation_status(commit) == "present"
    assert node.publish_revocation(commit)  # already known: True
    rival = create_commit_statement(
        author, Identity.from_seed(bytes([6]) * 32), seq=1,
        created_at=1700000000)
    assert node.publish_revocation_status(rival) == "not_newer"
    assert not node.publish_revocation(rival)
    revoke = create_revoke_statement(
        author, successor, seq=2, created_at=1700000100)
    assert node.publish_revocation(revoke)  # committed rotation
    # Exact commit/revoke replays after the committed rotation are
    # present, not refused; a different later statement is refused.
    assert node.publish_revocation_status(commit) == "present"
    assert node.publish_revocation_status(revoke) == "present"
    later = create_revoke_statement(
        author, Identity.from_seed(bytes([9]) * 32), seq=3,
        created_at=1700000200)
    assert node.publish_revocation_status(later) == "refused"
    forged = copy.deepcopy(later)
    forged.seq = 4
    assert node.publish_revocation_status(forged) == "invalid"
    # Terminal rule on a fresh node: no commit after a revoke.
    other_node = _nodes(tmp_path / "b", 1)[0]
    retired = create_revoke_statement(
        author, seq=1, created_at=1700000000)
    assert other_node.publish_revocation_status(retired) == "stored"
    late_commit = create_commit_statement(
        author, successor, seq=2, created_at=1700000100)
    assert other_node.publish_revocation_status(
        late_commit) == "refused"
    # Tombstones: author mismatch refused, replay present.
    post = _posts(author, 1)[0]
    node.publish(post)
    stranger = Identity.from_seed(bytes([8]) * 32)
    mismatch = create_retract_statement(
        stranger, post.cid, created_at=1700000000)
    assert node.publish_retract_status(mismatch) == "refused"
    assert not node.publish_retract(mismatch)
    assert node.post_count() == 1
    tombstone = create_retract_statement(
        author, post.cid, created_at=1700000000)
    assert node.publish_retract_status(tombstone) == "stored"
    assert node.publish_retract_status(tombstone) == "present"
    assert node.publish_retract(tombstone)  # already known: True
    forged_tombstone = copy.deepcopy(tombstone)
    forged_tombstone.created_at += 1
    assert node.publish_retract_status(forged_tombstone) == "invalid"
