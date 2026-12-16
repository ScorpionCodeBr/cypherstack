"""Multi-node emulation tests (see docs/EMULATION.md).

Real VolunteerNode objects gossip through a modelled network with
loss, delay, reordering, duplication, partitions that heal, and
nodes going offline. Plain posts and encrypted envelopes gossip
alike; envelopes travel as ciphertext only, with no key involved.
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
