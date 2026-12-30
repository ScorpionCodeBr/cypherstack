"""Three-node local volunteer cluster pilot test for CypherStack."""

from __future__ import annotations

from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post


def test_three_node_volunteer_cluster_sync_and_denylist_propagation(tmp_path):
    """Run three independent VolunteerNode instances, replicate signed essays
    across the cluster, and propagate a portable CID denylist bundle so banned
    content is purged and cannot be resurrected by subsequent peer pushes.
    """
    alice = VolunteerNode("alice", tmp_path / "alice", port=0)
    bob = VolunteerNode("bob", tmp_path / "bob", port=0)
    carol = VolunteerNode("carol", tmp_path / "carol", port=0)

    author = Identity.generate()
    essay = Post.create(author, "Pilot Essay", "Signed open essay.", tags=["pilot"])
    banned = Post.create(author, "Banned Item", "Illegal payload.", tags=["bad"])

    assert alice.publish_status(essay) == "new"
    assert alice.publish_status(banned) == "new"

    # Replicate across 3-node volunteer chain: alice -> bob -> carol
    assert alice.push_to(bob) >= 2
    assert bob.push_to(carol) >= 2
    assert bob.store.has(essay.cid)
    assert carol.store.has(essay.cid)
    assert carol.store.has(banned.cid)

    # Operator bans an illegal CID on alice and exports a portable denylist bundle
    alice.store.deny(banned.cid)
    bundle = alice.export_denylist_bundle(reason="pilot-policy")

    assert bob.import_denylist_bundle(bundle) == 1
    assert carol.import_denylist_bundle(bundle) == 1

    # Banned CID is purged across all three nodes and cannot be resurrected
    assert not alice.store.has(banned.cid)
    assert not bob.store.has(banned.cid)
    assert not carol.store.has(banned.cid)
    assert bob.publish_status(banned) == "refused"
    assert carol.publish_status(banned) == "refused"
    assert carol.store.has(essay.cid)
