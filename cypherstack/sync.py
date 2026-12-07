"""Gossip replication between volunteer nodes.

Replication is deliberately boring: nodes ask their peers "what CIDs do
you have?", then fetch the ones they lack. Because posts are
content-addressed and self-verifying, a node never has to trust the peer
it syncs from — a forged or altered post fails verification and is
dropped at the door, no matter who served it.

There is no leader, no election, no consensus round. Posts spread like
rumour: every sync round, every node copies what it is missing from
whoever has it. A post published to any one node reaches the whole
reachable network within a few rounds, and survives as long as any
single node keeps a copy.
"""

from __future__ import annotations

from .node import VolunteerNode


def sync_pair(a: VolunteerNode, b: VolunteerNode) -> int:
    """Bidirectional in-process sync between two nodes. Returns new posts."""
    return a.push_to(b) + b.push_to(a)


def sync_network(nodes: list[VolunteerNode], rounds: int = 3) -> int:
    """Gossip every node with every other node, for a number of rounds.

    Returns the total number of post copies created across the network.
    With content addressing, extra rounds are cheap no-ops once every
    node holds every post.
    """
    total = 0
    for _ in range(rounds):
        round_new = 0
        for i, node_a in enumerate(nodes):
            for node_b in nodes[i + 1:]:
                round_new += sync_pair(node_a, node_b)
        total += round_new
        if round_new == 0:
            break  # converged: nothing left to spread
    return total
