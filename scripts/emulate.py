#!/usr/bin/env python3
"""Run the multi-node emulation scenario and print what happened.

Six real nodes in a ring, three plain posts and one encrypted
envelope (ciphertext only — the key is discarded at creation and
never travels), 30% loss, delays up to 2 rounds, a partition that
heals, and one node offline for a while. This proves gossip-logic
properties under modelled conditions — not anything about real
networks, hardware, or adoption. See docs/EMULATION.md.
"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cypherstack.emulation import EmulatedNetwork
from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post


def main() -> int:
    author = Identity.from_seed(bytes(range(32)))
    with tempfile.TemporaryDirectory() as tmp:
        nodes = [VolunteerNode(f"node-{i}", Path(tmp) / f"node-{i}", port=0)
                 for i in range(6)]
        for i in range(3):
            nodes[0].publish(Post.create(
                author, f"Post {i}", f"body {i}", created_at=1000 + i))
        envelope, _key = EncryptedPost.create(
            author, "Sealed chapter", "sealed body",
            key=bytes.fromhex("33" * 32), created_at=1700000000,
            nonce=bytes([1]) * 24)
        nodes[0].publish_encrypted(envelope)
        net = EmulatedNetwork(nodes, seed=42, loss_rate=0.3,
                              max_delay_rounds=2, duplicate_rate=0.2)
        net.partition([{0, 1, 2}, {3, 4, 5}])
        net.set_offline(4)
        for _ in range(8):
            net.step()
        print(f"partitioned + node-4 offline: post counts "
              f"{[n.post_count() for n in nodes]}, envelope counts "
              f"{[n.encrypted_count() for n in nodes]} "
              f"(partition drops {net.metrics.dropped_partition}, "
              f"loss drops {net.metrics.dropped_loss})")
        net.heal()
        net.set_online(4)
        used = net.run_until_converged(max_rounds=60)
        print(f"healed: converged in {used} more rounds, post counts "
              f"{[n.post_count() for n in nodes]}, envelope counts "
              f"{[n.encrypted_count() for n in nodes]}")
        print(f"metrics: {net.metrics}")
        ok = used is not None and all(
            n.post_count() == 3 and n.encrypted_count() == 1
            for n in nodes)
        print("EMULATION OK" if ok else "EMULATION FAILED TO CONVERGE")
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
