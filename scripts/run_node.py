"""Run a CypherStack volunteer node.

Usage:
    python scripts/run_node.py [--name NAME] [--port PORT] [--data DIR]
                               [--peer URL] [--sync-every SECONDS]

Example:
    python scripts/run_node.py --name node-berlin --port 8777 \\
        --peer http://203.0.113.10:8777 --peer http://198.51.100.7:8777

What a node does:
  * stores verified posts on disk (content-addressed, ./data by default);
  * serves them over HTTP:  GET /posts, GET /post/<cid>, GET /info;
  * accepts signed posts:   POST /post;
  * gossips with its peers every --sync-every seconds, pulling posts
    it does not have yet.

What a node does NOT do (by design):
  * no accounts, no registration, no email;
  * no access logs — IPs and user agents are never recorded;
  * no moderation of the network — readers filter their own feeds.

To stop: Ctrl+C. Your stored posts stay on disk and keep serving
whenever the node restarts.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cypherstack.node import VolunteerNode  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a CypherStack volunteer node.")
    parser.add_argument("--name", default="volunteer-node",
                        help="human-readable node name")
    parser.add_argument("--port", type=int, default=8777,
                        help="HTTP port to listen on (default: 8777)")
    parser.add_argument("--data", default="./data",
                        help="directory for stored posts (default: ./data)")
    parser.add_argument("--peer", action="append", default=[],
                        help="peer node base URL (repeatable)")
    parser.add_argument("--sync-every", type=int, default=60,
                        help="seconds between gossip rounds (default: 60)")
    args = parser.parse_args()

    node = VolunteerNode(args.name, args.data, port=args.port)
    for peer in args.peer:
        node.add_peer(peer)
    node.serve()

    print(f"CypherStack volunteer node '{args.name}' is up.")
    print(f"  serving:  {node.base_url}")
    print(f"  data dir: {Path(args.data).resolve()}")
    print(f"  posts:    {node.post_count()}")
    print(f"  peers:    {', '.join(node.peers) if node.peers else '(none yet)'}")
    print("  logging:  none (no IPs, no access log — by design)")
    print("  stop:     Ctrl+C")
    if node.peers:
        results = node.gossip()
        print(f"  initial sync: {results}")

    try:
        while True:
            time.sleep(args.sync_every)
            results = node.gossip()
            gained = sum(results.values())
            if gained:
                print(f"  gossip: +{gained} new post(s) from peers "
                      f"(total: {node.post_count()})")
    except KeyboardInterrupt:
        print("\nShutting down. Stored posts remain on disk.")
        node.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
