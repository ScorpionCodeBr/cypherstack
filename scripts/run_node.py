"""Run a CypherStack volunteer node.

Usage:
    python scripts/run_node.py [--name NAME] [--port PORT] [--data DIR]
                               [--peer URL] [--sync-every SECONDS]
                               [--host HOST] [--tls-cert CERT] [--tls-key KEY]
                               [--tls-cafile CA]
                               [--tor-proxy HOST:PORT]
                               [--onion-address HOSTNAME.onion]

Example:
    python scripts/run_node.py --name node-berlin --port 8777 \\
        --peer http://203.0.113.10:8777 --peer http://198.51.100.7:8777

What a node does:
  * stores verified posts on disk (content-addressed, ./data by default);
  * serves them over HTTP(S):  GET /posts, GET /post/<cid>, GET /info;
  * accepts signed posts:   POST /post;
  * gossips with its peers every --sync-every seconds, pulling posts
    it does not have yet.

TLS (see docs/TLS.md): the node binds 127.0.0.1 by default. For a
public node, either put a reverse proxy (Caddy or nginx) in front and
keep the node on localhost, or pass --tls-cert/--tls-key so the node
serves HTTPS itself. Binding a public address without TLS prints a
warning — it is your traffic, but it is readable by anyone on the
path. Peers with self-signed certificates need --tls-cafile pointing
at the peer's certificate.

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

from cypherstack.antispam import AdmissionPolicy  # noqa: E402
from cypherstack.node import (VolunteerNode, is_self_peer_url,
                                validate_peer_url)  # noqa: E402
from cypherstack.pruning import PrunePolicy  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a CypherStack volunteer node.")
    parser.add_argument("--name", default="volunteer-node",
                        help="human-readable node name")
    parser.add_argument("--port", type=int, default=8777,
                        help="HTTP(S) port to listen on (default: 8777)")
    parser.add_argument("--host", default="127.0.0.1",
                        help="address to listen on (default: 127.0.0.1, "
                             "localhost only; use a reverse proxy or TLS "
                             "for a public node — see docs/TLS.md)")
    parser.add_argument("--tls-cert", default=None,
                        help="TLS: PEM certificate file — serve HTTPS "
                             "(requires --tls-key)")
    parser.add_argument("--tls-key", default=None,
                        help="TLS: PEM private key file (requires --tls-cert)")
    parser.add_argument("--tls-cafile", default=None,
                        help="TLS: certificate to trust when gossiping with "
                             "a peer that uses a self-signed certificate")
    parser.add_argument("--tor-proxy", default=None,
                        help="Tor: SOCKS5 proxy of a local Tor daemon "
                             "(default: 127.0.0.1:9050) — needed to gossip "
                             "with .onion peers; see docs/TOR.md")
    parser.add_argument("--onion-address", default=None,
                        help="Tor: this node's own .onion hostname (from "
                             "Tor's hostname file) — advertised in /info")
    parser.add_argument("--data", default="./data",
                        help="directory for stored posts (default: ./data)")
    parser.add_argument("--peer", action="append", default=[],
                        help="peer node base URL (repeatable)")
    parser.add_argument("--sync-every", type=int, default=60,
                        help="seconds between gossip rounds (default: 60)")
    parser.add_argument("--max-posts", type=int, default=None,
                        help="pruning: keep at most this many items in total, plain posts plus encrypted envelopes (oldest first out)")
    parser.add_argument("--max-age-days", type=int, default=None,
                        help="pruning: drop posts and encrypted envelopes older than this many days (opt-in expiry)")
    parser.add_argument("--max-bytes-mb", type=int, default=None,
                        help="pruning: keep stored posts and encrypted envelopes under this many MB (oldest first out)")
    parser.add_argument("--pin-cid", action="append", default=[],
                        help="pruning: never prune this CID, post or encrypted envelope (repeatable)")
    parser.add_argument("--pin-author", action="append", default=[],
                        help="pruning: never prune posts or envelopes by this author public key (repeatable)")
    parser.add_argument("--archive-dir", default=None,
                        help="pruning: write pruned posts and encrypted envelopes (ciphertext only) to a JSON-lines archive in this directory before deleting them")
    parser.add_argument("--delete-cid", action="append", default=[],
                        help="local deletion: delete this content ID from this node and refuse it from now on, across restarts and gossip — a post CID (cs1-...), an encrypted-envelope CID (cs1-enc-...), or a tip-profile TID (cs1-tip-...) (repeatable; this node only, never network-wide)")
    parser.add_argument("--undelete-cid", action="append", default=[],
                        help="lift a previous --delete-cid for this content ID; the next gossip round may fetch it again (repeatable)")
    parser.add_argument("--max-posts-per-author-hour", type=int,
                        default=None,
                        help="anti-spam: newly stored posts (incl. encrypted envelopes) one author may add per sliding hour (default: 20; -1 disables the cap, 0 admits none)")
    parser.add_argument("--max-posts-per-author-day", type=int,
                        default=None,
                        help="anti-spam: newly stored posts one author may add per sliding day (default: 50; -1 disables the cap, 0 admits none)")
    parser.add_argument("--max-new-authors-per-day", type=int,
                        default=None,
                        help="anti-spam: brand-new author keys that may start publishing here per sliding day (default: 100; -1 disables the cap, 0 admits no new authors; pinned authors are exempt)")
    args = parser.parse_args(argv)

    # Operator mistakes are usage errors with a clean message and a
    # nonzero exit — never a traceback. Anything the checks below
    # cannot see (address in use, unreadable data directory, bad TLS
    # files) is caught around node construction/serving further down.
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.sync_every < 1:
        parser.error("--sync-every must be at least 1 second")
    for flag, value in (("--max-posts", args.max_posts),
                        ("--max-age-days", args.max_age_days),
                        ("--max-bytes-mb", args.max_bytes_mb)):
        if value is not None and value < 0:
            parser.error(f"{flag} must not be negative")
    if (args.tls_cert is None) != (args.tls_key is None):
        parser.error("--tls-cert and --tls-key must be given together")
    peers = []
    for peer in args.peer:
        try:
            # Never echo the typed URL back: the commonest reason to
            # refuse one is credentials or a token pasted into it,
            # and /info serves the peer list to anyone.
            peer = validate_peer_url(peer)
        except ValueError as exc:
            parser.error(f"--peer: {exc}")
        peers.append(peer)
        if is_self_peer_url(peer, args.port, bind_host=args.host,
                            onion_address=args.onion_address):
            parser.error(
                f"--peer {peer!r} is this node itself (same port "
                f"{args.port}); point --peer at the OTHER node's "
                "address and port, or drop it to run without peers")

    def quota(value, default, flag):
        """CLI quota: unset keeps the default, -1 disables (None),
        0 or more is the cap, anything below -1 is a startup error."""
        if value is None:
            return default
        if value == -1:
            return None
        if value < -1:
            parser.error(f"{flag} must be -1 (disable) or >= 0")
        return value

    defaults = AdmissionPolicy()
    admission_policy = AdmissionPolicy(
        max_posts_per_author_per_hour=quota(
            args.max_posts_per_author_hour,
            defaults.max_posts_per_author_per_hour,
            "--max-posts-per-author-hour"),
        max_posts_per_author_per_day=quota(
            args.max_posts_per_author_day,
            defaults.max_posts_per_author_per_day,
            "--max-posts-per-author-day"),
        max_new_authors_per_day=quota(
            args.max_new_authors_per_day,
            defaults.max_new_authors_per_day,
            "--max-new-authors-per-day"),
    )

    policy = None
    if args.max_posts is not None or args.max_age_days is not None or args.max_bytes_mb is not None or args.pin_cid or args.pin_author:
        try:
            # A pin that can never match — a character lost in a
            # paste, a tip-profile ID — is a startup error here,
            # before any pruning runs, never a pin counted in
            # /info while the item it meant to keep is deleted.
            policy = PrunePolicy(
                max_posts=args.max_posts,
                max_bytes=(args.max_bytes_mb * 1024 * 1024
                           if args.max_bytes_mb is not None else None),
                max_age_seconds=(args.max_age_days * 86400
                                 if args.max_age_days is not None else None),
                pinned_cids=frozenset(args.pin_cid),
                pinned_authors=frozenset(args.pin_author),
            )
        except ValueError as exc:
            parser.error(f"--pin-cid/--pin-author: {exc}")

    try:
        node = VolunteerNode(args.name, args.data, port=args.port,
                             prune_policy=policy,
                             admission_policy=admission_policy,
                             tls_cert=args.tls_cert, tls_key=args.tls_key,
                             tls_cafile=args.tls_cafile,
                             tor_proxy=args.tor_proxy,
                             onion_address=args.onion_address)
        for peer in peers:
            node.add_peer(peer)
        # Local deletions apply before serving or gossiping, so content
        # the operator must not hold is gone (and refused) from the first
        # round, not after it. A malformed content ID is a startup error.
        for cid in args.undelete_cid:
            if node.undelete_content(cid):
                print(f"  undelete: {cid} may be fetched again")
        for cid in args.delete_cid:
            try:
                node.delete_content(cid)
            except ValueError as exc:
                parser.error(str(exc))
            print(f"  delete:   {cid} deleted from this node and refused")
        node.serve(host=args.host)
    except (ValueError, OSError) as exc:
        # Bad data directory, unreadable TLS files, address in
        # use, unknown host: one clean line, nonzero exit.
        print(f"error: cannot start node: {exc}", file=sys.stderr)
        return 1

    print(f"CypherStack volunteer node '{args.name}' is up.")
    print(f"  serving:  {node.base_url}")
    print(f"  tls:      {'on (HTTPS)' if node.tls_enabled else 'off — localhost only by default; see docs/TLS.md for public nodes'}")
    if node.tor_enabled:
        print(f"  tor:      on — SOCKS5 {args.tor_proxy}, .onion peers reachable"
              + (f"; onion address {node.onion_url}" if node.onion_url else ""))
    else:
        print("  tor:      off — .onion peers unreachable; pass --tor-proxy "
              "127.0.0.1:9050 with a local Tor daemon (see docs/TOR.md)")
    print(f"  data dir: {Path(args.data).resolve()}")
    print(f"  posts:    {node.post_count()}")
    print(f"  peers:    {', '.join(node.peers) if node.peers else '(none yet)'}")
    print("  logging:  none (no IPs, no access log — by design)")
    print(f"  anti-spam: {node.admission_policy.to_dict()} "
          "(local policy, receipt-time windows; see docs/ANTI_SPAM.md)")
    if policy is not None:
        try:
            archive_path = _archive_path(args.archive_dir) if args.archive_dir else None
            pruned = node.prune(archive_path=archive_path)
        except OSError as exc:
            print(f"error: startup pruning failed: {exc}",
                  file=sys.stderr)
            node.stop()
            return 1
        print(f"  pruning:  {policy.to_dict()}"
              + (f" — {len(pruned)} item(s) pruned at startup"
                 if pruned else " — nothing to prune at startup"))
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
            if policy is not None:
                archive_path = _archive_path(args.archive_dir) if args.archive_dir else None
                pruned = node.prune(archive_path=archive_path)
                if pruned:
                    print(f"  pruning: -{len(pruned)} item(s) "
                          f"(total: {node.post_count()})")
    except KeyboardInterrupt:
        print("\nShutting down. Stored posts remain on disk.")
        node.stop()
    except (ValueError, OSError) as exc:
        # A disk that filled up mid-prune, an archive directory that
        # vanished: stop cleanly with the reason, not a traceback.
        print(f"error: node stopped: {exc}", file=sys.stderr)
        node.stop()
        return 1
    return 0


def _archive_path(archive_dir: str) -> Path:
    """One archive file per day, so a long-running node keeps a dated
    trail an archive volunteer can collect."""
    directory = Path(archive_dir)
    directory.mkdir(parents=True, exist_ok=True)
    return directory / f"archive-{time.strftime('%Y-%m-%d')}.jsonl"


if __name__ == "__main__":
    raise SystemExit(main())
