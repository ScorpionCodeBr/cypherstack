#!/usr/bin/env python3
"""Generate a public CypherStack status page from public gossip.

Any volunteer can run this on a schedule (cron/systemd timer) and
publish the resulting static HTML wherever they like — that is the
"public, volunteer-run status page" of the v1.0 roadmap. It polls
each given peer's public ``GET /posts`` listing (the same listing
gossip sync uses), then best-effort its ``GET /encrypted``
envelope-CID listing, its ``GET /retracts`` retracted-CID listing,
its ``GET /revocations`` statement-summary listing, and its
``GET /tips`` profile-summary listing
(a failure — or an older peer whose revocation or tip listing
carries no summaries — leaves that node's coverage of that kind
unknown, never zero), counts copies per post, per encrypted post,
per retract tombstone, per revocation statement, and per tip
profile among reachable sampled nodes, and writes a page
with no JavaScript and no external resources. No reader data is collected: readers never touch this
script, and the page it writes tracks nobody.

The result is a sample, not a census: only the peers you pass are
counted, listings are self-reported (a lying or Sybil peer can
inflate copy counts), and unreachable peers are reported, not hidden.

Usage:
    python3 scripts/status_page.py \
        --peer https://node.example:8777 \
        --peer http://another.example:8777 \
        --out status.html            # or --json for machine-readable
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cypherstack.node import (MAX_LISTING_BYTES, _json_object,
                                _read_limited, validate_peer_url)
from cypherstack.status import collect_status, render_status_page
from cypherstack.transport import open_peer


def urlopen(request, timeout=10):
    """Peer traffic under transport.py's rules (no redirect dialed
    into the operator's LAN, no environment proxy, total deadline),
    under the name the tests substitute."""
    return open_peer(request.full_url, timeout=timeout)


def fetch_listing(peer_url: str):
    scheme = urlparse(peer_url).scheme.lower()
    if scheme == "ws":
        peer_url = "http://" + peer_url[len("ws://"):]
    elif scheme == "wss":
        peer_url = "https://" + peer_url[len("wss://"):]
    elif scheme not in ("http", "https"):
        raise ValueError(f"unsupported peer scheme: {scheme}")
    base = peer_url.rstrip("/")
    request = Request(f"{base}/posts")
    with urlopen(request, timeout=10) as resp:
        listing = _json_object(
            _read_limited(resp, MAX_LISTING_BYTES).decode("utf-8"))
    if listing is None:
        raise ValueError("peer listing is not a JSON object")
    # Never trust encrypted_cids / retracted_cids /
    # revocation_statements / tip_profiles keys smuggled into the
    # posts listing itself.
    listing = {key: value for key, value in listing.items()
               if key not in ("encrypted_cids", "retracted_cids",
                              "revocation_statements",
                              "tip_profiles")}
    # Best-effort second listing: envelope CIDs only. Any failure
    # leaves encrypted coverage unknown for this node; it stays
    # reachable for posts.
    try:
        request = Request(f"{base}/encrypted")
        with urlopen(request, timeout=10) as resp:
            encrypted = _json_object(
                _read_limited(resp, MAX_LISTING_BYTES).decode("utf-8"))
        if encrypted is not None and isinstance(
                encrypted.get("cids"), list):
            listing = {**listing, "encrypted_cids": encrypted["cids"]}
    except Exception:
        pass
    # Best-effort third listing: retracted post/envelope CIDs this node
    # claims a tombstone for. Any failure leaves retract coverage
    # unknown for this node; it stays reachable for posts.
    try:
        request = Request(f"{base}/retracts")
        with urlopen(request, timeout=10) as resp:
            retracts = _json_object(
                _read_limited(resp, MAX_LISTING_BYTES).decode("utf-8"))
        if retracts is not None and isinstance(
                retracts.get("cids"), list):
            listing = {**listing, "retracted_cids": retracts["cids"]}
    except Exception:
        pass
    # Best-effort fourth listing: revocation statement summaries
    # (author, kind, seq, rid) this node claims to hold. An older
    # peer's listing names authors but has no "statements"
    # summaries; that is unknown coverage, never zero, exactly
    # like a failed fetch. The node stays reachable for posts
    # either way.
    try:
        request = Request(f"{base}/revocations")
        with urlopen(request, timeout=10) as resp:
            revocations = _json_object(
                _read_limited(resp, MAX_LISTING_BYTES).decode("utf-8"))
        if revocations is not None and isinstance(
                revocations.get("statements"), list):
            listing = {**listing,
                       "revocation_statements":
                           revocations["statements"]}
    except Exception:
        pass
    # Best-effort fifth listing: tip profile summaries (author,
    # updated_at, tid) this node claims to hold. An older peer's
    # listing names authors but has no "profiles" summaries; that
    # is unknown coverage, never zero, exactly like a failed
    # fetch. The node stays reachable for posts either way.
    try:
        request = Request(f"{base}/tips")
        with urlopen(request, timeout=10) as resp:
            tips = _json_object(
                _read_limited(resp, MAX_LISTING_BYTES).decode("utf-8"))
        if tips is not None and isinstance(
                tips.get("profiles"), list):
            listing = {**listing, "tip_profiles": tips["profiles"]}
    except Exception:
        pass
    return listing


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", action="append", default=[],
                        metavar="URL",
                        help="peer base URL to sample (repeatable)")
    parser.add_argument("--out", metavar="PATH",
                        help="write the page here instead of stdout")
    parser.add_argument("--json", action="store_true",
                        help="emit the machine-readable status JSON")
    args = parser.parse_args(argv)
    if not args.peer:
        parser.error("at least one --peer is required")
    peers = []
    for peer in args.peer:
        try:
            # The page this writes is public and republishes every
            # peer address, so credentials or a query token pasted
            # into --peer are refused here — without echoing them.
            peers.append(validate_peer_url(peer))
        except ValueError as exc:
            parser.error(f"--peer: {exc}")
    status = collect_status(peers, fetch_listing)
    text = (json.dumps(status.to_dict(), indent=2) + "\n" if args.json
            else render_status_page(status))
    if args.out:
        try:
            Path(args.out).write_text(text, encoding="utf-8")
        except OSError as exc:
            # Missing directory, unwritable path: one clean line and
            # a nonzero exit, never a traceback for a typo'd --out.
            print(f"error: cannot write {args.out}: {exc}",
                  file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
