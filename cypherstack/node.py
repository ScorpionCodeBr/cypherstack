"""Volunteer node.

A volunteer node is the only "server" CypherStack has — and there is no
center, because anyone can run one and every node is equal:

- it stores verified posts (content-addressed, on disk);
- it serves them over HTTP(S) to readers and to other nodes — HTTPS
  when given a certificate, or behind a reverse proxy (see docs/TLS.md);
- it can run as a Tor onion service and gossip with .onion peers
  through a local Tor daemon (see docs/TOR.md);
- it gossips with its peers, pulling any post it does not have yet —
  over HTTP, or over a single WebSocket connection that also lets a
  peer subscribe and receive new posts pushed live the moment they
  are published (see docs/WEBSOCKET_GOSSIP.md);
- it logs nothing about readers by default — no IPs, no user agents,
  no access log at all. A node operator who wants logs must opt in
  explicitly, and readers are told so by the node's own policy.

There is no account system, no admin panel, no delete button that works
across the network. A node operator can delete content from *their own*
disk — a post, an encrypted envelope, a tip profile; it survives on
every other node that replicated it. That is the point: taking down
one node takes down nothing. Local deletion sticks: the store remembers
deleted content IDs and pruned CIDs persistently (``denylist.json``,
see ``store.py``), so gossip does not resurrect them on the next round.
There is deliberately no HTTP delete endpoint — an unauthenticated one
would let anyone delete from this node; deletion is an operator action
on the machine (``delete_content``, or
``scripts/run_node.py --delete-cid``).
"""

from __future__ import annotations

import collections
import dataclasses
import ipaddress
import json
import os
import queue
import secrets
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from urllib.error import URLError

from .antispam import (ADMISSION_STATE_FILE, AdmissionLedger,
                       AdmissionPolicy)
from .directory import PeerDirectory
from .encrypted import EncryptedPost, is_valid_encrypted_cid
from .post import (Post, is_sane_timestamp, loads_strict_json,
                   normalize_author_hex)
from .pruning import (
    PrunePolicy,
    read_archive,
    read_archive_envelopes,
    select_for_prune,
    write_archive,
)
from .retract import RetractStatement, is_retractable_cid
from .revocation import (KINDS as REVOCATION_KINDS, MAX_SEQ,
                         KeyStatus, RevocationStatement, resolve_status)
from .publication import (is_author_hex, render_atom,
                          render_encrypted_post_page, render_post_page,
                          render_publication_page, render_rss)
from .safety import (ContentFilter, export_denylist_bundle,
                     import_denylist_bundle)
from .status import (NetworkStatus, NodeSample, collect_status,
                     render_status_page)
from .search import search_encrypted_posts
from .store import ContentStore, is_valid_cid, is_valid_content_id
from .timekeeping import TIMEKEEPING_POLICY
from .tips import TipProfile, is_valid_tip_tid
from .tls import is_loopback_host, load_server_context
from . import __version__
from .tor import is_onion_host, parse_proxy
from .transport import declared_body_length, open_peer
from .websocket import (MAX_MESSAGE_BYTES, WebSocketConnection,
                        WebSocketError, client_connect,
                        is_websocket_request, server_accept)

DEFAULT_PORT = 8777

_DEFAULT_SCHEME_PORTS = {"http": 80, "ws": 80, "https": 443, "wss": 443}
_LOOPBACK_ALIASES = {"localhost", "127.0.0.1", "::1"}
_UNSPECIFIED_HOSTS = {"", "0.0.0.0", "::"}

#: Header carrying the per-run secret of an embedded (desktop) node.
#: A public volunteer node has no token and never looks at it.
INTERNAL_TOKEN_HEADER = "X-CypherStack-Internal"


def _loose_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """An IPv4 address under every spelling a resolver accepts.

    ``2130706433``, ``127.1``, ``0x7f000001`` and ``0177.0.0.1`` are
    all 127.0.0.1 to ``inet_aton`` (and to Windows), and each one
    used to walk past the self-peer check and dial this very app
    (rigorous-client review, 2026-12-17). Parsed here in pure
    Python — no DNS, no platform variance: one to four parts,
    decimal, octal (leading 0) or hex (0x), the last part filling
    the bytes the earlier ones left.
    """
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values = []
    for part in parts:
        if not part or not part.isascii():
            return None
        try:
            if part[:2].lower() == "0x":
                if len(part) == 2:
                    return None
                value = int(part, 16)
            elif len(part) > 1 and part[0] == "0":
                value = int(part, 8)
            elif part.isdigit():
                value = int(part, 10)
            else:
                return None
        except ValueError:
            return None
        if value < 0:
            return None
        values.append(value)
    if any(value > 255 for value in values[:-1]):
        return None
    if values[-1] >= 256 ** (5 - len(values)):
        return None
    address = values[-1]
    for index, value in enumerate(values[:-1]):
        address += value << (8 * (3 - index))
    return ipaddress.IPv4Address(address)


def canonical_peer_host(host: str) -> str | None:
    """One spelling per host, or None for a broken address literal.

    Lowercased, trailing dot dropped (``x.onion.`` is ``x.onion``),
    every loose IPv4 spelling written as a dotted quad, IPv6
    compressed. A host that *looks* like an address literal but is
    not one (``256.0.0.1``, ``1.2.3.4.5``, a bad IPv6 literal) is
    None rather than a name to hand a resolver, which might read it
    some third way.
    """
    name = (host or "").strip().lower().rstrip(".")
    if not name:
        return None
    if ":" in name:
        try:
            return ipaddress.IPv6Address(name).compressed
        except ValueError:
            return None
    loose = _loose_ipv4(name)
    if loose is not None:
        return str(loose)
    parts = name.split(".")
    if (len(parts) > 1 or name[0].isdigit()) and all(
            part and all(c in "0123456789abcdefx" for c in part)
            and any(c.isdigit() for c in part) for part in parts):
        return None  # address-shaped, but not an address
    return name


def _host_kind(host: str) -> str | None:
    """``"loopback"``, ``"unspecified"`` or None, for a canonical host."""
    if host == "localhost" or host.endswith(".localhost"):
        return "loopback"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    if address.is_loopback:
        return "loopback"
    if address.is_unspecified:
        return "unspecified"
    return None


def is_self_peer_url(url: str, port: int, *,
                     bind_host: str = "127.0.0.1",
                     onion_address: str | None = None) -> bool:
    """True when ``url`` can only mean this node itself, not a peer.

    Copying this node's own address into ``--peer`` (the classic
    two-terminal mistake) used to be caught only for the exact
    ``http://127.0.0.1:<port>`` spelling: ``localhost``, ``ws://``,
    ``0.0.0.0``, ``[::1]`` and the node's own ``.onion`` address on
    the same port were adopted as a "peer", so every gossip round
    synced the node with itself and reported a healthy-looking
    zero while no other node was ever contacted. Hosts are compared
    canonicalised (:func:`canonical_peer_host`), so the numeric
    spellings a resolver also accepts — ``2130706433``, ``127.1``,
    ``0x7f000001``, ``0177.0.0.1``, ``[::ffff:127.0.0.1]``,
    ``localhost.`` — are this machine too, and the whole 127/8
    counts as loopback (a node bound to one 127.x address at this
    port is refused with it: a small, stated over-refusal). Any
    scheme on loopback at this node's port is itself, as is its own
    onion address at any port (the onion service forwards here).
    A node bound to one specific non-loopback address is *not*
    reached through loopback, so a loopback URL at the same port
    then genuinely names another local node and stays allowed.
    A hostname that merely resolves to this machine is not caught
    (no DNS is consulted) — an honest limit.
    """
    try:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        if scheme not in _DEFAULT_SCHEME_PORTS or not parsed.hostname:
            return False
        host = canonical_peer_host(parsed.hostname)
        if host is None:
            return False
        if onion_address and host == canonical_peer_host(onion_address):
            return True
        effective_port = parsed.port or _DEFAULT_SCHEME_PORTS[scheme]
    except ValueError:
        return False
    if effective_port != port:
        return False
    bind = canonical_peer_host(bind_host or "") or ""
    if host == bind:
        return True
    if bind in _UNSPECIFIED_HOSTS or _host_kind(bind) == "loopback":
        return _host_kind(host) in ("loopback", "unspecified")
    return False


def validate_peer_url(url: str) -> str:
    """Validate an operator-chosen peer base URL; return it normalized.

    A node's peer list is public — ``GET /info`` serves it verbatim
    and the status page republishes it — yet an operator ``--peer``
    was adopted exactly as typed: a URL pasted with credentials
    (``https://user:password@host``) or a query token was handed to
    anyone who asked ``/info``, and a query, fragment, missing host
    or impossible port also made a peer gossip could only ever fail
    against, silently, every round. Signed-directory peers and the
    reader's node address were already held to this discipline; the
    operator's own list was the gap.

    Accepted: ``http``/``https``/``ws``/``wss`` with a host and, if
    given, a real port — loopback, LAN and ``.onion`` hosts included,
    since the operator chose them, and a path prefix, so a node
    behind a reverse-proxy subpath still works. Refused:
    credentials, a query or fragment, whitespace or control
    characters, backslashes, and anything without a host. Error
    messages never echo the URL, so a refused secret does not land
    in a terminal log either. The node API is unauthenticated by
    design, so no peer needs credentials; a peer hidden behind an
    authenticating proxy is simply not supported.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("peer URL must be a non-empty string")
    candidate = url.strip()
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in candidate) \
            or "\\" in candidate:
        raise ValueError("peer URL must not contain whitespace, "
                         "control characters or backslashes")
    if "?" in candidate or "#" in candidate:
        raise ValueError("peer URL must not carry a query or fragment "
                         "(peer addresses are public; a token there "
                         "would be served to anyone)")
    try:
        parsed = urlparse(candidate)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ValueError("peer URL has an invalid host or port") from None
    scheme = parsed.scheme.lower()
    if scheme not in _DEFAULT_SCHEME_PORTS:
        raise ValueError("peer URL must use http, https, ws or wss")
    if not host or "%" in host:
        raise ValueError("peer URL must have a plain host")
    if "@" in parsed.netloc:
        raise ValueError("peer URL must not carry credentials "
                         "(peer addresses are public in /info; the "
                         "node API needs none)")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("peer URL port must be between 1 and 65535")
    shown_host = f"[{host}]" if ":" in host else host
    return (f"{scheme}://{shown_host}"
            + (f":{port}" if port else "")
            + parsed.path.rstrip("/"))

# -- abuse bounds (internal adversarial review 2026-12-15, F1/F2/F3/F7) -----
# Publishing is free and identities are free, so every ingress path is
# bounded in size, count, and rate. These are local node policy, not
# protocol consensus: a node that wants different numbers changes the
# instance attributes, and no other node is affected.

#: Largest request/response body for one post or envelope JSON. The
#: document limits (post.py/encrypted.py) bound the content; this
#: bounds the wire, including JSON escaping overhead.
#:
#: The tip/revocation/retract/envelope bounds are also the caps on
#: one file of each kind at startup load (``_read_file_limited``):
#: each directory holds exactly one bare signed document per file —
#: the same ``to_json()`` the wire carries, no wrapper, metadata or
#: collection that could legitimately grow — so a disk file over
#: its wire bound is damage or hostility, never something this
#: program wrote. Provably so, from the verified field limits: the
#: largest envelope is 1 MiB of ciphertext base64-encoded
#: (1,398,104 characters) plus a fully escaped title/tags and the
#: fixed fields, under 1.45 MB (the pruning.py archive derivation);
#: a tip profile is at most 8 addresses of at most 128 characters
#: with 64-character labels (six JSON bytes per character at worst)
#: plus fixed hex fields, a few KiB; a revocation or retract
#: statement is fixed hex fields and small integers, under 1 KiB.
#: There is deliberately no cap on a directory as a whole: how many
#: authors or tombstones a node legitimately holds has no bound, so
#: startup time stays linear in the node's own files — the same
#: honest limit as the denylist/first-seen records.
MAX_POST_JSON_BYTES = 2 * 1024 * 1024
MAX_ENVELOPE_JSON_BYTES = 2 * 1024 * 1024
MAX_TIPS_JSON_BYTES = 64 * 1024
MAX_REVOCATION_JSON_BYTES = 16 * 1024
MAX_RETRACT_JSON_BYTES = 16 * 1024

#: Largest peer listing (``/posts``, ``/tips``, ``/encrypted``) read
#: in one sync round, and the most items fetched per category per
#: round. A peer listing 300,000 duplicates used to stall gossip
#: indefinitely; now the round is bounded and the next round
#: continues where this one stopped (F2).
MAX_LISTING_BYTES = 1024 * 1024
MAX_SYNC_ITEMS = 1000

#: Most posts accepted/sent in one WebSocket gossip session (F1/F3).
MAX_WS_POSTS_PER_SESSION = 1000

#: Most revocation statements accepted/sent in one WebSocket gossip
#: session, and most summaries read from a peer's hello/have list.
#: Statements are small and capped at two per author locally, but a
#: peer may claim any number — one session stays bounded work, and
#: the next session continues (the HTTP sync bound, F1/F2).
MAX_WS_REVOCATIONS_PER_SESSION = 1000
MAX_WS_REVOCATION_SUMMARIES = 2000

#: Same session/read bounds for tip profiles and encrypted
#: envelopes over WebSocket gossip, for the same reason: one
#: session is bounded work in each direction (the HTTP sync bound,
#: F1/F2) and the next session continues. Envelopes are larger
#: than statements, but each one is already bounded by the 1 MiB
#: WebSocket message cap and the per-author admission quota, the
#: same bounds that govern posts in a session.
MAX_WS_TIPS_PER_SESSION = 1000
MAX_WS_TIP_SUMMARIES = 2000
MAX_WS_ENCRYPTED_PER_SESSION = 1000
MAX_WS_ENCRYPTED_SUMMARIES = 2000

#: Same session/read bounds for author-signed retract tombstones
#: over WebSocket gossip, for the same reason. A tombstone is
#: small and there is at most one per retracted CID locally, but a
#: peer may claim any number.
MAX_WS_RETRACTS_PER_SESSION = 1000
MAX_WS_RETRACT_SUMMARIES = 2000

#: Live-push queue per WebSocket subscriber. A subscriber that never
#: reads is dropped when its queue fills instead of accumulating the
#: whole publication history in RAM (F3).
WS_SUBSCRIBER_QUEUE_SIZE = 100

#: Most peers a node will gossip with, however they were adopted (F7).
MAX_NODE_PEERS = 100

#: Direct HTTP ingress rate: posts/tips/envelopes accepted per window.
#: Global, not per-IP — the node keeps no reader addresses to key on,
#: by design. Gossip pulls are bounded by MAX_SYNC_ITEMS instead.
INGRESS_LIMIT = 120
INGRESS_WINDOW_SECONDS = 60.0

#: Minimum seconds between unauthenticated ``POST /sync`` triggers.
#: Anyone may ask a node to gossip, but not in a tight loop (F1).
SYNC_COOLDOWN_SECONDS = 30.0

#: Concurrent HTTP connections served; beyond this, new connections
#: are refused instead of spawning unbounded threads (slowloris, F1).
MAX_HTTP_CONNECTIONS = 64
HTTP_TIMEOUT_SECONDS = 30

#: Total budget for one peer's pull in a sync round when the caller
#: sets no earlier deadline. Per-request deadlines alone still let
#: a peer with a thousand slow items hold a round for hours; the
#: next round continues where this one stopped.
SYNC_PEER_DEADLINE_SECONDS = 180.0
#: Total budget for a volunteer node's whole gossip round.
GOSSIP_DEADLINE_SECONDS = 600.0
#: Total budget for one public-status peer poll. Five listings per
#: peer at a 5-second timeout each, times the peer cap, is tens of
#: minutes sequential worst case; a status page answers in seconds
#: and says which peers were not polled instead.
STATUS_DEADLINE_SECONDS = 10.0
#: Largest body ``POST /sync`` will read (it needs none; the bound
#: exists so the body is consumed, never left to be parsed as the
#: next request).
MAX_SYNC_TRIGGER_BYTES = 16 * 1024


def _str_list(value) -> list[str]:
    """The string items of a peer-supplied list, or [] for anything else.

    Peer JSON is untrusted: a listing whose ``cids`` is a string, a
    dict, or a list holding unhashable items must sync nothing, never
    crash the gossip round (or, via ``POST /sync``, the request).
    """
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _json_object(raw: str) -> dict | None:
    """Parse peer JSON that must be an object; None for anything else.

    Duplicate keys are refused (F9): a peer message gets one reading.
    """
    try:
        data = loads_strict_json(raw)
    except (ValueError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _read_limited(resp, limit: int) -> bytes:
    """Read a peer response body, refusing anything over ``limit``.

    ``resp.read()`` without a bound let a peer stream an unbounded
    listing or post into memory (F2). Reading ``limit + 1`` detects
    overflow without buffering the rest.
    """
    data = resp.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"peer response exceeds {limit} bytes")
    return data


def _read_file_limited(path: Path, limit: int) -> str:
    """Read one stored document file, refusing anything over ``limit``.

    The disk half of :func:`_read_limited`: the startup loaders used
    ``read_text`` with no bound, so one planted or restored-from-a-
    hostile-backup file — say 500 MB of JSON whitespace around a
    valid tip profile — was read and parsed whole before anything
    could refuse it, however small every document this program
    writes provably is (see the ``MAX_*_JSON_BYTES`` derivation).
    Reading ``limit + 1`` bytes detects overflow without buffering
    the rest and without a stat/read race. Over the cap raises
    ``ValueError``, undecodable bytes ``UnicodeDecodeError`` (a
    ``ValueError``), and an unreadable or vanished file ``OSError``:
    every loader catches those (and ``RecursionError``, belt and
    braces beside ``loads_strict_json``) and skips the file, exactly
    as it already skipped a damaged one. Skipped means unserved,
    not unlinked — an oversized file is never parsed, so a refused
    document hiding in one under an innocent name stays on disk,
    as any unparseable file already did; the filename-based
    unlink for refused envelopes still runs before any read.
    """
    with path.open("rb") as fh:
        raw = fh.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"stored file exceeds {limit} bytes")
    return raw.decode("utf-8")


def _validated_unique(items, is_valid, cap: int) -> list[str]:
    """Peer-listed identifiers that are well-formed, deduplicated in
    listing order, capped at ``cap`` (F2).

    Nothing reaches a URL unless it passed ``is_valid``: a listing
    entry like ``../../info`` is dropped here, never fetched.
    """
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item in seen or not is_valid(item):
            continue
        seen.add(item)
        out.append(item)
        if len(out) >= cap:
            break
    return out


def _revocation_summaries(statements) -> list[dict]:
    """Wire summaries of stored statements for a hello/have list:
    enough for a peer to tell which statements it lacks or holds an
    older seq of, without sending every statement every round."""
    return [{"author": st.author, "kind": st.kind, "seq": st.seq,
             "rid": st.rid} for st in statements]


def _parse_revocation_summaries(value) -> dict[tuple[str, str], int]:
    """Validated {(author, kind): seq} from a peer's summary list.

    Peer JSON is untrusted: malformed entries are dropped, never
    fatal, and only canonical author keys, known kinds and in-range
    integer seqs survive. A summary is only a hint about what to
    send — the statement itself is verified at the door as always,
    so a lying summary can at worst make us send (or withhold) a
    statement the next round corrects."""
    out: dict[tuple[str, str], int] = {}
    if not isinstance(value, list):
        return out
    for entry in value[:MAX_WS_REVOCATION_SUMMARIES]:
        if not isinstance(entry, dict):
            continue
        author = entry.get("author")
        kind = entry.get("kind")
        seq = entry.get("seq")
        if (not isinstance(author, str)
                or normalize_author_hex(author) != author
                or kind not in REVOCATION_KINDS
                or not isinstance(seq, int) or isinstance(seq, bool)
                or not 1 <= seq <= MAX_SEQ):
            continue
        key = (author, kind)
        if seq > out.get(key, 0):
            out[key] = seq
    return out


def _tip_summaries(profiles) -> list[dict]:
    """Wire summaries of stored tip profiles for a hello/have list:
    enough for a peer to tell which profiles it lacks or holds an
    older ``updated_at`` of, without sending every profile every
    round (the revocation-summary pattern)."""
    return [{"author": profile.author,
             "updated_at": profile.updated_at,
             "tid": profile.tid} for profile in profiles]


def _parse_tip_summaries(value) -> dict[str, int]:
    """Validated {author: updated_at} from a peer's summary list.

    Peer JSON is untrusted: malformed entries are dropped, never
    fatal, and only canonical author keys, well-formed TIDs and
    sane integer timestamps survive. A summary is only a hint
    about what to send — the profile itself is verified at the
    door as always, so a lying summary can at worst make us send
    (or withhold) a profile the next round corrects."""
    out: dict[str, int] = {}
    if not isinstance(value, list):
        return out
    for entry in value[:MAX_WS_TIP_SUMMARIES]:
        if not isinstance(entry, dict):
            continue
        author = entry.get("author")
        updated_at = entry.get("updated_at")
        if (not isinstance(author, str)
                or normalize_author_hex(author) != author
                or not is_valid_tip_tid(entry.get("tid"))
                or not is_sane_timestamp(updated_at)):
            continue
        if updated_at > out.get(author, -1):
            out[author] = updated_at
    return out


def _parse_encrypted_summaries(value) -> set[str]:
    """Validated envelope CIDs from a peer's summary list.

    An envelope summary is the CID alone: unlike a tip profile
    (one slot per author, newest wins) an envelope is immutable
    content, so the CID by itself decides whether the peer lacks
    it — no author mapping needs to travel in the summary.
    Malformed entries are dropped, never fatal, and the read is
    capped exactly like the revocation summaries."""
    if not isinstance(value, list):
        return set()
    return set(_validated_unique(
        _str_list(value[:MAX_WS_ENCRYPTED_SUMMARIES]),
        is_valid_encrypted_cid, MAX_WS_ENCRYPTED_SUMMARIES))


def _parse_retract_summaries(value) -> set[str]:
    """Validated retracted CIDs from a peer's summary list.

    A retract summary is the retracted CID alone — a plain post
    CID or an encrypted-envelope CID (the encrypted-envelope
    pattern): there is at most one tombstone per CID, so the CID
    by itself decides whether the peer lacks it. Malformed
    entries are dropped, never fatal, and the read is capped
    exactly like the other summaries. A summary is only a hint
    about what to send — the tombstone itself is verified at the
    door as always."""
    if not isinstance(value, list):
        return set()
    return set(_validated_unique(
        _str_list(value[:MAX_WS_RETRACT_SUMMARIES]),
        is_retractable_cid, MAX_WS_RETRACT_SUMMARIES))


def _encrypted_ws_payload(post: EncryptedPost) -> str | None:
    """The gossip message for one envelope, or None when it cannot
    travel over WebSocket: an envelope near the 1 MiB ciphertext
    cap base64-expands past the 1 MiB WebSocket message limit, and
    sending it would make the peer refuse the message and close
    the session. Such an envelope is skipped here and still
    replicates over HTTP gossip, whose body bound is larger."""
    if len(post.ciphertext) > MAX_MESSAGE_BYTES:
        return None  # the payload only adds overhead on top
    payload = json.dumps(
        {"type": "encrypted_post", "envelope": post.to_dict()})
    if len(payload.encode("utf-8")) > MAX_MESSAGE_BYTES:
        return None
    return payload


def _write_json_atomic(path: Path, text: str) -> None:
    """Write a small JSON file atomically (unique tmp + rename), so
    concurrent writers cannot collide or leave a torn file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=path.parent, prefix=f"{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

#: Sentinel distinguishing "recv timed out, nothing arrived" from
#: "the peer closed the connection" (recv_text returns None) in the
#: WebSocket gossip session loop.
_WS_TIMEOUT = object()


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Threading HTTP server with a hard connection cap (F1).

    Fifty partial requests used to pin fifty threads, and nothing
    stopped five thousand: threads were unbounded and handlers had
    no timeout (slowloris). Now at most MAX_HTTP_CONNECTIONS handler
    threads exist, excess connections are refused at accept time,
    and handler errors are reported by type only — never with the
    reader's address, which the default traceback prints (F8/F12).
    """

    daemon_threads = True
    max_connections = MAX_HTTP_CONNECTIONS

    def __init__(self, *args, **kwargs):
        self._connection_slots = threading.BoundedSemaphore(
            self.max_connections)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._connection_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._connection_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connection_slots.release()

    def handle_error(self, request, client_address):
        # No traceback, no client address: a handler bug must not
        # become a reader log (see docs/ANONYMITY.md).
        print("request handler error (details suppressed)",
              file=sys.stderr)


class VolunteerNode:
    """A store + HTTP server + gossip peer, all in one small object."""

    def __init__(self, name: str, data_dir: str | Path,
                 port: int = DEFAULT_PORT,
                 prune_policy: PrunePolicy | None = None,
                 admission_policy: AdmissionPolicy | None = None,
                 tls_cert: str | Path | None = None,
                 tls_key: str | Path | None = None,
                 tls_cafile: str | Path | None = None,
                 tor_proxy: str | None = None,
                 onion_address: str | None = None,
                 internal_token: str | None = None) -> None:
        self.name = name
        self.port = port
        self.store = ContentStore(Path(data_dir))
        self.prune_policy = prune_policy
        # TLS is opt-in per node, but on by construction for a node that
        # asks for it: a certificate without a key (or vice versa) is a
        # configuration error, not a silent fallback to plain HTTP.
        if (tls_cert is None) != (tls_key is None):
            raise ValueError("tls_cert and tls_key must be given together")
        self.tls_cert = tls_cert
        self.tls_key = tls_key
        # Trust anchor for gossiping with peers that use self-signed
        # certificates (their certificate is the CA). None means the
        # system trust store: public certificates verify as-is.
        self.tls_cafile = tls_cafile
        # Tor: a SOCKS5 proxy ("host:port", usually 127.0.0.1:9050)
        # through which .onion peers are reached. A bad address is a
        # startup error, not a silent no-Tor. The node's own onion
        # address — read from Tor's hostname file, see docs/TOR.md —
        # is advertised in /info so readers and peers can find it.
        self.tor_proxy = parse_proxy(tor_proxy) if tor_proxy else None
        if onion_address is not None and not is_onion_host(onion_address):
            raise ValueError(
                f"onion_address must be a .onion hostname: {onion_address!r}")
        self.onion_address = onion_address
        # Embedded mode (the desktop app): a per-run secret only the
        # app's own proxy knows. With it set, every request must
        # carry it, the Host must name this loopback socket, and no
        # CORS grant is ever sent — a loopback port is reachable by
        # every web page in the person's browser, and the public
        # node's open, CORS-* surface let a random site read texts
        # written offline and inject signed spam into the installed
        # app (rigorous-client review, 2026-12-17). A public
        # volunteer node passes no token and stays public by design:
        # everything it serves is published on purpose.
        self.internal_token = internal_token
        self.peers: list[str] = []          # peer base URLs, e.g. https://host:8777
        # Tip profiles (v0.4, see docs/TIPS.md): one signed profile per
        # author key, kept in memory and on disk under <data_dir>/tips/.
        # A profile is stored only after verification, and a newer one
        # replaces an older one for the same author — never the reverse.
        self._tips: dict[str, TipProfile] = {}
        self._tips_dir = Path(data_dir) / "tips"
        self._load_tips()
        # Encrypted posts (v0.4, see docs/ENCRYPTED_POSTS.md): signed
        # envelopes whose bodies only key-holders can read, kept in
        # memory and on disk under <data_dir>/encrypted/. A node
        # stores an envelope only after verification, and never sees
        # the plaintext or the key — the key is never in the envelope.
        self._encrypted: dict[str, EncryptedPost] = {}
        self._encrypted_dir = Path(data_dir) / "encrypted"
        self._load_encrypted()
        # Envelopes carry node-observed first-seen receipt times
        # like posts (reliable time, docs/RELIABLE_TIME.md): align
        # the record with what was actually loaded.
        self.store.reconcile_encrypted_first_seen(self._encrypted)
        # Key revocation/rotation statements (v1.0 milestone, see
        # docs/REVOCATION.md): at most the newest commit and the
        # newest revoke per author key, kept in memory and on disk
        # under <data_dir>/revocations/. A statement is stored only
        # after verification. Posts from a revoked key are NOT
        # refused or deleted — revocation is a status readers can
        # query, never a takedown.
        self._revocations: dict[str, dict[str, RevocationStatement]] = {}
        self._revocations_dir = Path(data_dir) / "revocations"
        self._load_revocations()
        # Author-signed retract tombstones (spec v1 freeze, see
        # retract.py / docs/DELETION.md): verified statements under
        # <data_dir>/retracts/, one per retracted CID — a plain
        # post CID or, since 2026-12-16, an encrypted-envelope
        # CID. Tombstoned content is not served and not
        # re-admitted; the tombstone itself gossips so peers stop
        # serving it too.
        self._retracts: dict[str, RetractStatement] = {}
        self._retracts_dir = Path(data_dir) / "retracts"
        self._load_retracts()
        # Tombstones load after posts and envelopes, so reconcile
        # here: content a stored tombstone retracts (its author's
        # own signature) is not served after a restart even when
        # its file was copied back, a crash intervened, or the
        # operator lifted the local denial the tombstone recorded.
        self._reconcile_retracted()
        # Local anti-spam admission (adversarial review C1, local half;
        # see antispam.py / docs/ANTI_SPAM.md): per-author quota plus
        # a new-author budget, keyed on receipt time. Pinned authors
        # are exempt automatically — an operator who pinned an author
        # against pruning has already said they trust that key.
        # Spec v1 protocol floor: operator policy may tighten the
        # anti-spam caps, never loosen them below the floor.
        base_policy = (admission_policy or AdmissionPolicy())\
            .with_protocol_floor()
        pinned = frozenset(
            normalized for normalized in (
                normalize_author_hex(author) for author in
                (prune_policy.pinned_authors if prune_policy else ()))
            if normalized is not None)
        if pinned - base_policy.exempt_authors:
            base_policy = dataclasses.replace(
                base_policy,
                exempt_authors=base_policy.exempt_authors | pinned)
        self.admission_policy = base_policy
        # Windows persist in the data directory, so a restart does
        # not hand every author (or a flood of fresh Sybil keys) a
        # fresh quota and new-author budget.
        self._admission = AdmissionLedger(
            base_policy,
            state_path=Path(data_dir) / ADMISSION_STATE_FILE)
        self._data_dir = Path(data_dir)
        self.content_filter = ContentFilter.load(self._data_dir)
        # Serializes check-quota-then-store so two concurrent
        # publishes cannot both slip past a cap, and quota is only
        # consumed by a post that is actually newly stored.
        self._admission_lock = threading.RLock()
        # Stored-content count per author (posts + envelopes), seeded
        # from disk, so "new author" means no stored content here and
        # a restart does not charge established authors as new.
        self._author_content_counts: collections.Counter = \
            collections.Counter()
        for post in self.store.all():
            self._author_content_counts[post.author] += 1
        for envelope in self._encrypted.values():
            self._author_content_counts[envelope.author] += 1
        self._admission.seed_known(self._author_content_counts)
        # Live WebSocket subscribers: one queue per open /gossip session
        # that asked to be pushed new posts. publish() drops a post's
        # JSON into every queue; the session thread sends it on. A
        # queue is removed when its session ends, so a dead subscriber
        # never accumulates posts forever.
        self._ws_subscribers: set[queue.Queue] = set()
        self._ws_lock = threading.Lock()
        # Guards tips/encrypted/peers check-then-write sequences.
        self._state_lock = threading.RLock()
        # Direct-ingress rate limit (global sliding window, F1).
        self.ingress_limit = INGRESS_LIMIT
        self.ingress_window_seconds = INGRESS_WINDOW_SECONDS
        self._ingress_events: collections.deque = collections.deque()
        self._ingress_lock = threading.Lock()
        # Unauthenticated /sync trigger: cooldown + single flight (F1).
        self.sync_cooldown_seconds = SYNC_COOLDOWN_SECONDS
        self._last_sync_trigger: float | None = None
        self._sync_trigger_lock = threading.Lock()
        # Public status page cache (v1.0, see status.py): computing
        # status polls every configured peer, so unauthenticated
        # /status requests serve a cached snapshot instead of each
        # triggering a fresh polling round (amplification bound).
        self.status_cache_seconds = 60.0
        self.status_deadline_seconds = STATUS_DEADLINE_SECONDS
        self._status_cache: tuple[float, NetworkStatus] | None = None
        # _status_lock guards the cache reference only, briefly;
        # _status_refresh_lock is the single flight. The poll itself
        # holds neither cache lock nor any handler but its own (see
        # network_status): holding one lock across the whole poll
        # let 64 unauthenticated /status.json requests occupy every
        # connection slot queueing behind one slow peer.
        self._status_lock = threading.Lock()
        self._status_refresh_lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        # Address serve() binds (its default until then); decides
        # whether a loopback peer URL means this node itself.
        self._bind_host = "127.0.0.1"

    @property
    def tls_enabled(self) -> bool:
        """True when this node is configured to serve HTTPS."""
        return self.tls_cert is not None and self.tls_key is not None

    @property
    def tor_enabled(self) -> bool:
        """True when this node can reach .onion peers (Tor proxy set)."""
        return self.tor_proxy is not None

    @property
    def onion_url(self) -> str | None:
        """This node's own onion-service base URL, if it has one."""
        if self.onion_address is None:
            return None
        return f"http://{self.onion_address}:{self.port}"

    def _open(self, url: str, data: bytes | None = None,
              headers: dict[str, str] | None = None,
              method: str | None = None, timeout: float = 10,
              deadline: float | None = None):
        """One peer request, under transport.py's rules.

        Verified TLS, ``.onion`` only through the configured Tor
        proxy (fail-closed, trailing dot included), redirects never
        followed (a peer cannot point this node at a LAN service),
        no environment proxy, and ``timeout`` a total deadline for
        the whole request, capped by the round's ``deadline``.
        """
        return open_peer(url, data=data, headers=headers, method=method,
                         timeout=timeout, cafile=self.tls_cafile,
                         tor_proxy=self.tor_proxy, deadline=deadline)

    # -- publishing & reading ----------------------------------------------
    def publish(self, post: Post) -> bool:
        """Accept a post into this node (verified at the store door).

        Returns True when the post is stored here afterwards (newly
        or already), False when it was refused, over the local
        anti-spam quota, or invalid. Only a *newly* stored post is
        pushed to live WebSocket subscribers: re-publishing a known
        post must not re-push it to everyone (F3 — one valid post was
        an unbounded amplifier).
        """
        return self.publish_status(post) in ("new", "present")

    def publish_status(self, post: Post) -> str:
        """Publish and report "new"/"present"/"refused"/"quota"/"invalid".

        The HTTP door uses this to answer a valid-but-refused (or
        over-quota) post exactly like a stored one, so the response
        cannot be used as a denylist/quota oracle (F5); local callers
        may still distinguish.

        Order matters for the quota (see antispam.py): verify first,
        so an invalid post stays "invalid" and consumes nothing; an
        already-present or denylist-refused post consumes nothing;
        only a post that will actually be newly stored is charged,
        under a lock held across check + store so concurrent
        publishes cannot both slip past a cap. Receipt time — never
        the author-asserted ``created_at`` — keys the windows.
        """
        if not post.verify():
            return "invalid"
        with self._admission_lock:
            tombstone = self._retracts.get(post.cid)
            if tombstone is not None \
                    and tombstone.author == post.author:
                return "refused"
            if self.store.has(post.cid):
                return "present"
            if self.store.refuses(post.cid):
                return "refused"
            if self.content_filter.match_reason(
                title=post.title, body=post.body, tags=post.tags,
            ) is not None:
                return "refused"
            admitted_at = time.time()
            is_new_author = self._is_new_author(post.author)
            if not self._admission.admit(
                    post.author, is_new_author=is_new_author,
                    now=admitted_at):
                return "quota"
            status = self.store.put_status(post)
            if status != "new":
                # A deletion landed between the check and the store:
                # quota is consumed only by posts actually stored.
                self._admission.rollback(
                    post.author, is_new_author=is_new_author,
                    now=admitted_at)
                return status
            self._author_content_counts[post.author] += 1
        self._notify_ws_subscribers(post)
        return "new"

    def set_content_filter(self, content_filter: ContentFilter) -> None:
        """Replace and persist this node's local unwanted-content filter."""
        with self._admission_lock:
            self.content_filter = content_filter
            content_filter.save(self._data_dir)

    def export_denylist_bundle(self, *, reason: str = "illegal") -> dict:
        """Export this node's local CID denylist as a portable JSON bundle."""
        return export_denylist_bundle(self.store.denied_ids(), reason=reason)

    def import_denylist_bundle(self, bundle: dict) -> int:
        """Import a validated CID blocklist bundle into this node's store."""
        with self._admission_lock:
            return import_denylist_bundle(self.store, bundle)

    def _is_new_author(self, author: str) -> bool:
        """True when this node holds no post or envelope by ``author``
        and has not admitted them within the day window (caller holds
        the admission lock)."""
        return (self._author_content_counts.get(author, 0) == 0
                and not self._admission.is_known(author))

    @property
    def quota_refused(self) -> int:
        """Aggregate posts/envelopes refused by the local anti-spam
        quota since startup (counts only, never which authors)."""
        return self._admission.refused_count

    def _notify_ws_subscribers(self, post: Post) -> None:
        """Hand a newly stored post to every live WebSocket subscriber."""
        self._notify_ws_payload(
            json.dumps({"type": "post", "post": post.to_dict()}))

    def _notify_ws_payload(self, payload: str) -> None:
        """Hand one gossip payload to every live WebSocket subscriber."""
        with self._ws_lock:
            subscribers = list(self._ws_subscribers)
        for subscriber in subscribers:
            try:
                subscriber.put_nowait(payload)
            except queue.Full:
                # A subscriber that never reads is dropped, not
                # buffered forever (F3): unregister it and leave a
                # sentinel so its session thread closes cleanly.
                with self._ws_lock:
                    self._ws_subscribers.discard(subscriber)
                try:
                    subscriber.get_nowait()
                except queue.Empty:
                    pass
                try:
                    subscriber.put_nowait(None)
                except queue.Full:
                    pass

    def _subscribe_ws(self) -> queue.Queue:
        """Register a bounded queue for newly published posts."""
        subscriber: queue.Queue = queue.Queue(
            maxsize=WS_SUBSCRIBER_QUEUE_SIZE)
        with self._ws_lock:
            self._ws_subscribers.add(subscriber)
        return subscriber

    def _unsubscribe_ws(self, subscriber: queue.Queue) -> None:
        with self._ws_lock:
            self._ws_subscribers.discard(subscriber)

    def _allow_ingress(self) -> bool:
        """Global sliding-window rate limit for direct HTTP ingress."""
        now = time.monotonic()
        with self._ingress_lock:
            while self._ingress_events and \
                    self._ingress_events[0] <= now - self.ingress_window_seconds:
                self._ingress_events.popleft()
            if len(self._ingress_events) >= self.ingress_limit:
                return False
            self._ingress_events.append(now)
            return True

    def get_post(self, cid: str) -> Post | None:
        return self.store.get(cid)

    def list_posts(self) -> list[Post]:
        """Stored posts, newest first by effective time
        (``min(created_at, first_seen)`` — a future-dated post
        cannot pin above earlier arrivals on this node; see
        ``docs/RELIABLE_TIME.md``)."""
        return self.store.all()

    def post_count(self) -> int:
        return len(self.store)

    # -- tip profiles (v0.4) -------------------------------------------------
    def _load_tips(self) -> None:
        """Load verified tip profiles from <data_dir>/tips/ at startup.

        A damaged or unverified file is skipped, never trusted — the
        same rule as the post store's loader.
        """
        if not self._tips_dir.is_dir():
            return
        for file in self._tips_dir.glob("*.json"):
            try:
                profile = TipProfile.from_json(
                    _read_file_limited(file, MAX_TIPS_JSON_BYTES))
                if self.store.is_denied(profile.tid):
                    # Operator-deleted profile still on disk (crash,
                    # restored backup, hand copy-back): unlink it,
                    # like a denied post file — skipping would leave
                    # the deleted addresses readable on disk.
                    file.unlink(missing_ok=True)
                    continue
                if profile.verify():
                    existing = self._tips.get(profile.author)
                    if existing is None or \
                            profile.updated_at > existing.updated_at:
                        self._tips[profile.author] = profile
            except (ValueError, KeyError, TypeError, OSError,
                    RecursionError):
                continue

    def publish_tips(self, profile: TipProfile) -> bool:
        """Accept a tip profile into this node (verified at the door).

        Returns False when the profile fails verification, when the
        operator deleted this TID from this node (local deletion,
        see docs/DELETION.md), or when it is not newer than the
        profile already stored for this author: an old profile
        replayed later must never overwrite a newer one, and an
        equal timestamp never replaces the stored profile.
        A stored profile is written to <data_dir>/tips/<author>.json.
        """
        return self.publish_tips_status(profile) == "stored"

    def publish_tips_status(self, profile: TipProfile) -> str:
        """Publish a tip profile; report the outcome for the door.

        "invalid" (verification failed), "denied" (operator deleted
        this TID here), "not_newer" (a profile at least as new is
        already stored), or "stored". The HTTP door answers every
        valid profile alike, so neither a deletion nor the stored
        profile's age can be probed from outside (the F5 rule).
        Verification runs before the denial check, so a forged
        profile is "invalid" whether or not its TID was deleted.
        """
        if not profile.verify():
            return "invalid"
        with self._state_lock:
            if self.store.is_denied(profile.tid):
                return "denied"
            existing = self._tips.get(profile.author)
            if existing is not None and \
                    profile.updated_at <= existing.updated_at:
                return "not_newer"
            _write_json_atomic(
                self._tips_dir / f"{profile.author}.json",
                profile.to_json())
            self._tips[profile.author] = profile
        # A newly stored profile is pushed live to WebSocket
        # subscribers, like a newly stored post. Only a
        # state-advancing (strictly newer) profile reaches here,
        # so a replayed older profile cannot re-push itself to
        # everyone (F3); a profile deleted in the meantime is not
        # pushed either.
        if not self.store.is_denied(profile.tid):
            self._notify_ws_payload(json.dumps(
                {"type": "tip_profile", "profile": profile.to_dict()}))
        return "stored"

    def get_tips(self, author_pubkey_hex: str) -> TipProfile | None:
        author = normalize_author_hex(author_pubkey_hex)
        if author is None:
            return None
        with self._state_lock:
            return self._tips.get(author)

    def tip_authors(self) -> list[str]:
        """Author keys with a tip profile on this node, sorted."""
        with self._state_lock:
            return sorted(self._tips)

    def _all_tip_profiles(self) -> list[TipProfile]:
        """Every stored profile, sorted by author. A denied profile
        is never advertised: deletion removes it from the store,
        and the denylist itself is never gossiped (no deletion
        oracle), so a peer may still offer it and be refused."""
        with self._state_lock:
            profiles = [self._tips[author]
                        for author in sorted(self._tips)]
        return [profile for profile in profiles
                if not self.store.is_denied(profile.tid)]

    def _tips_peer_lacks(
            self, peer_summaries: dict[str, int]
    ) -> list[TipProfile]:
        """Stored profiles the peer lacks or holds an older
        ``updated_at`` of, capped per session. An equal timestamp
        is not sent: it could never replace the peer's profile
        (newer-wins), so sending it would be pure waste."""
        return [profile for profile in self._all_tip_profiles()
                if profile.updated_at
                > peer_summaries.get(profile.author, -1)
                ][:MAX_WS_TIPS_PER_SESSION]

    # -- key revocation / rotation -------------------------------------------
    def _load_revocations(self) -> None:
        """Load verified statements from <data_dir>/revocations/.

        A damaged or unverified file is skipped, never trusted — the
        same rule as the post store's loader. One file per slot
        (``<author>.commit.json`` / ``<author>.revoke.json``); if
        duplicates ever appear, the higher seq wins.
        """
        if not self._revocations_dir.is_dir():
            return
        for file in self._revocations_dir.glob("*.json"):
            try:
                statement = RevocationStatement.from_json(
                    _read_file_limited(
                        file, MAX_REVOCATION_JSON_BYTES))
                if not statement.verify():
                    continue
                slots = self._revocations.setdefault(statement.author, {})
                existing = slots.get(statement.kind)
                if existing is None or statement.seq > existing.seq:
                    slots[statement.kind] = statement
            except (ValueError, KeyError, TypeError, OSError,
                    RecursionError):
                continue

    def publish_revocation(self, statement: RevocationStatement) -> bool:
        """Accept a revocation statement; True when stored or held.

        Thin wrapper over :meth:`publish_revocation_status`, kept
        for the many callers that only need accepted-or-not. An
        exact replay of a statement already held still answers
        True, mirroring :meth:`publish_retract`, so retrying a
        publish whose answer was lost does not error.
        """
        return self.publish_revocation_status(statement) in (
            "stored", "present")

    def publish_revocation_status(
            self, statement: RevocationStatement) -> str:
        """Accept a revocation statement into this node (verified at
        the door) and report the outcome, mirroring
        :meth:`publish_tips_status`: "invalid" (verification
        failed), "present" (the exact statement — same author/kind
        slot, same RID and signature — is already held; nothing
        changes and nothing is re-pushed), "not_newer" (the slot
        for this kind already holds a *different* statement with
        an equal or higher ``seq``), "refused" (a terminal rule
        below bars it), or "stored".

        The node keeps at most two statements per author — the newest
        ``commit`` and the newest ``revoke`` — each slot replaced
        only by a strictly higher ``seq``; an equal or older seq
        never replaces the stored statement (the tips pattern), so a
        replayed old statement cannot overwrite a newer one. Two
        further rules keep a committed rotation from being talked
        away afterwards:

        - a revoke is terminal: a commit with a higher seq than the
          stored revoke is refused (it could only erase the
          pre-commitment evidence, never un-revoke the key);
        - once the stored statements resolve to a *committed*
          rotation, no further statement for that author is
          accepted — a later uncommitted revoke is exactly what a
          thief holding the old key would sign.

        The exact statement already held is the one exception to
        both the ``seq`` rule and the committed-final rule: it is
        "present", checked right after verification and before
        either rule, because re-publishing it changes nothing —
        and answering a retry after a lost response with a refusal
        would tell the author "no node accepted it" about the very
        revoke this node is serving. A *different* statement is
        never present: at an equal or lower ``seq`` it stays
        "not_newer", and after a committed rotation it stays
        "refused".

        A commit older than the stored revoke is still accepted, so
        a pre-commitment that gossips in late can upgrade an
        uncommitted rotation to committed. A stored statement is
        written to ``<data_dir>/revocations/<author>.<kind>.json``.
        """
        if not statement.verify():
            return "invalid"
        with self._state_lock:
            slots = self._revocations.get(statement.author, {})
            existing = slots.get(statement.kind)
            if existing is not None \
                    and existing.rid == statement.rid \
                    and existing.signature == statement.signature:
                # Exact replay of the held statement: idempotent,
                # no state change, no WebSocket re-push (the push
                # below is only for newly stored statements).
                return "present"
            current = resolve_status(list(slots.values()),
                                     author=statement.author)
            if current.state == "rotated" and current.committed:
                return "refused"  # committed rotation is final here
            if existing is not None and statement.seq <= existing.seq:
                return "not_newer"
            revoke = slots.get("revoke")
            if statement.kind == "commit" and revoke is not None \
                    and statement.seq > revoke.seq:
                return "refused"  # terminal: no post-revoke commitments
            _write_json_atomic(
                self._revocations_dir
                / f"{statement.author}.{statement.kind}.json",
                statement.to_json())
            slots = dict(slots)
            slots[statement.kind] = statement
            self._revocations[statement.author] = slots
        # A newly stored statement is pushed live to WebSocket
        # subscribers, like a newly stored post: a stolen-key
        # revocation should not wait for the next gossip round.
        # Only state-advancing statements reach here, so a replayed
        # old statement cannot re-push itself to everyone (F3).
        self._notify_ws_payload(json.dumps(
            {"type": "revocation", "statement": statement.to_dict()}))
        return "stored"

    def get_revocation_statements(
            self, author_pubkey_hex: str) -> list[RevocationStatement]:
        """Stored statements for an author, oldest seq first."""
        author = normalize_author_hex(author_pubkey_hex)
        if author is None:
            return []
        with self._state_lock:
            slots = self._revocations.get(author, {})
            return sorted(slots.values(), key=lambda s: (s.seq, s.rid))

    def revocation_status(self, author_pubkey_hex: str) -> KeyStatus:
        """Resolved key status for an author (active when unknown)."""
        author = normalize_author_hex(author_pubkey_hex) or ""
        return resolve_status(self.get_revocation_statements(author),
                              author=author)

    def revocation_authors(self) -> list[str]:
        """Author keys with a revocation statement here, sorted."""
        with self._state_lock:
            return sorted(self._revocations)

    # -- author-signed retract tombstones (spec v1 freeze) -------------------
    def _load_retracts(self) -> None:
        """Load verified tombstones from <data_dir>/retracts/."""
        if not self._retracts_dir.is_dir():
            return
        for file in self._retracts_dir.glob("*.json"):
            try:
                statement = RetractStatement.from_json(
                    _read_file_limited(file, MAX_RETRACT_JSON_BYTES))
                if statement.verify():
                    self._retracts[statement.cid] = statement
            except (ValueError, KeyError, TypeError, OSError,
                    RecursionError):
                continue

    def publish_retract(self, statement: RetractStatement) -> bool:
        """Accept a tombstone; True when stored or already known.

        Thin wrapper over :meth:`publish_retract_status`, kept for
        the many callers that only need accepted-or-not. An
        already-known tombstone still answers True, as before.
        """
        return self.publish_retract_status(statement) in (
            "stored", "present")

    def _reconcile_retracted(self) -> None:
        """Drop held content a stored tombstone retracts (startup).

        Tombstones load after posts and envelopes in ``__init__``,
        so this runs once both are in memory: a post or envelope
        file copied back by hand, left by a crash, or un-denied by
        the operator is not served after a restart when the stored
        tombstone is signed by the content's own author. The
        denial is recorded before anything is unlinked (and
        ``deny`` cleans the envelope's first-seen record), exactly
        as when the tombstone was first accepted. A stranger's
        tombstone removes nothing. Author content counts are seeded
        after this runs, so there is nothing to forget here."""
        for cid, statement in list(self._retracts.items()):
            if is_valid_encrypted_cid(cid):
                envelope = self._encrypted.get(cid)
                if envelope is not None \
                        and envelope.author == statement.author:
                    self.store.deny(cid)
                    del self._encrypted[cid]
                    (self._encrypted_dir
                     / f"{cid}.json").unlink(missing_ok=True)
            else:
                post = self.store.get(cid)
                if post is not None and post.author == statement.author:
                    self.store.deny(cid)  # removes the post itself

    def _drop_retracted_content(self, cid: str, held_post,
                                held_envelope) -> None:
        """Remove held content its author's tombstone retracts.

        Caller holds the admission and state locks (the
        ``delete_content`` order). The refusal is recorded before
        any file is unlinked, so a crash in between cannot
        resurrect the content; ``deny`` removes a plain post
        itself and cleans an envelope's first-seen record, and the
        envelope copy here is popped and unlinked."""
        self.store.deny(cid)
        if held_envelope is not None:
            self._encrypted.pop(cid, None)
            (self._encrypted_dir / f"{cid}.json").unlink(missing_ok=True)
        held = held_post if held_post is not None else held_envelope
        if held is not None:
            self._forget_stored_author(held.author)

    def publish_retract_status(
            self, statement: RetractStatement) -> str:
        """Accept a tombstone: verify, stop serving, keep to gossip.

        Reports the outcome, mirroring :meth:`publish_tips_status`:
        "invalid" (verification failed), "refused" (this node holds
        the named post or envelope and its author differs from the
        signer), "present" (a tombstone for this CID is already
        known — no state advance), or "stored". Only the author
        key may retract its own post or encrypted envelope, so a
        stranger's tombstone for held content is refused and the
        content keeps being served. A tombstone for content this
        node has never seen is still stored, so the content is
        refused if gossip offers it later — but only when the
        tombstone's author matches the content's author, so a
        stranger's pre-tombstone cannot block the real author's
        post or envelope. A tombstone for content the operator
        already deleted here is stored too: it is the author's
        public statement, not the deleted content, and storing it
        keeps the content refused even if the operator later lifts
        the local deletion.

        One tombstone is stored per CID. If a stranger's
        pre-tombstone for unseen content occupies that slot, the
        author's own tombstone replaces it once this node holds
        the content (and removes the content then); while the
        content stays unseen the first tombstone wins, a recorded
        limit of the one-per-CID store and summaries.
        """
        if not statement.verify():
            return "invalid"
        # The admission lock (outer, as in delete_content) keeps a
        # concurrent publish of the named post or envelope from
        # slipping past the tombstone check and being stored after
        # the removal below; the state lock guards the envelope
        # and tombstone maps.
        with self._admission_lock:
            with self._state_lock:
                if is_valid_encrypted_cid(statement.cid):
                    held_post = None
                    held_envelope = self._encrypted.get(statement.cid)
                else:
                    held_post = self.store.get(statement.cid)
                    held_envelope = None
                held = held_post if held_post is not None \
                    else held_envelope
                if held is not None and held.author != statement.author:
                    return "refused"
                existing = self._retracts.get(statement.cid)
                if existing is not None and held is None:
                    # Already known (whoever signed it): no advance,
                    # no push. See the one-per-CID limit above.
                    return "present"
                if existing is not None \
                        and existing.author == statement.author:
                    # The author's tombstone is already known; still
                    # enforce it on content held again (copied back
                    # or restored while running), without re-push.
                    self._drop_retracted_content(
                        statement.cid, held_post, held_envelope)
                    return "present"
                _write_json_atomic(
                    self._retracts_dir / f"{statement.cid}.json",
                    statement.to_json())
                self._retracts[statement.cid] = statement
                if held is not None:
                    self._drop_retracted_content(
                        statement.cid, held_post, held_envelope)
        # A newly stored tombstone is pushed live to WebSocket
        # subscribers, like a newly stored post: a retract should
        # not wait for the next gossip round. Only a new tombstone
        # reaches here, so a replay cannot re-push itself to
        # everyone (F3). The local denylist does not suppress the
        # push — the tombstone is not the denied content, and
        # accepting it above may itself have denied the CID.
        self._notify_ws_payload(json.dumps(
            {"type": "retract", "statement": statement.to_dict()}))
        return "stored"

    def get_retract(self, cid: str) -> RetractStatement | None:
        with self._state_lock:
            return self._retracts.get(cid)

    def retract_cids(self) -> list[str]:
        with self._state_lock:
            return sorted(self._retracts)

    def _retract_summaries(self) -> list[str]:
        """Retracted CIDs advertised in a hello/have list.

        Every stored tombstone is advertised, including one whose
        post this node never held and one whose post the operator
        deleted locally. That is parity with HTTP gossip
        (``GET /retracts`` already lists every retracted CID), and
        it leaks no local deletion: a tombstone is the author's
        signed public statement, not the deleted content, and a
        locally deleted post with no tombstone advertises nothing.
        Suppressing tombstones for denied CIDs would also break
        the common case — accepting a tombstone for a held post
        denies that CID here, so nearly every tombstone would
        stop propagating. Denied *content* is still never
        advertised or sent; the tombstone is not content.
        """
        return self.retract_cids()

    def _retracts_peer_lacks(
            self, peer_cids: set[str]) -> list[RetractStatement]:
        """Stored tombstones the peer lacks, capped per session."""
        with self._state_lock:
            statements = [self._retracts[cid]
                          for cid in sorted(self._retracts)
                          if cid not in peer_cids]
        return statements[:MAX_WS_RETRACTS_PER_SESSION]

    def _all_revocation_statements(self) -> list[RevocationStatement]:
        """Every stored statement, sorted by (author, kind)."""
        with self._state_lock:
            return sorted(
                (st for slots in self._revocations.values()
                 for st in slots.values()),
                key=lambda st: (st.author, st.kind))

    def _revocations_peer_lacks(
            self, peer_summaries: dict[tuple[str, str], int]
    ) -> list[RevocationStatement]:
        """Stored statements the peer lacks or holds an older seq of,
        capped per session. A commit older than the peer's revoke is
        still sent: it can upgrade an uncommitted rotation to
        committed, exactly as in HTTP gossip."""
        return [st for st in self._all_revocation_statements()
                if st.seq > peer_summaries.get((st.author, st.kind), 0)
                ][:MAX_WS_REVOCATIONS_PER_SESSION]

    # -- encrypted posts (v0.4) ----------------------------------------------
    def _load_encrypted(self) -> None:
        """Load verified encrypted envelopes from <data_dir>/encrypted/.

        A damaged or unverified file is skipped, never trusted — the
        same rule as the post store's loader.
        """
        if not self._encrypted_dir.is_dir():
            return
        for file in self._encrypted_dir.glob("*.json"):
            # A refused (operator-deleted or pruned) envelope's file
            # still on disk (crash between recording the refusal and
            # unlinking, restored backup, hand copy-back) is
            # unlinked, not merely skipped — the post store's rule.
            # The filename alone decides when it names a refused
            # CID, even if the contents no longer parse; refused
            # content under an innocent filename is caught after
            # parsing.
            if self.store.refuses(file.name.removesuffix(".json")):
                file.unlink(missing_ok=True)
                continue
            try:
                post = EncryptedPost.from_json(
                    _read_file_limited(file, MAX_ENVELOPE_JSON_BYTES))
                if self.store.refuses(post.cid):
                    file.unlink(missing_ok=True)
                elif post.verify():
                    self._encrypted[post.cid] = post
            except (ValueError, KeyError, TypeError, OSError,
                    RecursionError):
                continue

    def publish_encrypted(self, post: EncryptedPost) -> bool:
        """Accept an encrypted envelope into this node (verified at the
        door). Returns False when the envelope fails verification, is
        over the local anti-spam quota, or was deleted or pruned here.

        A stored envelope is written to <data_dir>/encrypted/<cid>.json.
        The node never sees the plaintext or the decryption key: both
        stay with the author and the readers who hold the key.
        """
        return self.publish_encrypted_status(post) in ("new", "present")

    def publish_encrypted_status(self, post: EncryptedPost) -> str:
        """Publish an envelope; report the outcome for the door.

        "new", "present", "quota", "refused" (the envelope's own
        author retracted it — a stored tombstone signed by the
        envelope's author key, the plain-post rule in
        :meth:`publish_status`), "denied" (the operator deleted
        this CID from this node — local deletion, docs/DELETION.md),
        "pruned" (the pruning policy removed it here and no operator
        action has lifted that memory), or "invalid". Envelopes
        count against the same per-author quota as plain posts
        (otherwise the quota would be trivially bypassed by sealing
        spam). An already-present envelope is a no-op that consumes
        nothing; a denied, pruned, or invalid one consumes nothing
        either. The HTTP door answers every non-"invalid" outcome
        exactly like "stored", as it does for plain posts (no quota,
        deletion, pruning, or retract oracle). Verification runs
        before the refusal checks, so a forged envelope is "invalid"
        whether or not its CID was deleted, pruned, or retracted.
        A stranger's pre-tombstone for an unseen envelope does not
        block it: the tombstone author must match the envelope's.
        """
        if not post.verify():
            return "invalid"
        with self._admission_lock:
            # The author's own tombstone refuses re-admission and
            # consumes no quota, exactly as for a plain post — and
            # it keeps refusing after the operator lifts the local
            # denial accepting the tombstone recorded (undelete
            # cannot resurrect a retracted envelope).
            tombstone = self._retracts.get(post.cid)
            if tombstone is not None \
                    and tombstone.author == post.author:
                return "refused"
            # Refusal is checked inside the admission lock, which
            # delete_content and prune also hold: a deletion or prune
            # landing while a large envelope verifies still wins, and
            # the envelope is never stored or served (the F4 rule
            # for posts).
            if self.store.is_denied(post.cid):
                return "denied"
            if self.store.is_pruned(post.cid):
                return "pruned"
            with self._state_lock:
                if post.cid in self._encrypted:
                    return "present"
            admitted_at = time.time()
            is_new_author = self._is_new_author(post.author)
            if not self._admission.admit(
                    post.author, is_new_author=is_new_author,
                    now=admitted_at):
                return "quota"
            try:
                with self._state_lock:
                    if post.cid in self._encrypted:
                        self._admission.rollback(
                            post.author, is_new_author=is_new_author,
                            now=admitted_at)
                        return "present"
                    _write_json_atomic(
                        self._encrypted_dir / f"{post.cid}.json",
                        post.to_json())
                    self._encrypted[post.cid] = post
                    # First receipt, never refreshed (reliable
                    # time): a future-dated envelope cannot pin
                    # itself above earlier arrivals.
                    self.store.record_first_seen(
                        post.cid, now=admitted_at)
            except BaseException:
                self._admission.rollback(
                    post.author, is_new_author=is_new_author,
                    now=admitted_at)
                raise
            self._author_content_counts[post.author] += 1
        # A newly stored envelope is pushed live to WebSocket
        # subscribers, like a newly stored post. Only a "new"
        # envelope reaches here, so a replay cannot re-push itself
        # to everyone (F3); an envelope deleted or pruned in the meantime
        # is not pushed, and one too large for a WebSocket message
        # still replicates over HTTP gossip (see
        # _encrypted_ws_payload).
        if not self.store.refuses(post.cid):
            payload = _encrypted_ws_payload(post)
            if payload is not None:
                self._notify_ws_payload(payload)
        return "new"

    def get_encrypted(self, cid: str) -> EncryptedPost | None:
        with self._state_lock:
            return self._encrypted.get(cid)

    def encrypted_cids(self) -> list[str]:
        """CIDs of the encrypted envelopes on this node, sorted."""
        with self._state_lock:
            return sorted(self._encrypted)

    def encrypted_count(self) -> int:
        with self._state_lock:
            return len(self._encrypted)

    def search_encrypted(self, query: str,
                         limit: int | None = None) -> list[EncryptedPost]:
        """Search held envelopes by plaintext title/tags, best first.

        Same query language and ranking as plain-post search; the
        ciphertext is never searched. Only envelopes this node
        already holds (verified at the door) can match. Score ties
        break by effective time, ``min(created_at, first_seen)``,
        from the store's receipt record — a future-dated envelope
        cannot win a search tie over earlier arrivals.
        """
        with self._state_lock:
            envelopes = list(self._encrypted.values())
        return search_encrypted_posts(
            envelopes, query, limit,
            first_seen=self.store.first_seen_map())

    def encrypted_by_author(self, author_pubkey_hex: str) -> list[EncryptedPost]:
        """This author's encrypted envelopes, newest first by
        effective time — ``min(created_at, first_seen)``, the same
        reliable-time rule as plain posts, so a future-dated
        envelope cannot pin itself above earlier arrivals."""
        author = normalize_author_hex(author_pubkey_hex)
        if author is None:
            return []
        with self._state_lock:
            posts = [p for p in self._encrypted.values()
                     if p.author == author]
        return sorted(
            posts,
            key=lambda p: (self.store.effective_time(p), p.cid),
            reverse=True)

    def _encrypted_summaries(self) -> list[str]:
        """CIDs advertised in a hello/have list. A refused (deleted
        or pruned) envelope is never advertised: removal takes it
        out of the store, and the refusal record itself is never
        gossiped (no deletion oracle), so a peer may still offer it
        and be refused."""
        return [cid for cid in self.encrypted_cids()
                if not self.store.refuses(cid)]

    def _encrypted_peer_lacks(
            self, peer_cids: set[str]) -> list[EncryptedPost]:
        """Stored envelopes the peer lacks, capped per session.
        Refused (deleted or pruned) envelopes are never sent, and
        neither are envelopes too large for one WebSocket message (they still replicate
        over HTTP gossip) — skipping them here, rather than at
        send time, keeps them from consuming the session cap
        round after round and starving smaller envelopes."""
        out: list[EncryptedPost] = []
        with self._state_lock:
            envelopes = [self._encrypted[cid]
                         for cid in sorted(self._encrypted)]
        for envelope in envelopes:
            if len(out) >= MAX_WS_ENCRYPTED_PER_SESSION:
                break
            if envelope.cid in peer_cids \
                    or self.store.refuses(envelope.cid) \
                    or _encrypted_ws_payload(envelope) is None:
                continue
            out.append(envelope)
        return out

    # -- storage pruning ------------------------------------------------------
    def disk_usage_bytes(self) -> int:
        """Bytes used by stored content files: plain posts plus
        encrypted envelopes. (Tip profiles, revocation statements,
        and retract tombstones are one small file per author/CID
        and are not part of the pruning budget.)"""
        total = self.store.disk_usage_bytes()
        if self._encrypted_dir.is_dir():
            for file in self._encrypted_dir.glob("*.json"):
                try:
                    total += file.stat().st_size
                except OSError:
                    continue
        return total

    def prune(self, policy: PrunePolicy | None = None,
              now: int | None = None,
              archive_path: str | Path | None = None) -> list[str]:
        """Apply a pruning policy to this node, oldest first.

        One policy across plain posts and encrypted envelopes
        together: ``max_posts`` is the total item count kept,
        ``max_bytes`` the total JSON bytes, ``max_age_seconds``
        ages both kinds from node-observed ``first_seen``, and
        pinned CIDs (post or envelope) and pinned authors protect
        both kinds. Uses the node's configured policy when none is
        passed. Returns the CIDs removed from *this* node only, in
        oldest-first order; the network keeps its copies. A node
        with no policy prunes nothing.

        Selected items of both kinds are written to the community
        archive first (when ``archive_path`` is given) — envelopes
        as ciphertext only, never a key. Every pruned CID is
        remembered persistently before any file is unlinked, so
        gossip and direct publication cannot resurrect it; only an
        operator action (``forget_pruned``, or restoring an
        archive) lifts that memory.
        """
        policy = policy if policy is not None else self.prune_policy
        if policy is None or policy.is_empty:
            return []
        # The admission lock serializes against publish/delete, so
        # the snapshot the policy selects from is the state the
        # removals below apply to (the F4 rule).
        with self._admission_lock:
            posts = self.store.all()
            with self._state_lock:
                envelopes = list(self._encrypted.values())
            selected = select_for_prune(
                posts + envelopes, policy, now=now,
                first_seen=self.store.first_seen_map())
            if not selected:
                return []
            plain = [item for item in selected
                     if is_valid_cid(item.cid)]
            sealed = [item for item in selected
                      if not is_valid_cid(item.cid)]
            if archive_path is not None:
                write_archive(selected, archive_path, now)
            # Remember every pruned CID before unlinking anything.
            self.store.remember_pruned(item.cid for item in selected)
            authors = {item.cid: item.author for item in selected}
            removed = self.store.remove_stored_posts(
                post.cid for post in plain)
            for cid in removed:
                self._forget_stored_author(authors.get(cid))
            for envelope in sealed:
                with self._state_lock:
                    held = self._encrypted.pop(envelope.cid, None)
                if held is None:
                    continue
                (self._encrypted_dir
                 / f"{envelope.cid}.json").unlink(missing_ok=True)
                self.store.forget_first_seen(envelope.cid)
                self._forget_stored_author(held.author)
            return [item.cid for item in selected]

    def restore_archive(self, path: str | Path) -> int:
        """Re-import a community archive: posts and envelopes.

        Returns the number of items newly stored. Restoring is an
        explicit operator action, so it lifts the pruned memory for
        the items it brings back (that is how an archive volunteer
        un-prunes) and bypasses the anti-spam admission quota, as
        the plain-post restore always has. It never lifts an
        operator deletion: a denied CID stays refused, post or
        envelope. Nor does it resurrect content its own author
        retracted: a stored tombstone signed by the item's author
        keeps it out even after an undelete lifted the denial.
        Unverified lines never enter; items already held
        are a no-op. Restored envelopes are stored exactly as
        published ones (file, first-seen receipt, author count) but
        are not pushed live to subscribers — they arrived by file,
        not by gossip; peers pick them up on the next sync.
        """
        new = 0
        with self._admission_lock:
            for post in read_archive(path):
                if self._restore_post_locked(post) == "new":
                    new += 1
            for envelope in read_archive_envelopes(path):
                if self._restore_envelope_locked(envelope) == "new":
                    new += 1
        return new

    def _restore_post_locked(self, post: Post) -> str:
        """Restore one verified post (caller holds the admission lock).

        The per-item half of :meth:`restore_archive`, shared with
        :meth:`restore_post_status` so a file restore and the local
        app's import can never drift apart: the pruned memory is
        lifted, an operator denial or the author's own tombstone
        never is, and no admission quota is charged. "new",
        "present", or "refused" ("invalid" only if the store door
        disagrees with the caller's verification).
        """
        tombstone = self._retracts.get(post.cid)
        if tombstone is not None and tombstone.author == post.author:
            return "refused"
        if self.store.has(post.cid):
            return "present"
        if self.store.is_denied(post.cid):
            return "refused"
        self.store.forget_pruned(post.cid)
        status = self.store.put_status(post)
        if status == "new":
            self._author_content_counts[post.author] += 1
        return status

    def _restore_envelope_locked(self, envelope: EncryptedPost) -> str:
        """Restore one verified envelope; the post rule, sealed.

        Stored exactly as a published one (file, first-seen receipt,
        author count) but not pushed live to subscribers — it
        arrived by a local restore, not by gossip; peers pick it up
        on the next sync. Caller holds the admission lock.
        """
        tombstone = self._retracts.get(envelope.cid)
        if tombstone is not None \
                and tombstone.author == envelope.author:
            return "refused"
        if self.store.is_denied(envelope.cid):
            return "refused"
        with self._state_lock:
            if envelope.cid in self._encrypted:
                return "present"
            self.store.forget_pruned(envelope.cid)
            _write_json_atomic(
                self._encrypted_dir / f"{envelope.cid}.json",
                envelope.to_json())
            self._encrypted[envelope.cid] = envelope
            self.store.record_first_seen(envelope.cid)
        self._author_content_counts[envelope.author] += 1
        return "new"

    def restore_post_status(self, post: Post) -> str:
        """Restore one post locally: "new"/"present"/"refused"/"invalid".

        The archive-restore semantics of :meth:`restore_archive` for
        a single item, with the truthful outcome that restore needs:
        verified here, exempt from the anti-spam admission quota
        (and charging none of it, so a new post by the same author
        that hour is still admitted), pruned memory lifted, an
        operator denial or the author's own tombstone still refused.

        **In-process only — never wire this to a network route.**
        The quota exemption and the truthful status are safe only
        where the caller is already the machine's owner (the desktop
        app importing the person's own work file on loopback); on a
        public door they would be a spam lane and a denylist oracle,
        exactly what ``POST /post`` refuses to be (F5). This node's
        HTTP surface deliberately has no route to it.
        """
        if not post.verify():
            return "invalid"
        with self._admission_lock:
            return self._restore_post_locked(post)

    def restore_envelope_status(self, envelope: EncryptedPost) -> str:
        """Restore one envelope locally; :meth:`restore_post_status`.

        Same exemption, same refusals, same in-process-only rule.
        """
        if not envelope.verify():
            return "invalid"
        with self._admission_lock:
            return self._restore_envelope_locked(envelope)

    def _forget_stored_author(self, author: str | None) -> None:
        """Drop one stored-content count (caller holds admission lock)."""
        if author is None:
            return
        remaining = self._author_content_counts.get(author, 0) - 1
        if remaining > 0:
            self._author_content_counts[author] = remaining
        else:
            self._author_content_counts.pop(author, None)

    # -- local deletion (operator action, never a network command) ----------
    def delete_content(self, content_id: str) -> bool:
        """Delete content from *this* node and refuse it from now on.

        ``content_id`` is a post CID (``cs1-…``), an
        encrypted-envelope CID (``cs1-enc-…``), or a tip-profile TID
        (``cs1-tip-…``). For any reason, including a legal order in
        the operator's jurisdiction. The deletion is persistent:
        gossip, direct publication, and restarts do not resurrect
        the content (see ``ContentStore.deny`` and docs/DELETION.md).
        Every other node keeps its copy — there is no network-wide
        delete. Deletion is per content ID: a different envelope or
        tip profile from the same author is different content and
        may still be stored. Revocation statements are deliberately
        not deletable here: hiding a revocation would let a stolen
        key look active on this node. Returns True if the ID was
        newly denied. Raises ValueError for a malformed ID.
        """
        if not is_valid_content_id(content_id):
            raise ValueError(f"not a content ID: {content_id!r}")
        with self._admission_lock:
            if is_valid_cid(content_id):
                post = self.store.get(content_id)
                newly = self.store.deny(content_id)
                if post is not None:
                    self._forget_stored_author(post.author)
                return newly
            # Record the refusal before unlinking anything, so a
            # crash in between cannot resurrect the content: the
            # next start loads the record first and unlinks the file.
            newly = self.store.deny(content_id)
            with self._state_lock:
                envelope = self._encrypted.pop(content_id, None)
                if envelope is not None:
                    (self._encrypted_dir
                     / f"{content_id}.json").unlink(missing_ok=True)
                    self._forget_stored_author(envelope.author)
                for author, profile in list(self._tips.items()):
                    if profile.tid == content_id:
                        del self._tips[author]
                        (self._tips_dir
                         / f"{author}.json").unlink(missing_ok=True)
            return newly

    def delete_post(self, cid: str) -> bool:
        """Delete a post from *this* node (see :meth:`delete_content`)."""
        return self.delete_content(cid)

    def undelete_content(self, content_id: str) -> bool:
        """Lift a local deletion. The content itself is not fetched
        here; the next gossip round may store it again. Returns True
        if the ID was deleted on this node."""
        return self.store.undeny(content_id)

    def undelete_post(self, cid: str) -> bool:
        """Lift a local post deletion (see :meth:`undelete_content`)."""
        return self.undelete_content(cid)

    # -- peers & gossip ------------------------------------------------------
    def add_peer(self, base_url: str) -> bool:
        """Add an operator-chosen peer. Returns True when added.

        The operator may explicitly add a LAN/loopback peer — that is
        their choice on their network. (Peers adopted from a signed
        directory are held to public/.onion hosts instead; see
        directory.py.) The total is capped (F7) so no adoption path
        can make every gossip round dial an unbounded fleet. A URL
        :func:`validate_peer_url` refuses — credentials, a query
        token, an impossible port — is never adopted, so it can
        neither leak through the public ``/info`` peer list nor
        fail silently every gossip round.
        """
        try:
            base_url = validate_peer_url(base_url)
        except ValueError:
            return False
        with self._state_lock:
            if base_url in self.peers or self._is_self_url(base_url):
                return False
            if len(self.peers) >= MAX_NODE_PEERS:
                return False
            self.peers.append(base_url)
            return True

    def remove_peer(self, base_url: str) -> bool:
        """Remove a peer. Returns True when it was present.

        There was no way to un-adopt a peer (F7): a directory that
        turned hostile, or a peer that turned censor, was permanent
        for the life of the process. The URL is normalized the
        same way :meth:`add_peer` normalized it, so any spelling
        of an adopted peer removes it.
        """
        try:
            base_url = validate_peer_url(base_url)
        except ValueError:
            return False
        with self._state_lock:
            if base_url not in self.peers:
                return False
            self.peers.remove(base_url)
            return True

    def load_directory(self, directory: PeerDirectory,
                       now: int | None = None) -> int:
        """Adopt the peers from a signed directory. Returns peers added.

        The directory is verified first (signature, expiry, validity
        cap, well-formed public/.onion URLs, peer cap); a directory
        that fails verification adds nothing. Trust in the
        *maintainer* is the operator's decision — this method only
        checks that the list really came from them, unaltered.
        Adoption also stops at the node's total peer cap.
        """
        if not directory.verify(now):
            return 0
        added = 0
        with self._state_lock:
            for peer in directory.peer_urls:
                if len(self.peers) >= MAX_NODE_PEERS:
                    break
                if peer not in self.peers and not self._is_self_url(peer):
                    self.peers.append(peer)
                    added += 1
        return added

    def load_directory_json(self, raw: str, now: int | None = None) -> int:
        """Load a directory from its JSON text. Returns peers added (0 if
        the JSON is malformed or the directory fails verification)."""
        try:
            directory = PeerDirectory.from_json(raw)
        except (ValueError, KeyError, TypeError, json.JSONDecodeError):
            return 0
        return self.load_directory(directory, now)

    def _is_self_url(self, url: str) -> bool:
        return is_self_peer_url(url, self.port, bind_host=self._bind_host,
                                onion_address=self.onion_address)

    @property
    def base_url(self) -> str:
        scheme = "https" if self.tls_enabled else "http"
        return f"{scheme}://127.0.0.1:{self.port}"

    def sync_with_peer(self, peer_url: str, *,
                       request_timeout: float = 10,
                       deadline: float | None = None,
                       should_continue=None, admit=None) -> int:
        """Pull every post the peer has that we lack. Returns new posts.

        ``ws://`` / ``wss://`` peers sync over a single WebSocket
        connection (see :meth:`sync_with_peer_ws`); ``http://`` /
        ``https://`` peers use the older request-per-post sync. Any
        other scheme, or any failure, syncs nothing — a peer that
        cannot be reached is skipped, never trusted.

        Everything the peer lists is untrusted (F2): identifiers are
        validated for canonical form, deduplicated, and capped
        *before* anything is fetched, so a listing entry can never
        become an arbitrary path on the peer's host, and duplicates
        cannot stall the round. Every response body is read with a
        byte bound. At most MAX_SYNC_ITEMS per category move per
        round; the next round continues.

        The round is cancellable and hard-bounded in time, because
        "switch the network off" must mean it: ``should_continue``
        is checked before every request and every category,
        ``admit`` (when given) wraps each store so the caller can
        make "still on?" and the store one atomic step — nothing
        lands after the switch went off, however slow the peer —
        every request carries a total deadline, and the whole pull
        ends by ``deadline`` (a ``time.monotonic()`` instant;
        SYNC_PEER_DEADLINE_SECONDS from now by default).
        """
        if deadline is None:
            deadline = time.monotonic() + SYNC_PEER_DEADLINE_SECONDS

        def going() -> bool:
            return (time.monotonic() < deadline
                    and (should_continue is None or should_continue()))

        def store(publish):
            if admit is not None:
                return admit(publish)
            return publish() if going() else None

        try:
            peer_url = validate_peer_url(peer_url)
        except ValueError:
            return 0  # credentials/query/malformed: never dialled
        scheme = urlparse(peer_url).scheme.lower()
        if scheme in ("ws", "wss"):
            # The desktop app speaks http(s) only; a volunteer node's
            # WebSocket session keeps its own per-message timeouts
            # and is at least never started past the deadline or
            # after a cancellation.
            return self.sync_with_peer_ws(peer_url) if going() else 0
        if scheme not in ("http", "https") or not going():
            return 0
        peer = peer_url.rstrip("/")

        def fetch(path: str):
            return self._open(f"{peer}{path}", timeout=request_timeout,
                              deadline=deadline)

        try:
            with fetch("/posts") as resp:
                listing = _json_object(
                    _read_limited(resp, MAX_LISTING_BYTES).decode("utf-8"))
        except (URLError, OSError, ValueError, json.JSONDecodeError):
            return 0
        if listing is None:
            return 0  # a peer speaking nonsense is skipped, never trusted
        new = 0
        cids = _validated_unique(
            _str_list(listing.get("cids")), is_valid_cid,
            MAX_LISTING_BYTES // 64)
        fetched = 0
        for cid in cids:
            if fetched >= MAX_SYNC_ITEMS or not going():
                break
            if self.store.has(cid) or self.store.refuses(cid):
                # Deleted or pruned here: do not even download it.
                # A node that deleted a post under a legal order must
                # not fetch a fresh copy every gossip round.
                continue
            fetched += 1
            try:
                with fetch(f"/post/{cid}") as resp:
                    post = Post.from_json(
                        _read_limited(resp, MAX_POST_JSON_BYTES)
                        .decode("utf-8"))
            except (URLError, OSError, ValueError, KeyError, TypeError,
                    json.JSONDecodeError):
                continue
            if post.cid != cid:
                continue  # served a different post than asked for
            # Same admission door as direct publication: gossip is
            # how spam amplifies, so quota applies here too.
            if store(lambda: self.publish_status(post)) == "new":
                new += 1
        if not going():
            return new
        # Tip profiles replicate the same way (v0.4, see docs/TIPS.md):
        # list the authors with a profile, fetch each profile, keep it
        # only if it verifies and is newer than ours. A failure here
        # syncs no tips, and never affects the post count returned.
        # (WebSocket gossip carries them too — see _ws_sync_exchange.)
        try:
            with fetch("/tips") as resp:
                tip_listing = _json_object(
                    _read_limited(resp, MAX_LISTING_BYTES)
                    .decode("utf-8")) or {}
            authors = _validated_unique(
                _str_list(tip_listing.get("authors")), is_author_hex,
                MAX_SYNC_ITEMS)
            for author in authors:
                if not going():
                    break
                try:
                    with fetch(f"/author/{author}/tips") as resp:
                        profile = TipProfile.from_json(
                            _read_limited(resp, MAX_TIPS_JSON_BYTES)
                            .decode("utf-8"))
                except (URLError, OSError, ValueError, KeyError, TypeError,
                        json.JSONDecodeError):
                    continue
                if profile.author == author:
                    store(lambda: self.publish_tips(profile))
        except (URLError, OSError, ValueError, json.JSONDecodeError):
            pass
        if not going():
            return new
        # Encrypted envelopes replicate the same way (v0.4, see
        # docs/ENCRYPTED_POSTS.md): list the CIDs, fetch each
        # envelope, keep it only if it verifies. A failure here
        # syncs no envelopes, and never affects the post count
        # returned. (WebSocket gossip carries them too, except an
        # envelope too large for one WebSocket message — see
        # _encrypted_ws_payload.)
        try:
            with fetch("/encrypted") as resp:
                enc_listing = _json_object(
                    _read_limited(resp, MAX_LISTING_BYTES)
                    .decode("utf-8")) or {}
            enc_cids = _validated_unique(
                _str_list(enc_listing.get("cids")),
                is_valid_encrypted_cid, MAX_LISTING_BYTES // 64)
            fetched = 0
            for cid in enc_cids:
                if fetched >= MAX_SYNC_ITEMS or not going():
                    break
                if self.get_encrypted(cid) is not None \
                        or self.store.refuses(cid):
                    # Held already, or deleted/pruned here: do not
                    # even download it (the post rule above).
                    continue
                fetched += 1
                try:
                    with fetch(f"/encrypted/{cid}") as resp:
                        envelope = EncryptedPost.from_json(
                            _read_limited(resp, MAX_ENVELOPE_JSON_BYTES)
                            .decode("utf-8"))
                except (URLError, OSError, ValueError, KeyError, TypeError,
                        json.JSONDecodeError):
                    continue
                if envelope.cid == cid:
                    store(lambda: self.publish_encrypted(envelope))
        except (URLError, OSError, ValueError, json.JSONDecodeError):
            pass
        if not going():
            return new
        # Revocation statements replicate the same way (see
        # docs/REVOCATION.md): list the authors with a statement,
        # fetch each author's statements, keep them only if they
        # verify and advance the stored state. Statements are
        # applied oldest-seq first, so a pre-commitment lands before
        # the revoke that relies on it. A failure here syncs no
        # statements, and never affects the post count returned.
        # (WebSocket gossip carries them too — see _ws_sync_exchange.)
        try:
            with fetch("/revocations") as resp:
                rev_listing = _json_object(
                    _read_limited(resp, MAX_LISTING_BYTES)
                    .decode("utf-8")) or {}
            authors = _validated_unique(
                _str_list(rev_listing.get("authors")), is_author_hex,
                MAX_SYNC_ITEMS)
            for author in authors:
                if not going():
                    break
                try:
                    with fetch(f"/author/{author}/revocation") as resp:
                        payload = _json_object(
                            _read_limited(resp, MAX_REVOCATION_JSON_BYTES)
                            .decode("utf-8")) or {}
                except (URLError, OSError, ValueError, KeyError,
                        TypeError, json.JSONDecodeError):
                    continue
                raw_statements = payload.get("statements")
                if not isinstance(raw_statements, list):
                    continue
                statements = []
                for entry in raw_statements[:2]:
                    try:
                        statement = RevocationStatement.from_dict(entry)
                    except (ValueError, KeyError, TypeError):
                        continue
                    if statement.author == author:
                        statements.append(statement)
                for statement in sorted(
                        statements, key=lambda st: (st.seq, st.rid)):
                    store(lambda st=statement:
                          self.publish_revocation(st))
        except (URLError, OSError, ValueError, json.JSONDecodeError):
            pass
        if not going():
            return new
        # Retract tombstones replicate the same way (spec v1 freeze):
        # list retracted CIDs, fetch each tombstone, keep it only if
        # it verifies and names that CID. Applied after posts, so a
        # post fetched this round is still tombstoned this round.
        # (WebSocket gossip carries them too — see _ws_sync_exchange.)
        try:
            with fetch("/retracts") as resp:
                ret_listing = _json_object(
                    _read_limited(resp, MAX_LISTING_BYTES)
                    .decode("utf-8")) or {}
            ret_cids = _validated_unique(
                _str_list(ret_listing.get("cids")), is_retractable_cid,
                MAX_SYNC_ITEMS)
            for cid in ret_cids:
                if not going():
                    break
                if self.get_retract(cid) is not None:
                    continue
                try:
                    with fetch(f"/retract/{cid}") as resp:
                        statement = RetractStatement.from_json(
                            _read_limited(resp, MAX_RETRACT_JSON_BYTES)
                            .decode("utf-8"))
                except (URLError, OSError, ValueError, KeyError,
                        TypeError, json.JSONDecodeError):
                    continue
                if statement.cid == cid:
                    store(lambda: self.publish_retract(statement))
        except (URLError, OSError, ValueError, json.JSONDecodeError):
            pass
        return new

    def sync_with_peer_ws(self, peer_url: str, timeout: int = 10) -> int:
        """Sync with a peer over one WebSocket connection.

        One connection carries the whole round in both directions:
        hello, have-lists, the posts each side lacks, done. Returns
        the number of new posts stored here (0 when the peer is
        unreachable, the handshake fails, or the peer speaks no
        WebSocket). A ``wss://`` peer's certificate is verified; a
        ``.onion`` peer goes through the node's Tor proxy, or fails
        closed without one.
        """
        try:
            peer_url = validate_peer_url(peer_url)
        except ValueError:
            return 0
        ws_url = f"{peer_url}/gossip"
        try:
            conn = client_connect(ws_url, cafile=self.tls_cafile,
                                  tor_proxy=self.tor_proxy, timeout=timeout)
        except WebSocketError:
            return 0
        try:
            new = self._ws_sync_exchange(conn, timeout=timeout)
            try:
                conn.send_text(json.dumps({"type": "bye"}))
                # Wait for the peer's "stored" acknowledgement, so a
                # returned sync means the peer really stored what we
                # sent. An older peer that just closes is fine too.
                try:
                    conn.recv_text(timeout=timeout)
                except TimeoutError:
                    pass
            except WebSocketError:
                pass
            return new
        except (WebSocketError, OSError, ValueError, json.JSONDecodeError):
            return 0
        finally:
            conn.close()

    def _ws_sync_exchange(self, conn: WebSocketConnection,
                          timeout: int = 10) -> int:
        """Run the hello/have/post exchange over an open connection.

        Sends our CID list and our revocation, tip-profile,
        encrypted-envelope and retract summaries, stores everything
        the peer sends that we lack (verified at the door, as
        always — envelopes through the same admission quota as
        HTTP), then sends what the peer lacks. Returns new posts
        stored (statements, profiles, envelopes and tombstones are
        not counted).
        Leaves the connection open for the caller — for a live
        subscription, or to say bye and close. A peer that
        advertises no summaries for a kind (an older version) is
        sent none of that kind: the exchange stays compatible
        both ways.
        """
        conn.send_text(json.dumps({
            "type": "hello",
            "cids": sorted(self.store.cids()),
            "revocations": _revocation_summaries(
                self._all_revocation_statements()),
            "tips": _tip_summaries(self._all_tip_profiles()),
            "encrypted": self._encrypted_summaries(),
            "retracts": self._retract_summaries(),
        }))
        peer_cids: set[str] | None = None
        peer_revocations: dict[tuple[str, str], int] | None = None
        peer_tips: dict[str, int] | None = None
        peer_encrypted: set[str] | None = None
        peer_retracts: set[str] | None = None
        new = 0
        received = 0
        received_revocations = 0
        received_tips = 0
        received_encrypted = 0
        received_retracts = 0
        while True:
            raw = conn.recv_text(timeout=timeout)
            if raw is None:
                break  # peer closed; keep whatever we already stored
            message = _json_object(raw)
            if message is None:
                continue  # nonsense from a peer never breaks gossip
            kind = message.get("type")
            if kind == "have":
                peer_cids = set(_validated_unique(
                    _str_list(message.get("cids")), is_valid_cid,
                    MAX_LISTING_BYTES // 64))
                if isinstance(message.get("revocations"), list):
                    peer_revocations = _parse_revocation_summaries(
                        message["revocations"])
                if isinstance(message.get("tips"), list):
                    peer_tips = _parse_tip_summaries(message["tips"])
                if isinstance(message.get("encrypted"), list):
                    peer_encrypted = _parse_encrypted_summaries(
                        message["encrypted"])
                if isinstance(message.get("retracts"), list):
                    peer_retracts = _parse_retract_summaries(
                        message["retracts"])
            elif kind == "post":
                received += 1
                if received > MAX_WS_POSTS_PER_SESSION:
                    break  # one session, bounded work (F1)
                try:
                    post = Post.from_dict(message["post"])
                except (KeyError, TypeError, ValueError):
                    continue
                if self.publish_status(post) == "new":
                    new += 1
            elif kind == "revocation":
                received_revocations += 1
                if received_revocations > MAX_WS_REVOCATIONS_PER_SESSION:
                    break  # one session, bounded work (F1)
                try:
                    statement = RevocationStatement.from_dict(
                        message["statement"])
                except (KeyError, TypeError, ValueError):
                    continue
                self.publish_revocation(statement)
            elif kind == "tip_profile":
                received_tips += 1
                if received_tips > MAX_WS_TIPS_PER_SESSION:
                    break  # one session, bounded work (F1)
                try:
                    profile = TipProfile.from_dict(message["profile"])
                except (KeyError, TypeError, ValueError):
                    continue
                # Verified at the door; newer-wins and the denylist
                # apply exactly as over HTTP gossip.
                self.publish_tips(profile)
            elif kind == "encrypted_post":
                received_encrypted += 1
                if received_encrypted > MAX_WS_ENCRYPTED_PER_SESSION:
                    break  # one session, bounded work (F1)
                try:
                    envelope = EncryptedPost.from_dict(
                        message["envelope"])
                except (KeyError, TypeError, ValueError):
                    continue
                # Same admission door as HTTP: verification, the
                # denylist and the shared per-author quota all
                # apply, so WebSocket ingress is no quota bypass.
                self.publish_encrypted(envelope)
            elif kind == "retract":
                received_retracts += 1
                if received_retracts > MAX_WS_RETRACTS_PER_SESSION:
                    break  # one session, bounded work (F1)
                try:
                    statement = RetractStatement.from_dict(
                        message["statement"])
                except (KeyError, TypeError, ValueError):
                    continue
                # Same door as HTTP: verification, and only the
                # author key may retract a post held here.
                self.publish_retract(statement)
            elif kind == "done":
                break
            # Any other message type is ignored: a peer may send
            # things this version does not understand, and gossip
            # must not break over an unknown field.
        if peer_cids is not None:
            sent = 0
            for cid in sorted(self.store.cids()):
                if sent >= MAX_WS_POSTS_PER_SESSION:
                    break
                if cid not in peer_cids:
                    post = self.store.get(cid)
                    if post is not None:
                        conn.send_text(json.dumps({
                            "type": "post", "post": post.to_dict()}))
                        sent += 1
        if peer_revocations is not None:
            for statement in self._revocations_peer_lacks(
                    peer_revocations):
                conn.send_text(json.dumps({
                    "type": "revocation",
                    "statement": statement.to_dict()}))
        if peer_tips is not None:
            for profile in self._tips_peer_lacks(peer_tips):
                # Re-checked at send time: a deletion landing
                # after selection still wins.
                if not self.store.is_denied(profile.tid):
                    conn.send_text(json.dumps({
                        "type": "tip_profile",
                        "profile": profile.to_dict()}))
        if peer_encrypted is not None:
            for envelope in self._encrypted_peer_lacks(peer_encrypted):
                payload = _encrypted_ws_payload(envelope)
                if payload is not None \
                        and not self.store.refuses(envelope.cid):
                    conn.send_text(payload)
        if peer_retracts is not None:
            for statement in self._retracts_peer_lacks(peer_retracts):
                conn.send_text(json.dumps({
                    "type": "retract",
                    "statement": statement.to_dict()}))
        return new

    def subscribe_to_peer(self, peer_url: str, on_post,
                          stop_event: threading.Event,
                          timeout: int = 10) -> int:
        """Sync with a peer, then stay subscribed for live pushes.

        Runs one WebSocket sync round first (returns the new posts
        stored), then sends ``subscribe`` and calls ``on_post(post)``
        for every post the peer pushes afterwards — a post published
        to the peer reaches this callback without waiting for the
        next gossip round. Blocks until ``stop_event`` is set or the
        connection drops; returns the sync-round new-post count.
        ``on_post`` receives verified posts only: a pushed post that
        fails verification is dropped, never delivered.
        """
        try:
            peer_url = validate_peer_url(peer_url)
        except ValueError:
            return 0
        ws_url = f"{peer_url}/gossip"
        try:
            conn = client_connect(ws_url, cafile=self.tls_cafile,
                                  tor_proxy=self.tor_proxy, timeout=timeout)
        except WebSocketError:
            return 0
        try:
            new = self._ws_sync_exchange(conn, timeout=timeout)
            conn.send_text(json.dumps({"type": "subscribe"}))
            seen: collections.OrderedDict = collections.OrderedDict()
            while not stop_event.is_set():
                try:
                    raw = conn.recv_text(timeout=1)
                except TimeoutError:
                    continue  # wake up, re-check the stop flag
                if raw is None:
                    break
                message = _json_object(raw)
                if message is None:
                    continue
                if message.get("type") == "revocation":
                    # A revocation pushed live is stored (verified at
                    # the door); on_post is for posts only.
                    try:
                        self.publish_revocation(
                            RevocationStatement.from_dict(
                                message["statement"]))
                    except (KeyError, TypeError, ValueError):
                        pass
                    continue
                if message.get("type") == "tip_profile":
                    # A tip profile pushed live is stored (verified
                    # at the door, newer-wins); on_post is for posts
                    # only.
                    try:
                        self.publish_tips(TipProfile.from_dict(
                            message["profile"]))
                    except (KeyError, TypeError, ValueError):
                        pass
                    continue
                if message.get("type") == "encrypted_post":
                    # An envelope pushed live is stored through the
                    # same admission door as HTTP (verification,
                    # denylist, shared quota); on_post is for posts
                    # only.
                    try:
                        self.publish_encrypted(EncryptedPost.from_dict(
                            message["envelope"]))
                    except (KeyError, TypeError, ValueError):
                        pass
                    continue
                if message.get("type") == "retract":
                    # A tombstone pushed live is stored through the
                    # same door as HTTP (verification, author-only
                    # for a held post), so this node stops serving
                    # the post at once; on_post is for posts only.
                    try:
                        self.publish_retract(RetractStatement.from_dict(
                            message["statement"]))
                    except (KeyError, TypeError, ValueError):
                        pass
                    continue
                if message.get("type") != "post":
                    continue
                try:
                    post = Post.from_dict(message["post"])
                except (KeyError, TypeError, ValueError):
                    continue
                if post.cid in seen:
                    continue  # a peer re-pushing is not news (F3)
                if post.verify():
                    seen[post.cid] = None
                    while len(seen) > 10_000:
                        seen.popitem(last=False)
                    on_post(post)
            return new
        except (WebSocketError, OSError, ValueError, json.JSONDecodeError):
            return 0
        finally:
            conn.close()

    def network_status(self, *, force: bool = False) -> NetworkStatus:
        """Public network health from this node's peer sample.

        Polls each operator-configured peer's public ``GET /posts``
        listing (the same listing gossip uses; ws/wss peers are
        sampled over their http/https equivalent), then best-effort
        its ``GET /encrypted`` envelope-CID listing, its
        ``GET /retracts`` retracted-CID listing, its
        ``GET /revocations`` statement-summary listing, and its
        ``GET /tips`` profile-summary listing, and counts
        copies per post, per encrypted post, per retract
        tombstone, per revocation statement, and per tip profile
        among reachable sampled nodes, this node included. A
        failed encrypted, retract, revocation, or tip fetch (or an
        older peer whose revocation or tip listing carries no
        summaries) leaves that node's coverage of that kind
        unknown (never zero) without marking it unreachable for
        posts.
        The peer list is never requester-supplied, polling is bounded
        (peer cap, listing byte cap, short timeout), and the result
        is cached so /status cannot amplify into a polling storm.
        No reader data exists anywhere in this path.

        Concurrency: at most one caller polls (single flight), under
        one ``status_deadline_seconds`` deadline for the whole
        collection, every request capped by it — the gossip-round
        pattern. Callers arriving mid-poll never wait on the
        network: they get the previous snapshot marked
        ``refresh_in_progress``, or, with no snapshot yet, a
        ``local_only`` one holding just this node. That split keeps
        the documented first-call behavior (a first /status really
        samples the peers, now deadline-bounded) while making the
        reproduced denial impossible: 64 concurrent unauthenticated
        /status.json requests used to queue on one lock held across
        the whole sequential poll, occupying every connection slot
        and refusing /info for its duration. Now one slot polls for
        at most the deadline and the rest answer at once. Peers the
        deadline leaves unasked are ``peers_not_polled`` (unknown,
        not unreachable); a peer asked but cut off mid-listing is
        unreachable for posts or unknown for that later kind,
        exactly like a timeout. ``force`` mid-poll likewise gets
        the marked snapshot rather than a second poll: the running
        poll is already the fresh one. Honest limit: peers are
        polled in configured order, so chronically slow early peers
        can starve late ones out of every sample — reported in
        ``peers_not_polled``, never hidden.
        """
        with self._status_lock:
            cached = self._status_cache
        if (not force and cached is not None
                and time.monotonic() - cached[0]
                < self.status_cache_seconds):
            return cached[1]
        if not self._status_refresh_lock.acquire(blocking=False):
            # A poll is already running: answer now, marked, never
            # queue this handler (and its connection slot) behind
            # the network. A copy, so marking it cannot mutate the
            # shared cached snapshot other callers hold.
            if cached is not None:
                return dataclasses.replace(cached[1],
                                           refresh_in_progress=True)
            return NetworkStatus(
                generated_at=int(time.time()),
                samples=[self._local_status_sample()],
                local_only=True, refresh_in_progress=True)
        try:
            # A refresh may have finished between the cache read
            # above and taking the single flight.
            with self._status_lock:
                cached = self._status_cache
            if (not force and cached is not None
                    and time.monotonic() - cached[0]
                    < self.status_cache_seconds):
                return cached[1]
            status = self._collect_network_status(
                time.monotonic() + self.status_deadline_seconds)
            with self._status_lock:
                self._status_cache = (time.monotonic(), status)
            return status
        finally:
            self._status_refresh_lock.release()

    def _local_status_sample(self) -> NodeSample:
        """This node as a status sample, from local state only."""
        return NodeSample(
            url=self.base_url, reachable=True,
            cids=frozenset(self.store.cids()),
            encrypted_cids=frozenset(self.encrypted_cids()),
            retracted_cids=frozenset(self.retract_cids()),
            revocations=frozenset(
                (st.rid, st.author, st.kind, st.seq)
                for st in self._all_revocation_statements()),
            tip_profiles=frozenset(
                (profile.tid, profile.author,
                 profile.updated_at)
                for profile in self._all_tip_profiles()))

    def _collect_network_status(self, deadline: float) -> NetworkStatus:
        """One peer poll, every request capped by ``deadline``."""
        def fetch_listing(peer_url: str):
            scheme = urlparse(peer_url).scheme.lower()
            if scheme == "ws":
                peer_url = "http://" + peer_url[len("ws://"):]
            elif scheme == "wss":
                peer_url = "https://" + peer_url[len("wss://"):]
            elif scheme not in ("http", "https"):
                raise ValueError(f"unsupported peer scheme: {scheme}")
            base = peer_url.rstrip("/")
            with self._open(f"{base}/posts", timeout=5,
                            deadline=deadline) as resp:
                listing = _json_object(
                    _read_limited(resp, MAX_LISTING_BYTES)
                    .decode("utf-8"))
            if listing is None:
                raise ValueError("peer listing is not a JSON object")
            # Never trust encrypted_cids / retracted_cids /
            # revocation_statements / tip_profiles keys
            # smuggled into the posts listing itself.
            listing = {key: value for key, value in listing.items()
                       if key not in ("encrypted_cids",
                                      "retracted_cids",
                                      "revocation_statements",
                                      "tip_profiles")}
            # Best-effort second listing: envelope CIDs only.
            # Any failure (older peer without the route, bad
            # JSON, timeout) leaves encrypted coverage unknown
            # for this node; it stays reachable for posts.
            try:
                with self._open(f"{base}/encrypted",
                                timeout=5, deadline=deadline) as resp:
                    encrypted = _json_object(
                        _read_limited(resp, MAX_LISTING_BYTES)
                        .decode("utf-8"))
                if encrypted is not None and isinstance(
                        encrypted.get("cids"), list):
                    listing = {**listing,
                               "encrypted_cids": encrypted["cids"]}
            except Exception:
                pass
            # Best-effort third listing: retracted post/envelope CIDs
            # this node claims a tombstone for. Any failure
            # leaves retract coverage unknown for this node;
            # it stays reachable for posts.
            try:
                with self._open(f"{base}/retracts",
                                timeout=5, deadline=deadline) as resp:
                    retracts = _json_object(
                        _read_limited(resp, MAX_LISTING_BYTES)
                        .decode("utf-8"))
                if retracts is not None and isinstance(
                        retracts.get("cids"), list):
                    listing = {**listing,
                               "retracted_cids": retracts["cids"]}
            except Exception:
                pass
            # Best-effort fourth listing: revocation statement
            # summaries (author, kind, seq, rid) this node
            # claims to hold. An older peer's listing names
            # authors but has no "statements" summaries; that
            # is unknown coverage, never zero, exactly like a
            # failed fetch. The node stays reachable for posts
            # either way.
            try:
                with self._open(f"{base}/revocations",
                                timeout=5, deadline=deadline) as resp:
                    revocations = _json_object(
                        _read_limited(resp, MAX_LISTING_BYTES)
                        .decode("utf-8"))
                if revocations is not None and isinstance(
                        revocations.get("statements"), list):
                    listing = {
                        **listing,
                        "revocation_statements":
                            revocations["statements"]}
            except Exception:
                pass
            # Best-effort fifth listing: tip profile summaries
            # (author, updated_at, tid) this node claims to
            # hold. An older peer's listing names authors but
            # has no "profiles" summaries; that is unknown
            # coverage, never zero, exactly like a failed
            # fetch. The node stays reachable for posts either
            # way.
            try:
                with self._open(f"{base}/tips",
                                timeout=5, deadline=deadline) as resp:
                    tips = _json_object(
                        _read_limited(resp, MAX_LISTING_BYTES)
                        .decode("utf-8"))
                if tips is not None and isinstance(
                        tips.get("profiles"), list):
                    listing = {**listing,
                               "tip_profiles": tips["profiles"]}
            except Exception:
                pass
            return listing

        with self._state_lock:
            peers = list(self.peers)
        return collect_status(peers, fetch_listing,
                              local=self._local_status_sample(),
                              deadline=deadline)

    def gossip(self) -> dict[str, int]:
        """One sync round with every known peer. Returns {peer: new_posts}.

        One deadline for the whole round: per-peer bounds alone let
        a hundred slow peers hold an unauthenticated ``POST /sync``
        for hours. Peers past the deadline sync nothing this round;
        the next round reaches them.
        """
        with self._state_lock:
            peers = list(self.peers)
        deadline = time.monotonic() + GOSSIP_DEADLINE_SECONDS
        return {peer: self.sync_with_peer(
                    peer, deadline=min(
                        deadline,
                        time.monotonic()
                        + SYNC_PEER_DEADLINE_SECONDS))
                for peer in peers}

    # -- WebSocket gossip (server side) -------------------------------------
    def _handle_gossip_ws(self, ws: WebSocketConnection) -> None:
        """Run one server-side WebSocket gossip session (``GET /gossip``).

        The peer sends ``hello`` with its CIDs (and, in current
        versions, revocation, tip-profile, encrypted-envelope and
        retract summaries); this node replies with its own
        have-list, what the peer lacks of each kind it advertised
        summaries for, and ``done``; then it reads what the peer
        sends (each item verified at the store door) until the
        peer says ``bye`` or closes. When the peer sends
        ``subscribe`` instead, the session stays open and every
        post, statement, profile, envelope and tombstone stored
        here afterwards is pushed to it live. A
        peer that sends nothing for 30 seconds without subscribing
        is dropped — the thread is not held forever by a quiet
        socket.
        """
        subscriber: queue.Queue | None = None
        idle_since = time.monotonic()
        # Valid posts accepted from this peer (new, already held,
        # silently refused, or over the local quota). Counting only
        # *new* ones would let a peer probe the denylist (or the
        # quota) by sending one post and reading the ack (F5);
        # invalid posts are not counted.
        accepted_from_peer = 0
        received_posts = 0
        received_revocations = 0
        received_tips = 0
        received_encrypted = 0
        received_retracts = 0
        received_messages = 0
        try:
            raw = ws.recv_text(timeout=30)
            if raw is None:
                return
            hello = _json_object(raw)
            if (hello is None or hello.get("type") != "hello"
                    or not isinstance(hello.get("cids"), list)):
                ws.close(1002)
                return
            peer_cids = set(_validated_unique(
                _str_list(hello["cids"]), is_valid_cid,
                MAX_LISTING_BYTES // 64))
            # None when the peer advertised no summaries for a kind
            # (older version): it is sent none of that kind,
            # exactly as before.
            peer_revocations = (
                _parse_revocation_summaries(hello["revocations"])
                if isinstance(hello.get("revocations"), list) else None)
            peer_tips = (
                _parse_tip_summaries(hello["tips"])
                if isinstance(hello.get("tips"), list) else None)
            peer_encrypted = (
                _parse_encrypted_summaries(hello["encrypted"])
                if isinstance(hello.get("encrypted"), list) else None)
            peer_retracts = (
                _parse_retract_summaries(hello["retracts"])
                if isinstance(hello.get("retracts"), list) else None)
            ws.send_text(json.dumps({
                "type": "have",
                "cids": sorted(self.store.cids()),
                "revocations": _revocation_summaries(
                    self._all_revocation_statements()),
                "tips": _tip_summaries(self._all_tip_profiles()),
                "encrypted": self._encrypted_summaries(),
                "retracts": self._retract_summaries(),
            }))
            sent = 0
            for cid in sorted(self.store.cids()):
                if sent >= MAX_WS_POSTS_PER_SESSION:
                    break
                if cid not in peer_cids:
                    post = self.store.get(cid)
                    if post is not None:
                        ws.send_text(json.dumps({
                            "type": "post", "post": post.to_dict()}))
                        sent += 1
            if peer_revocations is not None:
                for statement in self._revocations_peer_lacks(
                        peer_revocations):
                    ws.send_text(json.dumps({
                        "type": "revocation",
                        "statement": statement.to_dict()}))
            if peer_tips is not None:
                for profile in self._tips_peer_lacks(peer_tips):
                    # Re-checked at send time: a deletion landing
                    # after selection still wins.
                    if not self.store.is_denied(profile.tid):
                        ws.send_text(json.dumps({
                            "type": "tip_profile",
                            "profile": profile.to_dict()}))
            if peer_encrypted is not None:
                for envelope in self._encrypted_peer_lacks(
                        peer_encrypted):
                    payload = _encrypted_ws_payload(envelope)
                    if payload is not None \
                            and not self.store.refuses(envelope.cid):
                        ws.send_text(payload)
            if peer_retracts is not None:
                for statement in self._retracts_peer_lacks(
                        peer_retracts):
                    ws.send_text(json.dumps({
                        "type": "retract",
                        "statement": statement.to_dict()}))
            ws.send_text(json.dumps({"type": "done"}))
            while True:
                try:
                    raw = ws.recv_text(timeout=5)
                except TimeoutError:
                    raw = _WS_TIMEOUT
                if raw is None:
                    break  # peer closed the connection
                if raw is not _WS_TIMEOUT:
                    received_messages += 1
                    if received_messages > 10_000:
                        break  # one session, bounded work (F1)
                    idle_since = time.monotonic()
                    message = _json_object(raw)
                    if message is None:
                        continue
                    kind = message.get("type")
                    if kind == "bye":
                        # Acknowledge first, so the peer knows its
                        # posts landed before it closes: without the
                        # ack, "sync returned" would not mean "the
                        # peer stored what I sent".
                        ws.send_text(json.dumps({
                            "type": "stored",
                            "new": accepted_from_peer,
                        }))
                        break
                    if kind == "post":
                        received_posts += 1
                        if received_posts > MAX_WS_POSTS_PER_SESSION:
                            break
                        try:
                            post = Post.from_dict(message["post"])
                        except (KeyError, TypeError, ValueError):
                            continue
                        # Verified at the store door; a newly stored
                        # post is also pushed to live subscribers.
                        if self.publish_status(post) != "invalid":
                            accepted_from_peer += 1
                    elif kind == "revocation":
                        received_revocations += 1
                        if received_revocations > \
                                MAX_WS_REVOCATIONS_PER_SESSION:
                            break
                        try:
                            statement = RevocationStatement.from_dict(
                                message["statement"])
                        except (KeyError, TypeError, ValueError):
                            continue
                        # Verified at the door; not counted in the
                        # "stored" ack, which counts posts. A newly
                        # stored statement is pushed to subscribers.
                        self.publish_revocation(statement)
                    elif kind == "tip_profile":
                        received_tips += 1
                        if received_tips > MAX_WS_TIPS_PER_SESSION:
                            break
                        try:
                            profile = TipProfile.from_dict(
                                message["profile"])
                        except (KeyError, TypeError, ValueError):
                            continue
                        # Verified at the door (newer-wins, denylist
                        # as over HTTP); not counted in the "stored"
                        # ack, which counts posts. A newly stored
                        # profile is pushed to subscribers.
                        self.publish_tips(profile)
                    elif kind == "encrypted_post":
                        received_encrypted += 1
                        if received_encrypted > \
                                MAX_WS_ENCRYPTED_PER_SESSION:
                            break
                        try:
                            envelope = EncryptedPost.from_dict(
                                message["envelope"])
                        except (KeyError, TypeError, ValueError):
                            continue
                        # Same admission door as HTTP: verification,
                        # the denylist and the shared per-author
                        # quota, so WebSocket ingress is no quota
                        # bypass. Not counted in the "stored" ack,
                        # which counts posts; a newly stored
                        # envelope is pushed to subscribers.
                        self.publish_encrypted(envelope)
                    elif kind == "retract":
                        received_retracts += 1
                        if received_retracts > \
                                MAX_WS_RETRACTS_PER_SESSION:
                            break
                        try:
                            statement = RetractStatement.from_dict(
                                message["statement"])
                        except (KeyError, TypeError, ValueError):
                            continue
                        # Verified at the door, as over HTTP; not
                        # counted in the "stored" ack, which counts
                        # posts. A newly stored tombstone is pushed
                        # to subscribers.
                        self.publish_retract(statement)
                    elif kind == "subscribe":
                        if subscriber is None:
                            subscriber = self._subscribe_ws()
                    # Unknown message types are ignored, as in the
                    # client exchange: gossip must not break over a
                    # field this version does not understand.
                if subscriber is not None:
                    dropped = False
                    while True:
                        try:
                            payload = subscriber.get_nowait()
                        except queue.Empty:
                            break
                        if payload is None:
                            dropped = True  # queue overflowed (F3)
                            break
                        ws.send_text(payload)
                    if dropped:
                        break
                    if time.monotonic() - idle_since > 30:
                        ws.send_ping()
                        idle_since = time.monotonic()
                elif raw is _WS_TIMEOUT and \
                        time.monotonic() - idle_since > 30:
                    break  # quiet peer, not subscribed: let go
        except (WebSocketError, OSError, ValueError, json.JSONDecodeError):
            pass  # a broken peer ends the session, nothing more
        finally:
            if subscriber is not None:
                self._unsubscribe_ws(subscriber)
            ws.close()

    # -- HTTP serving ---------------------------------------------------------
    def serve(self, host: str = "127.0.0.1") -> None:
        """Serve the HTTP(S) API in a background thread (non-blocking).

        Serves HTTPS when the node was constructed with ``tls_cert`` /
        ``tls_key``; plain HTTP otherwise. Binding a non-loopback
        address without TLS serves readable traffic to the public
        internet, so that combination prints a loud warning — use a
        reverse proxy (see ``docs/TLS.md``) or built-in TLS instead.
        The node still starts: the operator may have their own TLS in
        front and this library does not pretend to know their network.
        """
        if not is_loopback_host(host) and not self.tls_enabled:
            print(f"WARNING: serving plain HTTP on {host}:{self.port} — "
                  "anyone on the path can watch readers. Put TLS in "
                  "front (reverse proxy) or pass --tls-cert/--tls-key; "
                  "see docs/TLS.md.", file=sys.stderr)
        node = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            # A client that declares a huge body and then drips (or
            # never sends) holds its thread for at most this long.
            timeout = HTTP_TIMEOUT_SECONDS

            def log_message(self, *args):  # no access logs, by design
                pass

            def send_error(self, *args, **kwargs):
                # 501 for an unknown method, a bad request line: the
                # body (if any) was never read, so this connection
                # must not be parsed further (request smuggling).
                self.close_connection = True
                super().send_error(*args, **kwargs)

            def _refuse(self, payload: dict, status: int) -> None:
                """A refusal issued before the body was read.

                The connection always closes: unread body bytes left
                on a kept-alive connection are parsed as the next
                request, which is exactly how a cross-origin page
                forged local requests in the 2026-12-17 review.
                """
                self.close_connection = True
                self._send_json(payload, status=status)

            def _guard(self, *, body_allowed: bool) -> bool:
                """Embedded-mode secret + one plain framing, or refuse.

                With an internal token (the desktop app's node) the
                request must carry it and name this loopback socket
                in Host; without one this is a public volunteer node
                and only the framing rules apply. A body on a method
                that reads none, chunked encoding, or a duplicated /
                broken Content-Length is refused with the connection
                closed — there is no safe request boundary to resume
                from.
                """
                if node.internal_token is not None:
                    given = self.headers.get(INTERNAL_TOKEN_HEADER) or ""
                    host = (self.headers.get("Host") or "").strip().lower()
                    try:
                        parsed = urlparse(f"//{host}")
                        name, port = parsed.hostname, parsed.port
                    except ValueError:
                        name, port = None, None
                    if not (secrets.compare_digest(
                                given, node.internal_token)
                            and canonical_peer_host(name or "")
                            in ("127.0.0.1", "localhost", "::1")
                            and port == self.server.server_address[1]):
                        self._refuse({"error": "forbidden"}, 403)
                        return False
                length = declared_body_length(self.headers)
                if length is None or (length and not body_allowed):
                    self._refuse({"error": "invalid request framing"},
                                 400)
                    return False
                self._declared_length = length
                return True

            def _send_cors_headers(self) -> None:
                # The reader is a static page that may be served from
                # any origin, so the public API answers CORS for every
                # origin. That is safe here precisely because the API
                # is unauthenticated and stateless: no cookies, no
                # credentials, nothing a cross-origin page could ride
                # on — a publish still needs a valid signature, and
                # everything readable is public by design. Never add
                # Access-Control-Allow-Credentials: there is no
                # credential to allow, and sending it would invite
                # browsers to attach some future one. The embedded
                # desktop node is the opposite case — private, with
                # a secret — and gets no CORS grant at all.
                if node.internal_token is None:
                    self.send_header("Access-Control-Allow-Origin", "*")

            def do_OPTIONS(self):  # noqa: N802 - http.server naming
                # CORS preflight: a browser reader publishing with
                # Content-Type: application/json asks permission first.
                # Answer for any path — the real request still gets
                # its own 404/400 if the endpoint or body is wrong.
                if not self._guard(body_allowed=False):
                    return
                if node.internal_token is not None:
                    self._refuse({"error": "forbidden"}, 403)
                    return
                try:
                    self.send_response(204)
                    self._send_cors_headers()
                    self.send_header(
                        "Access-Control-Allow-Methods",
                        "GET, POST, OPTIONS")
                    self.send_header(
                        "Access-Control-Allow-Headers", "Content-Type")
                    self.send_header("Access-Control-Max-Age", "86400")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                except (BrokenPipeError, ConnectionResetError):
                    self.close_connection = True

            def _send_bytes(self, data: bytes, content_type: str,
                            status: int = 200) -> None:
                try:
                    self.send_response(status)
                    self._send_cors_headers()
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(len(data)))
                    if self.close_connection:
                        self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    # The reader left mid-response; that is not an
                    # error worth a traceback (or their address).
                    self.close_connection = True

            def _send_json(self, payload: dict | list, status: int = 200) -> None:
                self._send_bytes(json.dumps(payload).encode("utf-8"),
                                 "application/json", status)

            def _send_text(self, body: str, content_type: str,
                           status: int = 200) -> None:
                self._send_bytes(body.encode("utf-8"), content_type, status)

            def _serve_publication_page(self, author: str) -> None:
                """GET /author/<hex>: the author's stable HTML page.

                A malformed key, or a key with no posts and no
                encrypted envelopes on this node, is a 404 — there is
                no publication here to show.
                """
                author = normalize_author_hex(author) or ""
                if not is_author_hex(author):
                    self._send_json({"error": "not found"}, status=404)
                    return
                posts = node.store.by_author(author)
                encrypted = node.encrypted_by_author(author)
                status = node.revocation_status(author)
                if not posts and not encrypted \
                        and status.state == "active":
                    self._send_json({"error": "not found"}, status=404)
                    return
                self._send_text(
                    render_publication_page(
                        author, posts, node.base_url,
                        tips=node.get_tips(author), encrypted=encrypted,
                        revocation=(status.to_dict()
                                    if status.state != "active"
                                    else None),
                        first_seen=node.store.first_seen_map()),
                    "text/html; charset=utf-8")

            def _serve_tips(self, author: str) -> None:
                """GET /author/<hex>/tips: the author's signed tip profile.

                A malformed key, or a key with no profile on this node,
                is a 404 — there are no tip addresses here to show.
                """
                author = normalize_author_hex(author) or ""
                if not is_author_hex(author):
                    self._send_json({"error": "not found"}, status=404)
                    return
                profile = node.get_tips(author)
                if profile is None:
                    self._send_json({"error": "not found"}, status=404)
                    return
                self._send_json(profile.to_dict())

            def _serve_revocation(self, author: str) -> None:
                """GET /author/<hex>/revocation: key status + statements.

                A malformed key, or a key with no statement on this
                node, is a 404 — this node knows no revocation for
                it (which is not proof none exists elsewhere).
                """
                author = normalize_author_hex(author) or ""
                if not is_author_hex(author):
                    self._send_json({"error": "not found"}, status=404)
                    return
                statements = node.get_revocation_statements(author)
                if not statements:
                    self._send_json({"error": "not found"}, status=404)
                    return
                self._send_json({
                    "author": author,
                    "status": node.revocation_status(author).to_dict(),
                    "statements": [st.to_dict() for st in statements],
                })

            def _serve_feed(self, author: str, kind: str) -> None:
                """GET /author/<hex>/feed.xml (RSS) or /atom.xml (Atom).

                A malformed key is a 404; a well-formed key with no
                posts yet still gets a valid, empty feed — a reader
                can subscribe before the first post exists.
                """
                author = normalize_author_hex(author) or ""
                if not is_author_hex(author):
                    self._send_json({"error": "not found"}, status=404)
                    return
                posts = node.store.by_author(author)
                encrypted = node.encrypted_by_author(author)
                if kind == "rss":
                    self._send_text(
                        render_rss(author, posts, node.base_url,
                                   encrypted=encrypted,
                                   first_seen=node.store
                                   .first_seen_map()),
                        "application/rss+xml; charset=utf-8")
                else:
                    self._send_text(
                        render_atom(author, posts, node.base_url,
                                    encrypted=encrypted,
                                    first_seen=node.store
                                    .first_seen_map()),
                        "application/atom+xml; charset=utf-8")

            def do_GET(self):  # noqa: N802 - http.server naming
                # Publication pages and feeds (v0.3, see
                # docs/PUBLICATIONS.md): /author/<hex>, /page/<cid>,
                # /author/<hex>/feed.xml (RSS) and /atom.xml (Atom).
                # Query strings are ignored — the path is the address.
                if not self._guard(body_allowed=False):
                    return
                path = urlparse(self.path).path
                if path.startswith("/author/"):
                    rest = path[len("/author/"):]
                    if rest.endswith("/feed.xml"):
                        author = rest[: -len("/feed.xml")]
                        self._serve_feed(author, "rss")
                        return
                    if rest.endswith("/atom.xml"):
                        author = rest[: -len("/atom.xml")]
                        self._serve_feed(author, "atom")
                        return
                    if rest.endswith("/tips"):
                        author = rest[: -len("/tips")]
                        self._serve_tips(author)
                        return
                    if rest.endswith("/revocation"):
                        author = rest[: -len("/revocation")]
                        self._serve_revocation(author)
                        return
                    if "/" not in rest:
                        self._serve_publication_page(rest)
                        return
                    self._send_json({"error": "unknown endpoint"}, status=404)
                    return
                if path.startswith("/page/"):
                    cid = path[len("/page/"):]
                    if cid.startswith("cs1-enc-"):
                        # An encrypted post's page is a locked notice,
                        # never the ciphertext (see
                        # docs/ENCRYPTED_POSTS.md): the key unlocks it
                        # in the reader, not on this page.
                        envelope = node.get_encrypted(cid)
                        if envelope is None:
                            self._send_json({"error": "not found"}, status=404)
                        else:
                            self._send_text(
                                render_encrypted_post_page(envelope,
                                                           node.base_url),
                                "text/html; charset=utf-8")
                        return
                    post = node.store.get(cid)
                    if post is None:
                        self._send_json({"error": "not found"}, status=404)
                    else:
                        self._send_text(
                            render_post_page(post, node.base_url),
                            "text/html; charset=utf-8")
                    return
                if path == "/posts":
                    self._send_json({"cids": sorted(node.store.cids())})
                elif path == "/encrypted":
                    self._send_json({"cids": node.encrypted_cids()})
                elif path.startswith("/encrypted/"):
                    cid = path[len("/encrypted/"):]
                    envelope = node.get_encrypted(cid)
                    if envelope is None:
                        self._send_json({"error": "not found"}, status=404)
                    else:
                        self._send_json(envelope.to_dict())
                elif path == "/tips":
                    # "authors" is the original listing HTTP gossip
                    # syncs from; "profiles" adds the same public
                    # per-profile summaries WebSocket gossip
                    # exchanges (author, updated_at, tid — never a
                    # payment address, label, or signature) so the
                    # status page can count copies per profile.
                    # Locally denied profiles are excluded from the
                    # summaries exactly as in gossip (no deletion
                    # oracle).
                    self._send_json({
                        "authors": node.tip_authors(),
                        "profiles": _tip_summaries(
                            node._all_tip_profiles()),
                    })
                elif path == "/revocations":
                    # "authors" is the original listing HTTP gossip
                    # syncs from; "statements" adds the same public
                    # per-statement summaries WebSocket gossip
                    # exchanges (author, kind, seq, rid — never a
                    # successor, commitment, or signature) so the
                    # status page can count copies per statement.
                    self._send_json({
                        "authors": node.revocation_authors(),
                        "statements": _revocation_summaries(
                            node._all_revocation_statements()),
                    })
                elif path == "/retracts":
                    self._send_json({"cids": node.retract_cids()})
                elif path.startswith("/retract/"):
                    statement = node.get_retract(path[len("/retract/"):])
                    if statement is None:
                        self._send_json({"error": "unknown retract"},
                                        status=404)
                    else:
                        self._send_json(statement.to_dict())
                elif path == "/gossip":
                    # WebSocket gossip: GET /gossip with an Upgrade
                    # header becomes a bidirectional gossip session.
                    # A plain GET (no upgrade) gets 426, not a silent
                    # HTTP fallback — the client asked for the wrong
                    # thing, and guessing would hide the mistake.
                    if not is_websocket_request(self):
                        self._send_json(
                            {"error": "websocket upgrade required"},
                            status=426)
                        return
                    ws = server_accept(self)
                    if ws is None:
                        self._send_json(
                            {"error": "invalid websocket upgrade"},
                            status=400)
                        return
                    node._handle_gossip_ws(ws)
                    # The socket was hijacked for the WebSocket session
                    # and is closed now; do not let the HTTP loop try
                    # to parse another request on it.
                    self.close_connection = True
                elif path.startswith("/post/"):
                    cid = path[len("/post/"):]
                    post = node.store.get(cid)
                    if post is None:
                        self._send_json({"error": "not found"}, status=404)
                    else:
                        self._send_json(post.to_dict())
                elif path == "/status":
                    self._send_text(
                        render_status_page(node.network_status()),
                        "text/html; charset=utf-8")
                elif path == "/status.json":
                    self._send_json(node.network_status().to_dict())
                elif path == "/info":
                    info = {
                        "node": node.name,
                        "posts": node.post_count(),
                        "disk_bytes": node.disk_usage_bytes(),
                        "peers": list(node.peers),
                        "tls": node.tls_enabled,
                        "tor": node.tor_enabled,
                        "websocket": True,
                        "publications": True,
                        "tips": True,
                        "revocations": True,
                        "encrypted_posts": True,
                        "status_page": True,
                        "version": f"cypherstack/{__version__}",
                    }
                    if node.onion_address is not None:
                        info["onion_address"] = node.onion_address
                        info["onion_url"] = node.onion_url
                    if node.prune_policy is not None:
                        info["prune_policy"] = node.prune_policy.to_dict()
                    # Local anti-spam honesty: the policy numbers and
                    # an aggregate refusal count, never which authors
                    # were refused (see docs/ANTI_SPAM.md).
                    info["admission_policy"] = \
                        node.admission_policy.to_dict()
                    info["quota_refused"] = node.quota_refused
                    # Local-deletion honesty, counts only: readers can
                    # tell this node deletes/prunes, but *which* CIDs
                    # were deleted is the operator's business and is
                    # never advertised.
                    denied = node.store.denied_ids()
                    info["denied_posts"] = len(node.store.denied_cids())
                    info["denied_encrypted"] = sum(
                        1 for c in denied if c.startswith("cs1-enc-"))
                    info["denied_tips"] = sum(
                        1 for c in denied if c.startswith("cs1-tip-"))
                    info["pruned_posts"] = len(
                        node.store.pruned_post_cids())
                    info["pruned_encrypted"] = len(
                        node.store.pruned_encrypted_cids())
                    # Reliable-time honesty: which clock orders and
                    # prunes here, plus how many posts carry a
                    # receipt record — never the per-post times
                    # (see docs/RELIABLE_TIME.md).
                    info["timekeeping"] = {
                        "policy": TIMEKEEPING_POLICY,
                        "tracked_posts":
                            node.store.first_seen_count(),
                    }
                    self._send_json(info)
                else:
                    self._send_json({"error": "unknown endpoint"}, status=404)

            def _read_body(self, max_bytes: int) -> bytes | None:
                """Request body, or None (error already sent, closed).

                The declared length is capped *before* reading (F1):
                a 1 GB Content-Length is refused with 413 without
                buffering or waiting for the body — and the
                connection closes, so the unread bytes can never be
                parsed as the next request. Framing itself was
                already settled by _guard.
                """
                length = self._declared_length
                if length > max_bytes:
                    self._refuse({"error": "body too large"}, 413)
                    return None
                return self.rfile.read(length) if length else b""

            def _ingress_gate(self) -> bool:
                """Rate-limit direct ingress; False means 429 was sent."""
                if node._allow_ingress():
                    return True
                self._refuse({"error": "rate limited"}, 429)
                return False

            def do_POST(self):  # noqa: N802 - http.server naming
                if not self._guard(body_allowed=True):
                    return
                path = urlparse(self.path).path
                if path == "/post":
                    if not self._ingress_gate():
                        return
                    body = self._read_body(MAX_POST_JSON_BYTES)
                    if body is None:
                        return
                    try:
                        post = Post.from_json(body.decode("utf-8"))
                    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
                        self._send_json({"error": "invalid post"}, status=400)
                        return
                    # A valid post this node refuses (deleted/pruned
                    # here, or over the local anti-spam quota) gets
                    # exactly the stored response (F5): answering 400
                    # only for refused posts let anyone holding the
                    # post enumerate, node by node, who deleted what
                    # (or whose quota is full). "stored" here means
                    # accepted at the door; local policy may silently
                    # drop it.
                    if node.publish_status(post) == "invalid":
                        self._send_json({"error": "verification failed"},
                                        status=400)
                    else:
                        self._send_json({"stored": True, "cid": post.cid})
                elif path == "/tips":
                    if not self._ingress_gate():
                        return
                    body = self._read_body(MAX_TIPS_JSON_BYTES)
                    if body is None:
                        return
                    try:
                        profile = TipProfile.from_json(body.decode("utf-8"))
                    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
                        self._send_json({"error": "invalid tip profile"},
                                        status=400)
                        return
                    # A valid profile this node refuses (operator
                    # deleted this TID here) or does not need (a
                    # profile at least as new is stored) gets exactly
                    # the stored response, like a refused post (F5):
                    # answering 400 only for refused profiles would
                    # let anyone holding one enumerate who deleted it.
                    if node.publish_tips_status(profile) == "invalid":
                        self._send_json({"error": "verification failed"},
                                        status=400)
                    else:
                        self._send_json({"stored": True, "tid": profile.tid})
                elif path == "/revocation":
                    if not self._ingress_gate():
                        return
                    body = self._read_body(MAX_REVOCATION_JSON_BYTES)
                    if body is None:
                        return
                    try:
                        statement = RevocationStatement.from_json(
                            body.decode("utf-8"))
                    except (ValueError, KeyError, TypeError,
                            json.JSONDecodeError):
                        self._send_json(
                            {"error": "invalid revocation statement"},
                            status=400)
                        return
                    if node.publish_revocation(statement):
                        self._send_json({
                            "stored": True, "rid": statement.rid,
                            "status": node.revocation_status(
                                statement.author).to_dict()})
                    else:
                        self._send_json({"error": "verification failed"},
                                        status=400)
                elif path == "/retract":
                    if not self._ingress_gate():
                        return
                    body = self._read_body(MAX_RETRACT_JSON_BYTES)
                    if body is None:
                        return
                    try:
                        statement = RetractStatement.from_json(
                            body.decode("utf-8"))
                    except (ValueError, KeyError, TypeError,
                            json.JSONDecodeError):
                        self._send_json(
                            {"error": "invalid retract statement"},
                            status=400)
                        return
                    if node.publish_retract(statement):
                        self._send_json({"stored": True,
                                         "rid": statement.rid,
                                         "cid": statement.cid})
                    else:
                        self._send_json({"error": "verification failed"},
                                        status=400)
                elif path == "/encrypted-post":
                    if not self._ingress_gate():
                        return
                    body = self._read_body(MAX_ENVELOPE_JSON_BYTES)
                    if body is None:
                        return
                    try:
                        envelope = EncryptedPost.from_json(
                            body.decode("utf-8"))
                    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
                        self._send_json({"error": "invalid encrypted post"},
                                        status=400)
                        return
                    # Over-quota, deleted, and pruned envelopes get
                    # exactly the stored response, like plain posts
                    # (no quota/deletion/pruning oracle); only a
                    # verification failure is a 400.
                    if node.publish_encrypted_status(envelope) \
                            == "invalid":
                        self._send_json({"error": "verification failed"},
                                        status=400)
                    else:
                        self._send_json({"stored": True,
                                         "cid": envelope.cid})
                elif path == "/sync":
                    # Unauthenticated by design (anyone may ask a node
                    # to gossip), but single-flight with a cooldown:
                    # it cannot be used to make the node dial its
                    # whole peer list in a tight loop (F1). The body
                    # is consumed first (bounded): left unread, it
                    # would be parsed as the next request.
                    if self._read_body(MAX_SYNC_TRIGGER_BYTES) is None:
                        return
                    with node._sync_trigger_lock:
                        now = time.monotonic()
                        if (node._last_sync_trigger is not None
                                and now - node._last_sync_trigger <
                                node.sync_cooldown_seconds):
                            self._send_json(
                                {"error": "sync rate limited"}, status=429)
                            return
                        node._last_sync_trigger = now
                    results = node.gossip()
                    self._send_json({"synced": results})
                else:
                    self._refuse({"error": "unknown endpoint"}, 404)

        self._bind_host = host
        self._server = _BoundedThreadingHTTPServer((host, self.port), Handler)
        if self.tls_enabled:
            context = load_server_context(self.tls_cert, self.tls_key)
            self._server.socket = context.wrap_socket(
                self._server.socket, server_side=True)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    # -- local push (used by the demo and tests, no HTTP needed) -------------
    def push_to(self, other: "VolunteerNode") -> int:
        """Copy every post, tip profile, revocation statement,
        encrypted envelope, and retract tombstone we hold into
        another node object. Returns new items copied."""
        new = 0
        for post in self.store.all():
            if not other.store.has(post.cid) and other.publish(post):
                new += 1
        for profile in self._tips.values():
            other.publish_tips(profile)
        for author in self.revocation_authors():
            for statement in self.get_revocation_statements(author):
                other.publish_revocation(statement)
        for post in self._encrypted.values():
            if other.get_encrypted(post.cid) is None \
                    and other.publish_encrypted(post):
                new += 1
        for cid in self.retract_cids():
            statement = self.get_retract(cid)
            if statement is not None:
                other.publish_retract(statement)
        return new


def _remote_request(node_url: str, path: str, *,
                    timeout: int = 10,
                    cafile: str | Path | None = None,
                    tor_proxy: str | None = None,
                    data: bytes | None = None,
                    max_bytes: int = MAX_LISTING_BYTES,
                    deadline: float | None = None,
                    ) -> tuple[int, bytes] | None:
    """One request to a remote node; ``(status, body)`` or None.

    The transport rules every publish helper shares: an
    ``https://`` node's certificate is verified (system trust
    store, or ``cafile`` for a self-signed peer), and a ``.onion``
    node needs ``tor_proxy`` or the request fails closed — a
    .onion name is never resolved on the clearnet, a redirect is
    an answer and never an instruction to dial somewhere else, the
    environment proxy gets no vote, and ``timeout`` bounds the
    whole request (transport.py). None means no
    usable answer (unreachable, untrusted certificate, missing Tor
    proxy); an HTTP error status is returned, not raised, with at
    most ``max_bytes`` of body read.
    """
    url = f"{node_url.rstrip('/')}{path}"
    headers = {"Content-Type": "application/json"} if data else {}
    method = "POST" if data is not None else "GET"
    try:
        proxy = parse_proxy(tor_proxy) if tor_proxy else None
        with open_peer(url, data=data, headers=headers, method=method,
                       timeout=timeout, cafile=cafile, tor_proxy=proxy,
                       deadline=deadline) as resp:
            return resp.status, resp.read(max_bytes)
    except URLError as error:
        # An HTTP error status is an answer (e.g. the 400 a forged
        # document earns); anything else means no node answered.
        status = getattr(error, "code", None)
        if isinstance(status, int):
            try:
                return status, error.read(max_bytes)
            except (OSError, ValueError):
                return status, b""
        return None
    except (OSError, ValueError):
        return None


def _publish_confirmed(node_url: str, post_path: str, payload: bytes,
                       read_back_path: str, max_bytes: int,
                       matches, *, timeout: float,
                       cafile: str | Path | None,
                       tor_proxy: str | None,
                       deadline: float | None = None) -> bool:
    """POST a document, then confirm by reading it back.

    The POST answer cannot be trusted in either direction, for
    any kind. The post, envelope and tip-profile doors answer
    ``{"stored": true}`` even for a valid document local policy
    silently drops (anti-spam quota, operator denylist, pruning,
    or a tip profile at least as new already stored), so nobody
    can probe a node for what it deleted or whose quota is full;
    a retract door answers "present" for a CID whose one
    tombstone slot a stranger's pre-tombstone already occupies,
    without holding the author's tombstone. And the opposite
    failure is just as real: a POST whose answer was lost
    (timeout, connection drop after the node stored it) may
    still have landed, and an older or stricter node may answer
    non-200 while already holding the exact document — telling
    the author "not published" then is a false negative, for a
    tip-profile retraction a safety-relevant one. So the
    read-back runs whatever the POST answered, and it is the
    whole verdict for every kind — the same rule the frontend
    publish path follows (``frontend/src/lib/api.ts``). True
    only when the node serves a verified document ``matches``
    accepts: a forged, superseded or silently dropped document
    confirms nothing. Confirmation proves only that this node
    served it back then, never that it reached any other node
    or will keep serving it.
    """
    _remote_request(node_url, post_path, timeout=timeout,
                    cafile=cafile, tor_proxy=tor_proxy,
                    data=payload, deadline=deadline)
    back = _remote_request(node_url, read_back_path, timeout=timeout,
                           cafile=cafile, tor_proxy=tor_proxy,
                           max_bytes=max_bytes, deadline=deadline)
    return back is not None and back[0] == 200 and matches(back[1])


def publish_post(node_url: str, post: Post, timeout: int = 10,
                 cafile: str | Path | None = None,
                 tor_proxy: str | None = None,
                 deadline: float | None = None) -> bool:
    """Publish a post to a remote node over HTTP(S).

    Returns True only when the node afterwards serves the exact
    signed post (newly stored or already held, so retrying after
    a timeout does not error), confirmed by reading it back: the
    door answers ``{"stored": true}`` even for a valid post local
    policy silently drops (anti-spam quota, operator denylist,
    pruning), so the POST response alone must never be reported
    as "published". The read-back runs whatever the POST
    answered: a POST whose answer was lost may still have
    landed, and a node answering non-200 may already hold the
    exact post, so neither is reported as a refusal when the
    node serves the post back. False means the node does not
    serve the exact post — it refused it, dropped it silently,
    serves something else for the CID, or did not answer at
    all — try another node; nothing here proves the post
    reached any other node.

    For an ``https://`` node the certificate is verified (system
    trust store, or ``cafile`` for a self-signed peer); an
    untrusted node returns False rather than publishing over an
    unverified channel. For a ``.onion`` node, ``tor_proxy`` must
    be the Tor SOCKS5 address (``"127.0.0.1:9050"``); without it
    the publish fails closed — a .onion name is never resolved on
    the clearnet. The read-back follows the same transport rules.
    """
    def matches(body: bytes) -> bool:
        try:
            held = Post.from_json(body.decode("utf-8"))
        except (ValueError, KeyError, TypeError,
                json.JSONDecodeError):
            return False
        return (held.cid == post.cid
                and held.signature == post.signature
                and held.verify())

    return _publish_confirmed(
        node_url, "/post", post.to_json().encode("utf-8"),
        f"/post/{post.cid}", MAX_POST_JSON_BYTES, matches,
        timeout=timeout, cafile=cafile, tor_proxy=tor_proxy,
        deadline=deadline)


def publish_encrypted_post(node_url: str, post: EncryptedPost,
                           timeout: int = 10,
                           cafile: str | Path | None = None,
                           tor_proxy: str | None = None,
                           deadline: float | None = None) -> bool:
    """Publish an encrypted envelope to a remote node over HTTP(S).

    Same transport rules as :func:`publish_post`: ``https://``
    peers are certificate-verified (system trust store, or
    ``cafile`` for a self-signed peer), and a ``.onion`` node
    needs ``tor_proxy`` or the publish fails closed. The
    decryption key is never sent: only the signed envelope
    travels — the author shares the key through their own
    channel. Like :func:`publish_post`, True is claimed only
    after reading the exact signed envelope back, because
    envelopes share the anti-spam quota and the denylist and the
    door answers a silent drop exactly like a store. The
    read-back runs whatever the POST answered, so an envelope
    that landed before its answer was lost still confirms —
    the author is not told to republish the draft into a fresh
    envelope and key for one the node already serves.
    """
    def matches(body: bytes) -> bool:
        try:
            held = EncryptedPost.from_json(body.decode("utf-8"))
        except (ValueError, KeyError, TypeError,
                json.JSONDecodeError):
            return False
        return (held.cid == post.cid
                and held.signature == post.signature
                and held.verify())

    return _publish_confirmed(
        node_url, "/encrypted-post", post.to_json().encode("utf-8"),
        f"/encrypted/{post.cid}", MAX_ENVELOPE_JSON_BYTES, matches,
        timeout=timeout, cafile=cafile, tor_proxy=tor_proxy,
        deadline=deadline)


def publish_tips(node_url: str, profile: TipProfile, timeout: int = 10,
                 cafile: str | Path | None = None,
                 tor_proxy: str | None = None,
                 deadline: float | None = None) -> bool:
    """Publish a tip profile to a remote node over HTTP(S).

    Same transport rules as :func:`publish_post`: ``https://``
    peers are certificate-verified (system trust store, or
    ``cafile`` for a self-signed peer), and a ``.onion`` node
    needs ``tor_proxy`` or the publish fails closed. Like
    :func:`publish_post`, True is claimed only after reading the
    exact signed profile back from the author's tip route: the
    door answers a profile the operator deleted here, and one a
    profile at least as new already supersedes (including a
    replayed pre-retraction profile after the signed retraction),
    exactly like a stored one, so the POST response alone must
    never tell an author their addresses — or their retraction —
    are what the node now serves. The read-back runs whatever
    the POST answered, so a retraction that landed before its
    answer was lost still confirms instead of falsely reporting
    that the old (possibly compromised) addresses are still
    served; a profile the node has superseded — including by
    the signed retraction — still confirms nothing.
    """
    def matches(body: bytes) -> bool:
        try:
            held = TipProfile.from_json(body.decode("utf-8"))
        except (ValueError, KeyError, TypeError,
                json.JSONDecodeError):
            return False
        return (held.author == profile.author
                and held.tid == profile.tid
                and held.signature == profile.signature
                and held.verify())

    return _publish_confirmed(
        node_url, "/tips", profile.to_json().encode("utf-8"),
        f"/author/{profile.author}/tips", MAX_TIPS_JSON_BYTES,
        matches, timeout=timeout, cafile=cafile,
        tor_proxy=tor_proxy, deadline=deadline)


def publish_revocation_statement(node_url: str,
                                 statement: RevocationStatement,
                                 timeout: int = 10,
                                 cafile: str | Path | None = None,
                                 tor_proxy: str | None = None,
                                 deadline: float | None = None) -> bool:
    """Publish a revocation statement to a remote node over HTTP(S).

    Same transport rules as :func:`publish_post`: ``https://``
    peers are certificate-verified (system trust store, or
    ``cafile`` for a self-signed peer), and a ``.onion`` node
    needs ``tor_proxy`` or the publish fails closed — for the
    read-back too. Like :func:`publish_post`, True is claimed
    only after reading the exact signed statement back from the
    author's revocation route (same author, kind, RID and
    signature, verified): the door's answer alone cannot be
    trusted in either direction — a node answering 200 may not
    hold the statement, and an older node answers an exact
    replay 400 even though it holds and serves that very
    statement, which must not tell the author "no node accepted
    it" about a revoke that is live there. So the read-back runs
    whatever the POST answered, and it is the whole verdict: a
    forged statement, or a different statement at an equal or
    lower ``seq`` than the one held, confirms nothing and
    returns False, as does an unreachable node. Confirmation
    proves only that this node served the statement back then,
    never that it reached any other node or will keep serving it.
    """
    def matches(body: bytes) -> bool:
        try:
            data = loads_strict_json(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return False
        if not isinstance(data, dict) \
                or not isinstance(data.get("statements"), list):
            return False
        for entry in data["statements"]:
            try:
                held = RevocationStatement.from_dict(entry)
            except (ValueError, KeyError, TypeError):
                continue
            if held.author == statement.author \
                    and held.kind == statement.kind \
                    and held.rid == statement.rid \
                    and held.signature == statement.signature \
                    and held.verify():
                return True
        return False

    return _publish_confirmed(
        node_url, "/revocation",
        statement.to_json().encode("utf-8"),
        f"/author/{statement.author}/revocation",
        4 * MAX_REVOCATION_JSON_BYTES, matches,
        timeout=timeout, cafile=cafile, tor_proxy=tor_proxy,
        deadline=deadline)


def publish_retract_statement(node_url: str,
                              statement: RetractStatement,
                              timeout: int = 10,
                              cafile: str | Path | None = None,
                              tor_proxy: str | None = None,
                              deadline: float | None = None) -> bool:
    """Publish a retract tombstone to a remote node over HTTP(S).

    Same transport rules as :func:`publish_post`: ``https://``
    peers are certificate-verified (system trust store, or
    ``cafile`` for a self-signed peer), and a ``.onion`` node
    needs ``tor_proxy`` or the publish fails closed — a ``.onion``
    name is never resolved on the clearnet, for the read-back
    too. Like :func:`publish_post`, True is claimed only after
    reading a tombstone back from ``GET /retract/<cid>``: the
    door's 200 alone cannot be trusted, because a node holding a
    stranger's pre-tombstone for content it has never seen
    answers the author's own tombstone "present" (200) while
    still holding only the stranger's — which retracts nothing,
    and the post can still arrive and be served there. So the
    read-back runs whatever the POST answered (a lost answer may
    still have landed), and it is the whole verdict: True only
    when the submitted statement itself verifies and the node
    serves a verified tombstone for the same CID signed by the
    same author. Any author-signed tombstone for the CID
    confirms, not only the exact RID submitted: the reader signs
    a fresh statement on every attempt, and an earlier attempt
    that landed before its answer was lost has already retracted
    the content there. A forged submission, a stranger's
    tombstone served back, a lying node answering 200 while
    holding nothing, and an unreachable node all return False.
    Confirmation proves only that this node served an
    author-signed tombstone back then, never that the retract
    reached any other node. Copies already downloaded or
    archived elsewhere are not erased — the tombstone only stops
    nodes that accept it from serving the post or envelope
    again, and an older node rejects an envelope tombstone as
    invalid and keeps serving the envelope.
    """
    def matches(body: bytes) -> bool:
        if not statement.verify():
            return False
        try:
            held = RetractStatement.from_json(body.decode("utf-8"))
        except (ValueError, KeyError, TypeError,
                json.JSONDecodeError, UnicodeDecodeError):
            return False
        return (held.cid == statement.cid
                and held.author == statement.author
                and held.verify())

    return _publish_confirmed(
        node_url, "/retract",
        statement.to_json().encode("utf-8"),
        f"/retract/{statement.cid}", MAX_RETRACT_JSON_BYTES,
        matches, timeout=timeout, cafile=cafile,
        tor_proxy=tor_proxy, deadline=deadline)
