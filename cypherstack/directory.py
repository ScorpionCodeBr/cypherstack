"""Signed, volunteer-maintained peer directory.

A node needs peers to gossip with, but there is no central registry to
ask — a registry would be a single point of failure and a single point
of control, the two things CypherStack exists to avoid. Instead, any
volunteer may publish a *directory*: a signed list of peer base URLs.

A directory is a small JSON document:

    {
        "version": 1,
        "maintainer": "<maintainer public key, hex>",
        "peers": ["http://host:8777", "http://abc...onion:8777", ...],
        "created_at": 1733...,    # Unix timestamp (seconds)
        "valid_until": 1735...,   # expiry: a stale list dies on its own
        "directory_id": "csd1-<sha256 of the canonical directory body>",
        "signature": "<Ed25519 signature over the directory ID, hex>"
    }

The trust model is deliberately boring:

- A directory proves only that *its maintainer* vouches for these
  peers, at this time. It says nothing about whether the peers are
  honest — a listed peer can still serve forged posts, and those are
  dropped at the door like any other forgery (§4 of the spec).
- A reader or node operator chooses *which* maintainer keys to trust,
  and how: a key they already follow, a fingerprint compared
  out-of-band, a list bundled with the software they installed.
  No maintainer is trusted by default, and no list is authoritative.
- Directories expire (30 days by default). A maintainer who stops
  publishing stops being a source of peers; nobody has to revoke
  anything. A stale directory is rejected, not trusted "for now".
- Peer addresses may be plain hosts, IPs, or Tor onion services
  (``http://<56-char>.onion:8777``). The directory does not care how a
  peer is reached, only that its address is well-formed.

Verification mirrors posts: recompute the ID from the canonical body,
check the signature against the maintainer's public key, check the
dates. A directory that fails any check is rejected whole — a node
never adopts half a directory.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from .identity import Identity
from .post import (MAX_FUTURE_SKEW_SECONDS, canonical_bytes,
                   check_exact_fields, is_canonical_author,
                   is_canonical_signature, loads_strict_json)

VERSION = 1
DIRECTORY_ID_PREFIX = "csd1-"
DEFAULT_VALIDITY_DAYS = 30

#: A directory is a short list of suggested peers, not a phone book
#: for the whole network (F7): 1,000 adopted peers eclipsed a node
#: and made every gossip round dial the attacker's fleet.
MAX_PEERS = 100

#: Longest validity a directory may claim (F7). A 100-year directory
#: from a compromised maintainer key could never be outlived; 90
#: days forces re-publication and bounds the damage window.
MAX_VALIDITY_SECONDS = 90 * 86_400

_DIRECTORY_ID_RE = re.compile(r"^csd1-[0-9a-f]{64}$")

#: Exact wire fields of a directory (F9).
DIRECTORY_FIELDS = frozenset({
    "version", "maintainer", "peers", "created_at", "valid_until",
    "directory_id", "signature",
})

#: RFC 5737 / RFC 3849 documentation ranges: unroutable, so a
#: directory naming one cannot SSRF anything.
_DOCUMENTATION_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))

#: Hostname suffixes that name local, not public, machines.
_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home")


def _is_private_host(hostname: str) -> bool:
    """True for hosts a directory must never point a node at (F7).

    Directory peers are third-party suggestions: adopting one makes
    the node dial it on every gossip round, so a directory naming
    loopback, RFC1918, link-local (cloud metadata), or otherwise
    non-global addresses is an SSRF/eclipse vector. An operator who
    *explicitly* adds a LAN peer with ``add_peer`` still can — the
    boundary is who chose the address, not the address itself.

    Only literal addresses and obviously-local names can be judged
    without resolving DNS (resolving at verify time would leak the
    lookup and still race the dial); a public hostname that resolves
    to a private address remains a residual risk, stated in
    docs/PEER_DIRECTORY.md.
    """
    host = hostname.rstrip(".").lower()
    if host == "localhost" or host.endswith(_LOCAL_SUFFIXES):
        return True
    if host.endswith(".onion"):
        return False  # reached only through Tor, never dialled raw
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        if address.is_global:
            return False
        # Documentation ranges (TEST-NET) are unroutable by
        # definition — they cannot reach an internal service, and
        # they are the conventional example "public" addresses.
        return not any(address in net for net in _DOCUMENTATION_NETWORKS)
    # Non-canonical numeric spellings (2130706433, 0x7f000001,
    # 0177.0.0.1, 127.1) that resolvers may still read as an IP:
    # refuse anything that is all numeric/hex parts but was not a
    # canonical address above.
    parts = host.split(".")
    if all(re.fullmatch(r"0x[0-9a-f]+|[0-9]+", part) for part in parts):
        return True
    return False


def _normalise_peer_url(url: str) -> str:
    """Validate a peer base URL and return its canonical form.

    Accepted: ``http://`` or ``https://`` URLs with a public host (or
    a ``.onion`` host), no credentials, no query or fragment, and no
    path beyond ``/``. A trailing slash is stripped. Private,
    loopback, and link-local hosts are refused (F7): see
    :func:`_is_private_host`.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("peer URL must be a non-empty string")
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"peer URL must use http or https: {url!r}")
    if not parsed.hostname:
        raise ValueError(f"peer URL must have a host: {url!r}")
    if parsed.username or parsed.password:
        raise ValueError(f"peer URL must not carry credentials: {url!r}")
    if parsed.query or parsed.fragment:
        raise ValueError(f"peer URL must not carry a query or fragment: {url!r}")
    if parsed.path not in ("", "/"):
        raise ValueError(f"peer URL must be a base URL without a path: {url!r}")
    host = parsed.hostname.rstrip(".").lower()
    if _is_private_host(host):
        raise ValueError(
            f"directory peer must be a public or .onion host: {url!r}")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError(f"peer URL has an invalid port: {url!r}") from None
    shown_host = f"[{host}]" if ":" in host else host
    return f"{parsed.scheme}://{shown_host}" + (f":{port}" if port else "")


def compute_directory_id(payload: dict) -> str:
    """Directory ID of a directory body (without the signature field)."""
    digest = hashlib.sha256(canonical_bytes(payload)).hexdigest()
    return f"{DIRECTORY_ID_PREFIX}{digest}"


@dataclass
class PeerDirectory:
    """A signed list of peer base URLs, published by one maintainer."""

    maintainer: str                  # maintainer public key, hex
    peers: list[str]                 # peer base URLs, sorted and deduped
    created_at: int                  # Unix timestamp, seconds
    valid_until: int                 # Unix timestamp, seconds (expiry)
    signature: str = ""              # Ed25519 signature over the ID, hex
    directory_id: str = ""           # csd1-<sha256>, computed at creation
    version: int = VERSION           # wire version; only 1 verifies

    # -- creation -----------------------------------------------------------
    @classmethod
    def create(cls, maintainer: Identity, peers: list[str],
               valid_days: int = DEFAULT_VALIDITY_DAYS,
               created_at: int | None = None) -> "PeerDirectory":
        """Publish a directory: normalise, dedupe, sign it locally.

        Nothing is sent anywhere; the signed JSON is for the maintainer
        to distribute however they like (a post, a file on their node,
        a pastebin — the signature, not the channel, is the trust).
        """
        if valid_days <= 0 or valid_days * 86_400 > MAX_VALIDITY_SECONDS:
            raise ValueError(
                f"valid_days must be between 1 and "
                f"{MAX_VALIDITY_SECONDS // 86_400}")
        normalised = sorted({_normalise_peer_url(url) for url in peers})
        if not normalised:
            raise ValueError("a directory must list at least one peer")
        if len(normalised) > MAX_PEERS:
            raise ValueError(f"a directory lists at most {MAX_PEERS} peers")
        now = int(created_at if created_at is not None else time.time())
        directory = cls(
            maintainer=maintainer.public_key_hex,
            peers=normalised,
            created_at=now,
            valid_until=now + valid_days * 86400,
        )
        payload = directory._unsigned_payload()
        directory.directory_id = compute_directory_id(payload)
        directory.signature = maintainer.sign(
            directory.directory_id.encode("utf-8")).hex()
        return directory

    # -- serialisation ------------------------------------------------------
    def _unsigned_payload(self) -> dict:
        return {
            "version": self.version,
            "maintainer": self.maintainer,
            "peers": list(self.peers),
            "created_at": self.created_at,
            "valid_until": self.valid_until,
        }

    def to_dict(self) -> dict:
        payload = self._unsigned_payload()
        payload["directory_id"] = self.directory_id
        payload["signature"] = self.signature
        return payload

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "PeerDirectory":
        """Rebuild a directory from a dict. Does NOT verify — call verify().

        Strict form (F9): exactly the directory fields, real integer
        timestamps, no coercion.
        """
        if not isinstance(data, dict):
            raise ValueError("peer directory must be a JSON object")
        check_exact_fields(data, DIRECTORY_FIELDS, "peer directory")
        for field_name in ("created_at", "valid_until"):
            if not isinstance(data[field_name], int) \
                    or isinstance(data[field_name], bool):
                raise ValueError(f"{field_name} must be an integer")
        if not isinstance(data["peers"], list):
            raise ValueError("peers must be a list")
        return cls(
            maintainer=data["maintainer"],
            peers=list(data["peers"]),
            created_at=data["created_at"],
            valid_until=data["valid_until"],
            signature=data["signature"],
            directory_id=data["directory_id"],
            version=data["version"],
        )

    @classmethod
    def from_json(cls, raw: str) -> "PeerDirectory":
        return cls.from_dict(loads_strict_json(raw))

    def is_expired(self, now: int | None = None) -> bool:
        """True once ``now`` has reached ``valid_until``."""
        return int(now if now is not None else time.time()) >= self.valid_until

    def verify(self, now: int | None = None) -> bool:
        """Full verification: canonical form, hash matches ID,
        signature matches maintainer, dates sane and unexpired,
        validity within the cap, at most MAX_PEERS peers, and every
        peer URL well-formed and public (or .onion). Returns False
        for *any* failure."""
        current = int(now if now is not None else time.time())
        if self.version != VERSION or isinstance(self.version, bool):
            return False
        if not isinstance(self.directory_id, str) \
                or not _DIRECTORY_ID_RE.match(self.directory_id) \
                or not is_canonical_signature(self.signature) \
                or not is_canonical_author(self.maintainer) \
                or not isinstance(self.peers, list) \
                or not all(isinstance(u, str) for u in self.peers) \
                or not isinstance(self.created_at, int) \
                or isinstance(self.created_at, bool) \
                or not isinstance(self.valid_until, int) \
                or isinstance(self.valid_until, bool):
            return False
        if self.created_at < 0 \
                or self.created_at > current + MAX_FUTURE_SKEW_SECONDS:
            return False  # dated absurdly in the future (F7/F8)
        if self.valid_until <= self.created_at \
                or self.valid_until - self.created_at > MAX_VALIDITY_SECONDS:
            return False
        if self.is_expired(current):
            return False
        if not self.peers or len(self.peers) > MAX_PEERS:
            return False
        if self.peers != sorted(set(self.peers)):
            return False  # canonical form is sorted and deduped
        try:
            for url in self.peers:
                if _normalise_peer_url(url) != url:
                    return False
        except ValueError:
            return False
        if compute_directory_id(self._unsigned_payload()) != self.directory_id:
            return False  # content was altered after addressing
        maintainer_key = bytes.fromhex(self.maintainer)
        signature = bytes.fromhex(self.signature)
        return Identity.verify(maintainer_key,
                               self.directory_id.encode("utf-8"), signature)

    @property
    def peer_urls(self) -> list[str]:
        return list(self.peers)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (f"PeerDirectory({self.directory_id[:18]}..., "
                f"maintainer=anon-{self.maintainer[:12]}, "
                f"peers={len(self.peers)})")
