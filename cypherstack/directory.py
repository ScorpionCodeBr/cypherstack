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
import json
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from .identity import Identity
from .post import canonical_bytes

VERSION = 1
DIRECTORY_ID_PREFIX = "csd1-"
DEFAULT_VALIDITY_DAYS = 30
MAX_PEERS = 1000


def _normalise_peer_url(url: str) -> str:
    """Validate a peer base URL and return its canonical form.

    Accepted: ``http://`` or ``https://`` URLs with a host, no query or
    fragment, and no path beyond ``/``. A trailing slash is stripped.
    Onion addresses are ordinary hosts here and pass unchanged.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("peer URL must be a non-empty string")
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"peer URL must use http or https: {url!r}")
    if not parsed.hostname:
        raise ValueError(f"peer URL must have a host: {url!r}")
    if parsed.query or parsed.fragment:
        raise ValueError(f"peer URL must not carry a query or fragment: {url!r}")
    if parsed.path not in ("", "/"):
        raise ValueError(f"peer URL must be a base URL without a path: {url!r}")
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{parsed.hostname}{port}"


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
        if valid_days <= 0:
            raise ValueError("valid_days must be positive")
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
            "version": VERSION,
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
        """Rebuild a directory from a dict. Does NOT verify it — call verify()."""
        if not isinstance(data, dict):
            raise ValueError("peer directory must be a JSON object")
        return cls(
            maintainer=data["maintainer"],
            peers=list(data.get("peers") or []),
            created_at=int(data["created_at"]),
            valid_until=int(data["valid_until"]),
            signature=data.get("signature", ""),
            directory_id=data.get("directory_id", ""),
        )

    @classmethod
    def from_json(cls, raw: str) -> "PeerDirectory":
        return cls.from_dict(json.loads(raw))

    # -- verification -------------------------------------------------------
    def is_expired(self, now: int | None = None) -> bool:
        """True once ``now`` has reached ``valid_until``."""
        return int(now if now is not None else time.time()) >= self.valid_until

    def verify(self, now: int | None = None) -> bool:
        """Full verification: hash matches ID, signature matches maintainer,
        dates are sane, the list has not expired, every peer URL is
        well-formed. Returns False for *any* failure."""
        if not isinstance(self.directory_id, str) \
                or not self.directory_id \
                or not isinstance(self.signature, str) \
                or not self.signature \
                or not isinstance(self.maintainer, str) \
                or not isinstance(self.peers, list) \
                or not all(isinstance(u, str) for u in self.peers) \
                or not isinstance(self.created_at, int) \
                or not isinstance(self.valid_until, int):
            return False
        if self.valid_until <= self.created_at:
            return False
        if self.is_expired(now):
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
        try:
            maintainer_key = bytes.fromhex(self.maintainer)
            signature = bytes.fromhex(self.signature)
        except (ValueError, TypeError):
            return False
        return Identity.verify(maintainer_key,
                               self.directory_id.encode("utf-8"), signature)

    @property
    def peer_urls(self) -> list[str]:
        return list(self.peers)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (f"PeerDirectory({self.directory_id[:18]}..., "
                f"maintainer=anon-{self.maintainer[:12]}, "
                f"peers={len(self.peers)})")
