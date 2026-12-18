"""Voluntary tips for authors (v0.4).

An author may publish a signed **tip profile**: a short list of their
own payment addresses (cryptocurrency, to start), so a reader who
values their writing can tip them directly. There is no central
payment processor, no platform, and no cut — the protocol never
touches money, and nobody takes a percentage, because there is nobody
to take it *for*.

A tip profile is a separate signed document, not a post: the post
format does not change, v1 posts verify exactly as before, and a
reader who never looks at tips sees nothing different. It mirrors the
post's trust model instead:

- the profile is **signed with the author's Ed25519 key**, the same
  key that signs their posts, so a reader can check that the
  addresses really came from that author key;
- it has a **content ID** (``cs1-tip-<sha256>``) over its canonical
  form, so any alteration changes the address of the document;
- a node stores it **only after verification**, exactly like a post,
  and serves it at ``GET /author/<hex>/tips``; tips replicate over
  HTTP and WebSocket gossip like posts do (see ``docs/TIPS.md``).

Honest limits, stated up front (see ``docs/TIPS.md`` for the full
list):

- The signature proves the *author key* published these addresses.
  It does **not** prove the author controls the payment address, and
  the node performs only *syntactic* checks on an address (right
  alphabet, right length, right prefix for its network). A mistyped
  address that still looks well-formed is accepted. Readers MUST
  verify an address out-of-band — compare the full string, not a
  prefix — before sending anything. Funds sent to a wrong address
  are unrecoverable; nothing in this protocol can reverse a payment.
- A newer profile replaces an older one for the same author; a
  profile with an equal or older timestamp never replaces the stored
  one. An author retracts every address by publishing a newer
  **empty** profile (``addresses: []``) — an explicit signed
  retraction, not a missing profile — and replaying the older
  non-empty profile afterwards cannot resurrect the addresses on a
  node that stored the retraction. A node that never syncs (or an
  older node that rejects empty profiles) keeps serving the profile
  it already has.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field

from .identity import Identity
from .post import (canonical_bytes, check_exact_fields,
                   is_canonical_author, is_canonical_signature,
                   is_sane_timestamp, is_utf8_text, loads_strict_json)

VERSION = 1
TID_PREFIX = "cs1-tip-"

_TID_RE = re.compile(r"^cs1-tip-[0-9a-f]{64}$")

def is_valid_tip_tid(value: object) -> bool:
    """True for a tip-profile TID: ``cs1-tip-`` + 64 lowercase hex.

    Gossip validates summary entries with this before trusting them
    as a hint about what a peer holds (F2), exactly as envelope
    CIDs are validated in ``encrypted.py``.
    """
    return isinstance(value, str) and _TID_RE.match(value) is not None


#: Exact wire fields of a tip profile (F9).
TIP_FIELDS = frozenset({
    "version", "author", "addresses", "updated_at", "tid", "signature",
})

#: Maximum payment addresses in one profile. Tips are a short list, not
#: a directory: an author with more destinations than this is either
#: confused or farming the page.
MAX_ADDRESSES = 8

#: Maximum addresses for a single network in one profile.
MAX_PER_NETWORK = 2

#: Maximum characters in an optional address label.
MAX_LABEL_LEN = 64

#: Supported networks. The allowlist is deliberately small: every
#: network here has a syntactic check below, and an unknown network is
#: rejected rather than accepted on faith. Adding a network means
#: adding its validator, its tests, and a line in docs/TIPS.md.
SUPPORTED_NETWORKS = ("bitcoin", "ethereum", "litecoin", "monero")

#: Bitcoin-style Base58 alphabet (no 0, O, I, l — the characters that
#: are easy to confuse by eye, which is exactly why they are excluded).
_BASE58_ALPHABET = set(
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")

#: Bech32 data charset (BIP 173), lowercase only.
_BECH32_CHARSET = set("qpzry9x8gf2tvdw0s3jn54khce6mua7l")

#: Substrings a label must never contain: a label is plain text, never
#: a link. An author who wants to point readers somewhere puts it in a
#: post; a tip label that smuggles a URL is a phishing vector.
_FORBIDDEN_LABEL_PARTS = ("://", "www.")


def _is_base58(text: str) -> bool:
    return bool(text) and all(ch in _BASE58_ALPHABET for ch in text)


def _is_bech32_body(text: str) -> bool:
    return bool(text) and all(ch in _BECH32_CHARSET for ch in text)


def validate_address(network: str, address: str) -> bool:
    """Syntactic check only: alphabet, length, and prefix per network.

    This does NOT verify that anyone controls the address, that it has
    a valid checksum, or that funds sent to it arrive anywhere. It
    rejects strings that cannot be an address on that network, so a
    typo that breaks the format is caught at publish time; a typo that
    still looks well-formed is not, and readers must check out-of-band.
    """
    if not is_utf8_text(address) or not address:
        return False
    if address != address.strip() or any(ch.isspace() for ch in address):
        return False
    if len(address) > 128:
        return False
    if network == "bitcoin":
        if address.startswith("bc1"):
            # Bech32 / Bech32m: bc1 + 11..90 data chars (BIP 173 caps
            # the whole address at 90 characters).
            body = address[3:]
            return 11 <= len(body) <= 87 and _is_bech32_body(body) \
                and address == address.lower()
        if address[0] in ("1", "3"):
            return 26 <= len(address) <= 35 and _is_base58(address)
        return False
    if network == "ethereum":
        # 0x + 40 hex characters. Mixed-case (EIP-55) checksums are
        # NOT enforced: case is ignored, the address is the hex.
        if not address.startswith("0x") or len(address) != 42:
            return False
        try:
            bytes.fromhex(address[2:])
        except ValueError:
            return False
        return True
    if network == "litecoin":
        if address.startswith("ltc1"):
            body = address[4:]
            return 11 <= len(body) <= 86 and _is_bech32_body(body) \
                and address == address.lower()
        if address[0] in ("L", "M"):
            return 26 <= len(address) <= 35 and _is_base58(address)
        return False
    if network == "monero":
        # Standard address: 95 chars; integrated address: 106 chars.
        # Both start with "4" and are Base58.
        return address.startswith("4") and len(address) in (95, 106) \
            and _is_base58(address)
    return False


def validate_label(label: str | None) -> bool:
    """A label is optional plain text: short, and never a link."""
    if label is None:
        return True
    if not is_utf8_text(label):
        return False  # lone surrogates included: refuse, never crash hashing
    if len(label) > MAX_LABEL_LEN:
        return False
    if label != label.strip():
        return False
    lowered = label.lower()
    return not any(part in lowered for part in _FORBIDDEN_LABEL_PARTS)


def validate_tip_addresses(addresses: list[dict]) -> None:
    """Validate a profile's address list. Raises ValueError if invalid.

    Rules: 0..8 addresses, at most 2 per network, no duplicate address
    strings, every network supported, every address well-formed for
    its network, every label plain text (see :func:`validate_label`).
    Zero addresses is the explicit retraction profile: signed and
    newer-wins like any other, it tells readers the author no longer
    publishes tip addresses at all.
    """
    if not isinstance(addresses, list):
        raise ValueError("addresses must be a list")
    if len(addresses) > MAX_ADDRESSES:
        raise ValueError(f"at most {MAX_ADDRESSES} addresses per profile")
    seen_networks: dict[str, int] = {}
    seen_addresses: set[str] = set()
    for entry in addresses:
        if not isinstance(entry, dict):
            raise ValueError("each address must be an object")
        network = entry.get("network")
        address = entry.get("address")
        if network not in SUPPORTED_NETWORKS:
            raise ValueError(f"unsupported network: {network!r}")
        if not isinstance(address, str) or not validate_address(network, address):
            raise ValueError(f"invalid {network} address: {address!r}")
        if address in seen_addresses:
            raise ValueError(f"duplicate address: {address!r}")
        seen_addresses.add(address)
        seen_networks[network] = seen_networks.get(network, 0) + 1
        if seen_networks[network] > MAX_PER_NETWORK:
            raise ValueError(
                f"at most {MAX_PER_NETWORK} addresses per network")
        if not validate_label(entry.get("label")):
            raise ValueError(f"invalid label: {entry.get('label')!r}")
        extra = set(entry) - {"network", "address", "label"}
        if extra:
            raise ValueError(f"unknown address fields: {sorted(extra)}")


def compute_tid(payload: dict) -> str:
    """Content ID of a tip profile (without the signature field)."""
    digest = hashlib.sha256(canonical_bytes(payload)).hexdigest()
    return f"{TID_PREFIX}{digest}"


@dataclass
class TipAddress:
    """One payment destination: a network, an address, an optional label."""

    network: str
    address: str
    label: str | None = None

    def to_dict(self) -> dict:
        data: dict = {"network": self.network, "address": self.address}
        if self.label:
            data["label"] = self.label
        return data


@dataclass
class TipProfile:
    """A signed list of an author's payment addresses.

    Created with :meth:`create` (which signs it locally) and rebuilt
    from the network with :meth:`from_dict` (which does NOT verify —
    call :meth:`verify` before trusting it).
    """

    author: str                      # author public key, hex
    addresses: list[TipAddress] = field(default_factory=list)
    updated_at: int = 0              # Unix timestamp, seconds
    signature: str = ""              # Ed25519 signature over the TID, hex
    tid: str = ""                    # cs1-tip-<sha256>, computed at creation
    version: int = VERSION           # wire version; only 1 verifies

    # -- creation -----------------------------------------------------------
    @classmethod
    def create(cls, author: Identity,
               addresses: list[dict] | list[TipAddress],
               updated_at: int | None = None) -> "TipProfile":
        """Author a tip profile and sign it locally. Nothing is sent anywhere.

        ``addresses`` is a list of ``{"network", "address", "label"?}``
        dicts (or TipAddress objects); an empty list creates the
        retraction profile. Strings are stripped first —
        this is author-side input cleaning; a profile rebuilt from the
        network is verified verbatim, whitespace included.
        """
        normalised: list[TipAddress] = []
        for entry in addresses:
            if isinstance(entry, TipAddress):
                label = entry.label.strip() if entry.label else None
                item = TipAddress(network=entry.network.strip(),
                                  address=entry.address.strip(),
                                  label=label or None)
            else:
                raw_label = entry.get("label")
                label = str(raw_label).strip() if raw_label else None
                item = TipAddress(
                    network=str(entry.get("network", "")).strip(),
                    address=str(entry.get("address", "")).strip(),
                    label=label or None)
            normalised.append(item)
        validate_tip_addresses([item.to_dict() for item in normalised])
        stamp = int(updated_at if updated_at is not None else time.time())
        if not is_sane_timestamp(stamp):
            # A far-future updated_at would pin these addresses
            # forever: every honest later profile compares older (F7).
            raise ValueError("updated_at is outside the sane window")
        profile = cls(author=author.public_key_hex,
                      addresses=normalised, updated_at=stamp)
        payload = profile._unsigned_payload()
        profile.tid = compute_tid(payload)
        profile.signature = author.sign(profile.tid.encode("utf-8")).hex()
        return profile

    # -- serialisation ------------------------------------------------------
    def _unsigned_payload(self) -> dict:
        return {
            "version": self.version,
            "author": self.author,
            "addresses": [item.to_dict() for item in self.addresses],
            "updated_at": self.updated_at,
        }

    def to_dict(self) -> dict:
        payload = self._unsigned_payload()
        payload["tid"] = self.tid
        payload["signature"] = self.signature
        return payload

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "TipProfile":
        """Rebuild a profile from a dict. Does NOT verify — call verify().

        Strict form (F9): exactly the profile fields, real types, no
        coercion of ``updated_at``.
        """
        if not isinstance(data, dict):
            raise ValueError("tip profile must be a JSON object")
        check_exact_fields(data, TIP_FIELDS, "tip profile")
        if not isinstance(data["updated_at"], int) \
                or isinstance(data["updated_at"], bool):
            raise ValueError("updated_at must be an integer")
        if not isinstance(data["addresses"], list):
            raise ValueError("addresses must be a list")
        addresses = []
        for entry in data["addresses"]:
            if not isinstance(entry, dict):
                raise ValueError("each address must be an object")
            if not {"network", "address"} <= set(entry) \
                    or set(entry) - {"network", "address", "label"}:
                raise ValueError("each address has exactly network, "
                                 "address, and an optional label")
            addresses.append(TipAddress(
                network=entry["network"], address=entry["address"],
                label=entry.get("label")))
        return cls(
            author=data["author"],
            addresses=addresses,
            updated_at=data["updated_at"],
            signature=data["signature"],
            tid=data["tid"],
            version=data["version"],
        )

    @classmethod
    def from_json(cls, raw: str) -> "TipProfile":
        return cls.from_dict(loads_strict_json(raw))

    # -- verification -------------------------------------------------------
    def verify(self, now: int | None = None) -> bool:
        """Full verification: canonical form, addresses valid, hash
        matches TID, signature matches the author key, and
        ``updated_at`` inside the sane window. Returns False for
        *any* failure.

        The time bound is load-bearing (F7): replacement is
        newest-wins, so a profile dated in the year 2100 — from a
        stolen key, say — would fix its payment addresses forever
        and every honest later profile would be refused as older.
        Refusing far-future profiles keeps recovery possible.

        Note what this does NOT prove: that the author controls the
        payment addresses (see the module docstring).
        """
        if self.version != VERSION or isinstance(self.version, bool):
            return False
        if not isinstance(self.tid, str) or not _TID_RE.match(self.tid) \
                or not is_canonical_signature(self.signature) \
                or not is_canonical_author(self.author):
            return False
        if not is_sane_timestamp(self.updated_at, now):
            return False
        try:
            validate_tip_addresses(
                [item.to_dict() for item in self.addresses])
        except (ValueError, TypeError, AttributeError):
            return False
        try:
            tid = compute_tid(self._unsigned_payload())
        except UnicodeEncodeError:
            return False  # malformed text: refuse, never raise
        if tid != self.tid:
            return False  # content was altered after addressing
        author_key = bytes.fromhex(self.author)
        signature = bytes.fromhex(self.signature)
        return Identity.verify(author_key, self.tid.encode("utf-8"),
                               signature)

    @property
    def is_retraction(self) -> bool:
        """True for the empty profile that retracts all addresses."""
        return not self.addresses

    @property
    def pseudonym(self) -> str:
        return f"anon-{self.author[:12]}"

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (f"TipProfile({self.tid[:22]}..., {self.pseudonym}, "
                f"{len(self.addresses)} address(es))")
