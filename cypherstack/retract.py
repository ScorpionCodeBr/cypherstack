"""Author-signed retract (tombstone), frozen into spec v1.

Maintainer decision 2026-12-15 (spec v1 freeze): an author may sign
a retract statement naming one of their own posts by CID. A node
that verifies it stops serving that post and propagates the
tombstone to peers, so the retract spreads like the post did.

Post-v1.0 hardening (2026-12-16): the named CID may also be an
encrypted-envelope CID (``cs1-enc-…``), closing the recorded
"encrypted envelopes are not covered" limit. Same version 1, same
RID and signature construction, no other format change — a
backward-compatible extension: an older node rejects an envelope
tombstone as invalid and keeps serving the envelope, which is the
honest limit of the extension. Tip-profile TIDs (``cs1-tip-…``)
remain not retract-able: a profile is replaced by a newer signed
profile, not tombstoned. Retracting an envelope also does not
unshare a key already sold or shared — ciphertext copies held
elsewhere stay decryptable by whoever holds the key.

Honest limits, stated up front (see ``docs/DELETION.md``):

- A tombstone cannot erase copies already downloaded, archived, or
  held by nodes that refuse tombstones. It is a request the network
  honours by convention, not a proof of erasure.
- Whoever holds the author key can sign a retract — including a
  thief. That is the same trust model as publishing and revocation:
  the signature proves the *key* asked, not which human held it.
  Pre-committed rotation (``docs/REVOCATION.md``) is the mitigation.
- A retract names exactly one CID. There is no retract-everything
  message, so one statement cannot silently wipe an archive; each
  post is retracted explicitly, and each tombstone is auditable.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass

from .identity import Identity
from .post import (canonical_bytes, check_exact_fields,
                   is_canonical_author, is_canonical_signature,
                   is_sane_timestamp, loads_strict_json)

VERSION = 1
_CID_RE = re.compile(r"^cs1-(?:enc-)?[0-9a-f]{64}$")
RID_PREFIX = "cs1-ret-"
_RID_RE = re.compile(r"^cs1-ret-[0-9a-f]{64}$")
FIELDS = frozenset({
    "version", "author", "cid", "created_at", "rid", "signature",
})


def is_retractable_cid(cid: object) -> bool:
    """True for a CID a tombstone may name: a plain post CID
    (``cs1-…``) or an encrypted-envelope CID (``cs1-enc-…``).
    Tip-profile TIDs and statement IDs deliberately do not match."""
    return isinstance(cid, str) and _CID_RE.match(cid) is not None


def compute_rid(payload: dict) -> str:
    digest = hashlib.sha256(canonical_bytes(payload)).hexdigest()
    return f"{RID_PREFIX}{digest}"


@dataclass
class RetractStatement:
    """One signed tombstone for one post or envelope CID."""

    author: str
    cid: str
    created_at: int
    signature: str = ""
    rid: str = ""
    version: int = VERSION

    def _unsigned_payload(self) -> dict:
        return {
            "version": self.version,
            "author": self.author,
            "cid": self.cid,
            "created_at": self.created_at,
        }

    def to_dict(self) -> dict:
        payload = self._unsigned_payload()
        payload["rid"] = self.rid
        payload["signature"] = self.signature
        return payload

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True,
                          ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "RetractStatement":
        if not isinstance(data, dict):
            raise ValueError("retract statement must be a JSON object")
        check_exact_fields(data, FIELDS, "retract statement")
        if not isinstance(data["created_at"], int) \
                or isinstance(data["created_at"], bool):
            raise ValueError("created_at must be an integer")
        return cls(author=data["author"], cid=data["cid"],
                   created_at=data["created_at"],
                   signature=data["signature"], rid=data["rid"],
                   version=data["version"])

    @classmethod
    def from_json(cls, raw: str) -> "RetractStatement":
        return cls.from_dict(loads_strict_json(raw))

    def verify(self, now: int | None = None) -> bool:
        if self.version != VERSION or isinstance(self.version, bool):
            return False
        if not is_canonical_author(self.author) \
                or not is_retractable_cid(self.cid) \
                or not isinstance(self.rid, str) \
                or not _RID_RE.match(self.rid) \
                or not is_canonical_signature(self.signature):
            return False
        if not is_sane_timestamp(self.created_at, now):
            return False
        if compute_rid(self._unsigned_payload()) != self.rid:
            return False
        return Identity.verify(bytes.fromhex(self.author),
                               self.rid.encode("utf-8"),
                               bytes.fromhex(self.signature))


def create_retract_statement(identity: Identity, cid: str,
                             created_at: int | None = None
                             ) -> RetractStatement:
    """Sign a tombstone for ``cid`` with the author's key."""
    if not is_retractable_cid(cid):
        raise ValueError(f"not a post or envelope CID: {cid!r}")
    stamp = int(created_at if created_at is not None else time.time())
    if not is_sane_timestamp(stamp):
        raise ValueError("created_at is outside the sane window")
    statement = RetractStatement(
        author=identity.public_key_hex, cid=cid, created_at=stamp)
    statement.rid = compute_rid(statement._unsigned_payload())
    statement.signature = identity.sign(
        statement.rid.encode("utf-8")).hex()
    return statement
