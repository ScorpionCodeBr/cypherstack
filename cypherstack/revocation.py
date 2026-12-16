"""Key revocation and rotation (v1.0 milestone, adversarial finding C3).

An author identity is an Ed25519 key, and until now a stolen key meant
permanent impersonation: the thief could publish as the author forever
and the author had no signed way to say "that key is no longer me".
This module adds that statement. It is a separate signed document, not
a post: the post format does not change, v1 posts verify exactly as
before, and a reader who never looks at revocation sees nothing
different. It mirrors the post/tip trust model:

- the statement is **signed with the author's Ed25519 key**, the same
  key that signs their posts;
- it has a **content ID** (``cs1-rev-<sha256>``) over its canonical
  form, and the signature is over that ID;
- a node stores it **only after verification**, exactly like a post,
  and serves it at ``GET /author/<hex>/revocation``; statements
  replicate over HTTP gossip like tip profiles do, and over
  WebSocket gossip (summaries in hello/have, live push to
  subscribers; see ``docs/REVOCATION.md``).

Two kinds of statement:

- ``commit`` — a **pre-commitment**, published while the key is still
  safe: the SHA-256 hash of a successor public key the author has
  already generated and stored offline. It reveals nothing about the
  successor key itself.
- ``revoke`` — the key is retired, optionally naming a successor
  public key (**rotation**). A revoke naming a successor that matches
  an earlier ``commit`` statement from the same author is a
  **committed rotation** (strong: the successor was chosen before
  anything went wrong). A revoke with no matching earlier commitment
  is recorded but labelled **uncommitted**.

Honest limits, stated up front (see ``docs/REVOCATION.md`` for the
full list):

- Revocation does **not** prove theft, and nothing here claims it
  does. A thief holding the key can also sign a revoke — to silence
  the author, or to rotate readers to a key the thief controls. That
  is exactly why pre-commitment exists: only a rotation to a
  pre-committed successor is strong evidence the *author*, not the
  thief, chose the successor.
- Revocation is not a takedown. Posts from a revoked key are neither
  refused nor deleted: there is no global takedown in CypherStack,
  and post timestamps are author-asserted, so "posts after the
  revocation" cannot be judged reliably anyway. Status is queryable
  and shown to readers; what a reader does with it is their call.
- Sequence numbers and timestamps are author-asserted. A thief can
  mint statements with any sequence number, and a node that first
  sees the thief's statement may keep it over the author's. There is
  no transparency log and no trusted time; pre-commitment narrows
  the damage, it does not eliminate the race.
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
                   is_sane_timestamp, loads_strict_json,
                   normalize_author_hex)

VERSION = 1
RID_PREFIX = "cs1-rev-"

_RID_RE = re.compile(r"^cs1-rev-[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{64}$")

#: Statement kinds. Anything else is not a revocation statement.
KINDS = ("commit", "revoke")

#: Exact wire fields per kind (F9-style strict form). A commit carries
#: only the hash of the successor key; a revoke carries the successor
#: key itself, or null when the key is simply retired.
COMMIT_FIELDS = frozenset({
    "version", "author", "kind", "seq", "created_at",
    "successor_commit", "rid", "signature",
})
REVOKE_FIELDS = frozenset({
    "version", "author", "kind", "seq", "created_at",
    "successor", "rid", "signature",
})

#: Sequence numbers are per author, monotonic, and start at 1. The cap
#: keeps a statement's seq a plain JSON integer every implementation
#: can represent exactly; it is not a practical limit on rotations.
MAX_SEQ = 2**63 - 1


def is_valid_rid(value: object) -> bool:
    """True for a statement RID: ``cs1-rev-`` + 64 lowercase hex.

    Listing consumers (the status page) validate summary entries
    with this before counting them, so a hostile peer cannot put
    arbitrary strings on the page through a forged summary.
    """
    return isinstance(value, str) and _RID_RE.match(value) is not None


def successor_commitment(successor_pubkey_hex: str) -> str:
    """The pre-commitment hash for a successor key.

    SHA-256 of the successor's raw 32 public-key bytes (not of the
    hex string), as lowercase hex. Raises ValueError unless the key
    is in canonical form (64 lowercase hex chars).
    """
    if not is_canonical_author(successor_pubkey_hex):
        raise ValueError(
            "successor must be a 32-byte Ed25519 public key, "
            "64 lowercase hex chars")
    return hashlib.sha256(bytes.fromhex(successor_pubkey_hex)).hexdigest()


def _normalise_successor(successor, author_hex: str) -> str:
    """Author-side successor input: an Identity or a hex key.

    Input is normalised (whitespace removed, lowercased) like reader
    input elsewhere; a statement rebuilt from the network is verified
    verbatim, canonical form only. The successor must differ from
    the author key — rotating to yourself revokes nothing.
    """
    if isinstance(successor, Identity):
        successor = successor.public_key_hex
    cleaned = normalize_author_hex(successor)
    if cleaned is None:
        raise ValueError(
            "successor must be a 32-byte Ed25519 public key, "
            "64 hex chars")
    if cleaned == author_hex:
        raise ValueError("successor must differ from the author key")
    return cleaned


def _check_seq(seq) -> int:
    if not isinstance(seq, int) or isinstance(seq, bool) \
            or not 1 <= seq <= MAX_SEQ:
        raise ValueError(f"seq must be an integer in [1, {MAX_SEQ}]")
    return seq


def _check_stamp(created_at: int | None) -> int:
    stamp = int(created_at if created_at is not None else time.time())
    if not is_sane_timestamp(stamp):
        # A far-future created_at would pin this statement the same
        # way a far-future tip profile pinned payment addresses (F7).
        raise ValueError("created_at is outside the sane window")
    return stamp


def compute_rid(payload: dict) -> str:
    """Content ID of a statement (without the signature field)."""
    digest = hashlib.sha256(canonical_bytes(payload)).hexdigest()
    return f"{RID_PREFIX}{digest}"


@dataclass
class RevocationStatement:
    """One signed commit or revoke statement for an author key.

    Created with :func:`create_commit_statement` /
    :func:`create_revoke_statement` (which sign locally) and rebuilt
    from the network with :meth:`from_dict` (which does NOT verify —
    call :meth:`verify` before trusting it).
    """

    author: str                      # author public key, hex
    kind: str                        # "commit" or "revoke"
    seq: int                         # per-author monotonic sequence
    created_at: int                  # Unix timestamp, seconds (asserted)
    successor: str | None = None     # revoke only: successor key hex
    successor_commit: str | None = None  # commit only: sha256 hex
    signature: str = ""              # Ed25519 signature over the RID, hex
    rid: str = ""                    # cs1-rev-<sha256>, computed at creation
    version: int = VERSION           # wire version; only 1 verifies

    # -- serialisation ------------------------------------------------------
    def _unsigned_payload(self) -> dict:
        payload = {
            "version": self.version,
            "author": self.author,
            "kind": self.kind,
            "seq": self.seq,
            "created_at": self.created_at,
        }
        if self.kind == "commit":
            payload["successor_commit"] = self.successor_commit
        else:
            payload["successor"] = self.successor
        return payload

    def to_dict(self) -> dict:
        payload = self._unsigned_payload()
        payload["rid"] = self.rid
        payload["signature"] = self.signature
        return payload

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "RevocationStatement":
        """Rebuild a statement from a dict. Does NOT verify — call verify().

        Strict form (F9): exactly the fields for its kind, real types,
        no coercion of ``seq`` or ``created_at``.
        """
        if not isinstance(data, dict):
            raise ValueError("revocation statement must be a JSON object")
        kind = data.get("kind")
        if kind not in KINDS:
            raise ValueError(f"kind must be one of {KINDS}")
        check_exact_fields(
            data, COMMIT_FIELDS if kind == "commit" else REVOKE_FIELDS,
            "revocation statement")
        for name in ("seq", "created_at"):
            if not isinstance(data[name], int) \
                    or isinstance(data[name], bool):
                raise ValueError(f"{name} must be an integer")
        return cls(
            author=data["author"],
            kind=kind,
            seq=data["seq"],
            created_at=data["created_at"],
            successor=data.get("successor"),
            successor_commit=data.get("successor_commit"),
            signature=data["signature"],
            rid=data["rid"],
            version=data["version"],
        )

    @classmethod
    def from_json(cls, raw: str) -> "RevocationStatement":
        return cls.from_dict(loads_strict_json(raw))

    # -- verification -------------------------------------------------------
    def verify(self, now: int | None = None) -> bool:
        """Full verification: canonical form, hash matches RID,
        signature matches the author key, ``created_at`` inside the
        sane window. Returns False for *any* failure.

        The time bound is load-bearing (F7/F8): a statement dated far
        in the future — from a stolen key, say — is refused for now;
        gossip will offer it again and it verifies once real time
        catches up.

        Note what this does NOT prove: that the key was stolen, or
        that the person signing is the author rather than a thief
        holding the key (see the module docstring).
        """
        if self.version != VERSION or isinstance(self.version, bool):
            return False
        if self.kind not in KINDS:
            return False
        if not isinstance(self.rid, str) or not _RID_RE.match(self.rid) \
                or not is_canonical_signature(self.signature) \
                or not is_canonical_author(self.author):
            return False
        try:
            _check_seq(self.seq)
        except ValueError:
            return False
        if not is_sane_timestamp(self.created_at, now):
            return False
        if self.kind == "commit":
            if self.successor is not None \
                    or not isinstance(self.successor_commit, str) \
                    or not _COMMIT_RE.match(self.successor_commit):
                return False
            # Committing to your own key is not a successor.
            if self.successor_commit == successor_commitment(self.author):
                return False
        else:
            if self.successor_commit is not None:
                return False
            if self.successor is not None and (
                    not is_canonical_author(self.successor)
                    or self.successor == self.author):
                return False
        if compute_rid(self._unsigned_payload()) != self.rid:
            return False  # content was altered after addressing
        author_key = bytes.fromhex(self.author)
        signature = bytes.fromhex(self.signature)
        return Identity.verify(author_key, self.rid.encode("utf-8"),
                               signature)

    @property
    def pseudonym(self) -> str:
        return f"anon-{self.author[:12]}"

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (f"RevocationStatement({self.rid[:22]}..., "
                f"{self.pseudonym}, {self.kind}, seq={self.seq})")


def _create(author: Identity, kind: str, seq: int,
            created_at: int | None, successor: str | None = None,
            successor_commit: str | None = None) -> RevocationStatement:
    statement = RevocationStatement(
        author=author.public_key_hex, kind=kind, seq=_check_seq(seq),
        created_at=_check_stamp(created_at), successor=successor,
        successor_commit=successor_commit)
    statement.rid = compute_rid(statement._unsigned_payload())
    statement.signature = author.sign(statement.rid.encode("utf-8")).hex()
    return statement


def create_commit_statement(identity: Identity, successor_pubkey,
                            seq: int,
                            created_at: int | None = None
                            ) -> RevocationStatement:
    """Pre-commit to a successor key while the current key is safe.

    ``successor_pubkey`` is the successor's public key hex (or the
    successor :class:`Identity`); only its SHA-256 hash is published.
    Generate the successor offline, back it up, publish this, and a
    later rotation to that successor is a *committed* rotation.
    Nothing is sent anywhere — publish the statement to a node.
    """
    successor = _normalise_successor(successor_pubkey,
                                     identity.public_key_hex)
    return _create(identity, "commit", seq, created_at,
                   successor_commit=successor_commitment(successor))


def create_revoke_statement(identity: Identity, successor_pubkey=None,
                            seq: int = 1,
                            created_at: int | None = None
                            ) -> RevocationStatement:
    """Revoke the current key, optionally rotating to a successor.

    With ``successor_pubkey`` (hex or :class:`Identity`) this is a
    rotation; without one the key is simply retired. The rotation is
    *committed* only if an earlier commit statement from this author
    names the same successor's hash; otherwise it is recorded as
    uncommitted — a thief holding the key could have signed it.
    Nothing is sent anywhere — publish the statement to a node.
    """
    successor = None
    if successor_pubkey is not None:
        successor = _normalise_successor(successor_pubkey,
                                         identity.public_key_hex)
    return _create(identity, "revoke", seq, created_at,
                   successor=successor)


def verify_statement(data, now: int | None = None) -> bool:
    """Verify a statement given as an object, dict, or JSON text."""
    try:
        if isinstance(data, RevocationStatement):
            statement = data
        elif isinstance(data, str):
            statement = RevocationStatement.from_json(data)
        elif isinstance(data, dict):
            statement = RevocationStatement.from_dict(data)
        else:
            return False
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return False
    return statement.verify(now)


@dataclass
class KeyStatus:
    """Resolved revocation status for one author key.

    ``state`` is one of:

    - ``"active"`` — no statement seen for this key;
    - ``"committed"`` — a pre-commitment is published, key not revoked;
    - ``"rotated"`` — revoked with a successor key;
    - ``"revoked"`` — revoked with no successor (key retired).

    ``committed`` is True only for a rotation whose successor matches
    an earlier (lower-seq) commit statement from the same author.
    """

    author: str
    state: str = "active"
    successor: str | None = None
    committed: bool = False
    seq: int | None = None           # seq of the deciding statement
    successor_commit: str | None = None  # published pre-commitment hash

    @property
    def is_revoked(self) -> bool:
        return self.state in ("revoked", "rotated")

    def to_dict(self) -> dict:
        return {
            "author": self.author,
            "state": self.state,
            "successor": self.successor,
            "committed": self.committed,
            "seq": self.seq,
            "successor_commit": self.successor_commit,
        }


def resolve_status(statements, author: str | None = None,
                   now: int | None = None) -> KeyStatus:
    """Resolve an author's status from their statements.

    Only statements that verify (and, when ``author`` is given, belong
    to that author) count. The newest commit and the newest revoke
    (highest ``seq`` each; ties break deterministically by RID) decide:

    - a revoke is terminal — a later commit never un-revokes a key;
    - a rotation is *committed* only when the newest commit has a
      lower seq than the revoke and its hash matches the successor;
      a commit published after the revoke proves nothing about who
      chose the successor;
    - with no revoke, a commit means ``"committed"`` (pre-commitment
      published, key still active); with neither, ``"active"``.

    Note the node keeps at most the newest statement of each kind per
    author, so a rotation to a successor whose commitment was itself
    superseded by a newer commitment resolves as uncommitted —
    conservative by design.
    """
    verified = []
    for item in statements:
        try:
            statement = item if isinstance(item, RevocationStatement) \
                else RevocationStatement.from_dict(item)
        except (ValueError, KeyError, TypeError):
            continue
        if author is not None and statement.author != author:
            continue
        if statement.verify(now):
            verified.append(statement)
    if author is None:
        author = verified[0].author if verified else ""
        verified = [s for s in verified if s.author == author]
    commits = [s for s in verified if s.kind == "commit"]
    revokes = [s for s in verified if s.kind == "revoke"]
    commit = max(commits, key=lambda s: (s.seq, s.rid), default=None)
    revoke = max(revokes, key=lambda s: (s.seq, s.rid), default=None)
    if revoke is not None:
        committed = bool(
            revoke.successor is not None and commit is not None
            and commit.seq < revoke.seq
            and commit.successor_commit
            == successor_commitment(revoke.successor))
        return KeyStatus(
            author=author,
            state="rotated" if revoke.successor else "revoked",
            successor=revoke.successor,
            committed=committed,
            seq=revoke.seq,
            successor_commit=(commit.successor_commit
                              if commit is not None else None))
    if commit is not None:
        return KeyStatus(author=author, state="committed", seq=commit.seq,
                         successor_commit=commit.successor_commit)
    return KeyStatus(author=author)
