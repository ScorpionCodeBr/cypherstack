"""Signed, content-addressed posts.

A post is a small JSON document:

    {
        "version": 1,
        "author": "<author public key, hex>",
        "title": "...",
        "body": "...",            # Markdown
        "tags": ["..."],
        "created_at": 1733...,    # Unix timestamp (seconds)
        "signature": "<Ed25519 signature over the content hash, hex>"
    }

The content ID (CID) is ``cs1-<sha256 of the canonical post body>`` where
the canonical body is the JSON above *without* the signature field,
serialised with sorted keys and no whitespace. Two consequences follow:

1. The CID is the address. Ask any node for a CID and you get the post —
   or you get nothing, because a different post has a different CID.
2. Tampering is detectable by anyone, anywhere, without trusting a
   server: recompute the hash, compare it to the CID, check the signature
   against the author's public key. If any of it fails, the post is
   rejected. A node cannot silently edit a post it hosts.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field

from .identity import Identity

VERSION = 1
CID_PREFIX = "cs1-"


def canonical_bytes(payload: dict) -> bytes:
    """Deterministic serialisation: sorted keys, no whitespace, UTF-8."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def compute_cid(payload: dict) -> str:
    """Content ID of a post body (without the signature field)."""
    digest = hashlib.sha256(canonical_bytes(payload)).hexdigest()
    return f"{CID_PREFIX}{digest}"


@dataclass
class Post:
    """An immutable, signed publication."""

    author: str                      # author public key, hex
    title: str
    body: str                        # Markdown
    created_at: int                  # Unix timestamp, seconds
    tags: list[str] = field(default_factory=list)
    signature: str = ""              # Ed25519 signature over the CID, hex
    cid: str = ""                    # cs1-<sha256>, computed at creation

    # -- creation -----------------------------------------------------------
    @classmethod
    def create(cls, author: Identity, title: str, body: str,
               tags: list[str] | None = None,
               created_at: int | None = None) -> "Post":
        """Author a post and sign it locally. Nothing is sent anywhere."""
        if not title.strip():
            raise ValueError("title must not be empty")
        if not body.strip():
            raise ValueError("body must not be empty")
        post = cls(
            author=author.public_key_hex,
            title=title.strip(),
            body=body,
            created_at=int(created_at if created_at is not None else time.time()),
            tags=list(tags or []),
        )
        payload = post._unsigned_payload()
        post.cid = compute_cid(payload)
        post.signature = author.sign(post.cid.encode("utf-8")).hex()
        return post

    # -- serialisation ------------------------------------------------------
    def _unsigned_payload(self) -> dict:
        return {
            "version": VERSION,
            "author": self.author,
            "title": self.title,
            "body": self.body,
            "tags": self.tags,
            "created_at": self.created_at,
        }

    def to_dict(self) -> dict:
        payload = self._unsigned_payload()
        payload["cid"] = self.cid
        payload["signature"] = self.signature
        return payload

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "Post":
        """Rebuild a post from a dict. Does NOT verify it — call verify()."""
        if not isinstance(data, dict):
            raise ValueError("post must be a JSON object")
        return cls(
            author=data["author"],
            title=data["title"],
            body=data["body"],
            created_at=int(data["created_at"]),
            tags=list(data.get("tags") or []),
            signature=data.get("signature", ""),
            cid=data.get("cid", ""),
        )

    @classmethod
    def from_json(cls, raw: str) -> "Post":
        return cls.from_dict(json.loads(raw))

    # -- verification -------------------------------------------------------
    def verify(self) -> bool:
        """Full verification: hash matches CID, signature matches author.

        Returns False for *any* failure: wrong hash, bad signature,
        malformed keys. A node or reader must reject a post that fails.
        """
        if not isinstance(self.cid, str) or not self.cid \
                or not isinstance(self.signature, str) \
                or not self.signature:
            return False
        if not isinstance(self.author, str) \
                or not isinstance(self.title, str) \
                or not isinstance(self.body, str) \
                or not isinstance(self.created_at, int) \
                or isinstance(self.created_at, bool) \
                or not isinstance(self.tags, list) \
                or not all(isinstance(t, str) for t in self.tags):
            return False
        if compute_cid(self._unsigned_payload()) != self.cid:
            return False  # content was altered after addressing
        try:
            author_key = bytes.fromhex(self.author)
            signature = bytes.fromhex(self.signature)
        except (ValueError, TypeError):
            return False
        return Identity.verify(author_key, self.cid.encode("utf-8"), signature)

    @property
    def pseudonym(self) -> str:
        return f"anon-{self.author[:12]}"

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Post({self.cid[:18]}..., {self.pseudonym}, {self.title!r})"
