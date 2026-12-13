"""Optional encrypted posts (v0.4).

An author may publish a post whose *body* is encrypted. The title and
tags stay plaintext — a teaser, so readers can discover the post — but
only a reader who holds the decryption key can read the body. The
author sells or shares that key through **their own channel** (in
person, by a message, alongside a tip — the protocol does not care):
the commons stays free to read, and the protocol never enforces a
paywall, because the protocol never sees the key at all.

An encrypted post is a separate signed document, not a post: the post
format does not change, v1 posts verify exactly as before, and a
reader who never looks at encrypted posts sees nothing different. It
mirrors the post's trust model instead:

- the envelope is **signed with the author's Ed25519 key**, the same
  key that signs their posts, so a reader can check that the
  ciphertext really came from that author key;
- it has a **content ID** (``cs1-enc-<sha256>``) over its canonical
  form, so any alteration changes the address of the document;
- a node stores it **only after verification**, exactly like a post,
  and serves it at ``GET /encrypted/<cid>``; encrypted posts
  replicate over HTTP gossip like tip profiles do (see
  ``docs/ENCRYPTED_POSTS.md``).

Encryption is XSalsa20-Poly1305 (``nacl.secret.SecretBox``), the
authenticated-encryption primitive of the library the project already
depends on (PyNaCl); the browser mirror uses tweetnacl's ``secretbox``,
the same algorithm, so a post encrypted in Python decrypts in the
reader and vice versa (proved by ``scripts/encrypted_check.py``).
A fresh random 32-byte key is generated per post unless the author
supplies one; the key is 24-byte-nonce-prefixed inside the stored
ciphertext (``SecretBox.encrypt`` output), base64-encoded.

Honest limits, stated up front (see ``docs/ENCRYPTED_POSTS.md`` for
the full list):

- The signature proves the *author key* published this ciphertext.
  It does **not** prove the body is worth paying for, or that it is
  what the title promises — a reader buys the key on the author's
  reputation, like a sealed envelope with a label on it. The node
  cannot check the plaintext (it never sees it) and the protocol
  cannot refund a key.
- The title and tags are public. An author who needs the *existence*
  of a post hidden should not publish it at all.
- The key is shown to the author once, at creation, and never stored
  anywhere by this library or by a node. Lose the key and the body
  is unreadable forever — there is no recovery, because there is
  nobody to recover it from. A node that loses the envelope loses
  nothing else; the ciphertext is useless without the key, and the
  key is useless without the ciphertext.
- A wrong key, or a single flipped bit in the ciphertext, fails
  decryption outright (Poly1305 authentication): ``decrypt`` raises
  ``ValueError`` and never returns a garbled body.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import time
from dataclasses import dataclass, field

from nacl.secret import SecretBox
from nacl.utils import random as _random_bytes

from .identity import Identity
from .post import canonical_bytes

VERSION = 1
ALGORITHM = "xsalsa20-poly1305"
CID_PREFIX = "cs1-enc-"

#: A decryption key is 32 bytes (SecretBox key size).
KEY_BYTES = 32

#: Maximum decoded ciphertext (24-byte nonce + 16-byte MAC + body).
#: Same 1 MiB bound as the WebSocket gossip message limit: an
#: encrypted post is a post, not a file transfer.
MAX_CIPHERTEXT_BYTES = 1024 * 1024

#: SecretBox overhead on the wire: 24-byte nonce prefix + 16-byte MAC.
_OVERHEAD_BYTES = 24 + 16


def generate_key() -> bytes:
    """A fresh random 32-byte decryption key. Never stored, never sent."""
    return _random_bytes(KEY_BYTES)


def parse_key(text: str) -> bytes:
    """Parse a decryption key shared as hex (64 chars) or base64.

    Hex is the canonical sharing form (what the writer shows the
    author); base64 is accepted for convenience. Whitespace around
    the key is ignored. Raises ValueError for anything else — a
    31-byte key is not "close enough".
    """
    if not isinstance(text, str):
        raise ValueError("key must be text")
    cleaned = text.strip()
    if len(cleaned) == 2 * KEY_BYTES:
        try:
            key = bytes.fromhex(cleaned)
        except ValueError:
            raise ValueError("key is not valid hex") from None
        if len(key) == KEY_BYTES:
            return key
        raise ValueError("key must be 32 bytes")
    try:
        key = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(
            "key must be 64 hex characters or base64 of 32 bytes") from None
    if len(key) != KEY_BYTES:
        raise ValueError("key must be 32 bytes")
    return key


def key_to_hex(key: bytes) -> str:
    """The canonical sharing form of a key: 64 lowercase hex chars."""
    if len(key) != KEY_BYTES:
        raise ValueError("key must be 32 bytes")
    return key.hex()


def compute_cid(payload: dict) -> str:
    """Content ID of an encrypted post (without the signature field)."""
    digest = hashlib.sha256(canonical_bytes(payload)).hexdigest()
    return f"{CID_PREFIX}{digest}"


def encrypt_body(body: str, key: bytes, nonce: bytes | None = None) -> str:
    """Encrypt a plaintext body. Returns base64(nonce || box).

    ``key`` must be 32 bytes. The output is deterministic in format
    only — the nonce is random per call, so the same body encrypts
    differently every time. ``nonce`` is accepted only so tests and
    the cross-implementation check can pin a deterministic envelope;
    callers that pass one reuse it at their own risk (a reused
    nonce+key pair leaks the XOR of the two plaintexts).
    """
    if len(key) != KEY_BYTES:
        raise ValueError("key must be 32 bytes")
    if not isinstance(body, str) or not body.strip():
        raise ValueError("body must not be empty")
    if nonce is not None and len(nonce) != 24:
        raise ValueError("nonce must be 24 bytes")
    sealed = SecretBox(key).encrypt(body.encode("utf-8"), nonce)
    return base64.b64encode(sealed).decode("ascii")


def decrypt_body(ciphertext: str, key: bytes) -> str:
    """Decrypt a base64 envelope back to its plaintext body.

    Raises ValueError for a wrong key, a tampered ciphertext, a
    malformed envelope, or a body that is not valid UTF-8. It never
    returns a partially decrypted or garbled body.
    """
    if len(key) != KEY_BYTES:
        raise ValueError("key must be 32 bytes")
    try:
        sealed = base64.b64decode(ciphertext, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("ciphertext is not valid base64") from None
    if len(sealed) > MAX_CIPHERTEXT_BYTES:
        raise ValueError("ciphertext exceeds the 1 MiB limit")
    if len(sealed) <= _OVERHEAD_BYTES:
        raise ValueError("ciphertext too short to hold a body")
    try:
        plaintext = SecretBox(key).decrypt(sealed)
    except Exception:
        raise ValueError(
            "decryption failed — wrong key or tampered ciphertext") from None
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("decrypted body is not valid UTF-8") from None


@dataclass
class EncryptedPost:
    """A signed envelope whose body only key-holders can read.

    Created with :meth:`create` (which encrypts and signs locally)
    and rebuilt from the network with :meth:`from_dict` (which does
    NOT verify — call :meth:`verify` before trusting it). The key is
    returned by :meth:`create` alongside the envelope and is never
    part of the envelope itself.
    """

    author: str                      # author public key, hex
    title: str                       # plaintext teaser
    tags: list[str] = field(default_factory=list)  # plaintext
    algorithm: str = ALGORITHM
    ciphertext: str = ""             # base64(nonce || box)
    created_at: int = 0              # Unix timestamp, seconds
    signature: str = ""              # Ed25519 signature over the CID, hex
    cid: str = ""                    # cs1-enc-<sha256>, computed at creation

    # -- creation -----------------------------------------------------------
    @classmethod
    def create(cls, author: Identity, title: str, body: str,
               key: bytes | None = None,
               tags: list[str] | None = None,
               created_at: int | None = None,
               nonce: bytes | None = None) -> tuple["EncryptedPost", bytes]:
        """Author an encrypted post and sign it locally.

        Returns ``(envelope, key)``: the envelope is what gets
        published to a node; the key is what the author sells or
        shares through their own channel. Nothing is sent anywhere
        by this call, and the key never enters the envelope.
        ``nonce`` pins the encryption nonce (see :func:`encrypt_body`);
        omit it in normal use.
        """
        if not title.strip():
            raise ValueError("title must not be empty")
        if not body.strip():
            raise ValueError("body must not be empty")
        use_key = generate_key() if key is None else key
        if len(use_key) != KEY_BYTES:
            raise ValueError("key must be 32 bytes")
        post = cls(
            author=author.public_key_hex,
            title=title.strip(),
            tags=list(tags or []),
            algorithm=ALGORITHM,
            ciphertext=encrypt_body(body, use_key, nonce),
            created_at=int(created_at if created_at is not None else time.time()),
        )
        payload = post._unsigned_payload()
        post.cid = compute_cid(payload)
        post.signature = author.sign(post.cid.encode("utf-8")).hex()
        return post, use_key

    # -- serialisation ------------------------------------------------------
    def _unsigned_payload(self) -> dict:
        return {
            "version": VERSION,
            "author": self.author,
            "title": self.title,
            "tags": self.tags,
            "algorithm": self.algorithm,
            "ciphertext": self.ciphertext,
            "created_at": self.created_at,
        }

    def to_dict(self) -> dict:
        payload = self._unsigned_payload()
        payload["cid"] = self.cid
        payload["signature"] = self.signature
        return payload

    def to_json(self) -> str:
        import json
        return json.dumps(self.to_dict(), sort_keys=True, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "EncryptedPost":
        """Rebuild an envelope from a dict. Does NOT verify it — call verify()."""
        if not isinstance(data, dict):
            raise ValueError("encrypted post must be a JSON object")
        return cls(
            author=data["author"],
            title=data["title"],
            tags=list(data.get("tags") or []),
            algorithm=data.get("algorithm", ""),
            ciphertext=data["ciphertext"],
            created_at=int(data["created_at"]),
            signature=data.get("signature", ""),
            cid=data.get("cid", ""),
        )

    @classmethod
    def from_json(cls, raw: str) -> "EncryptedPost":
        import json
        return cls.from_dict(json.loads(raw))

    # -- decryption ---------------------------------------------------------
    def decrypt(self, key: bytes) -> str:
        """Decrypt this envelope's body with a 32-byte key.

        Raises ValueError for a wrong key or a tampered envelope.
        The envelope itself is untouched: decryption is local and
        read-only.
        """
        return decrypt_body(self.ciphertext, key)

    def decrypt_with_text(self, key_text: str) -> str:
        """Decrypt with a key shared as hex or base64 (see :func:`parse_key`)."""
        return self.decrypt(parse_key(key_text))

    # -- verification -------------------------------------------------------
    def verify(self) -> bool:
        """Full verification: well-formed envelope, hash matches CID,
        signature matches the author key. Returns False for *any*
        failure.

        A node or reader must reject an envelope that fails — same
        rule as for posts. Note what this does NOT prove: that the
        body is worth paying for, or that it matches the title (see
        the module docstring). Verification also never decrypts: the
        node checks the envelope, never the plaintext.
        """
        if not isinstance(self.cid, str) or not self.cid \
                or not isinstance(self.signature, str) \
                or not self.signature:
            return False
        if not self.cid.startswith(CID_PREFIX):
            return False
        if self.algorithm != ALGORITHM:
            return False
        if not isinstance(self.title, str) or not self.title.strip():
            return False
        if not isinstance(self.tags, list) or not all(
                isinstance(t, str) for t in self.tags):
            return False
        if not isinstance(self.created_at, int) or self.created_at < 0:
            return False
        if not isinstance(self.ciphertext, str) or not self.ciphertext:
            return False
        try:
            sealed = base64.b64decode(self.ciphertext, validate=True)
        except (binascii.Error, ValueError):
            return False
        if len(sealed) > MAX_CIPHERTEXT_BYTES or len(sealed) <= _OVERHEAD_BYTES:
            return False
        if not isinstance(self.author, str) or len(self.author) != 64:
            return False
        try:
            bytes.fromhex(self.author)
            bytes.fromhex(self.signature)
        except (ValueError, TypeError):
            return False
        if compute_cid(self._unsigned_payload()) != self.cid:
            return False  # content was altered after addressing
        try:
            author_key = bytes.fromhex(self.author)
            signature = bytes.fromhex(self.signature)
        except (ValueError, TypeError):
            return False
        return Identity.verify(author_key, self.cid.encode("utf-8"),
                               signature)

    @property
    def pseudonym(self) -> str:
        return f"anon-{self.author[:12]}"

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (f"EncryptedPost({self.cid[:22]}..., {self.pseudonym}, "
                f"{self.title!r})")
