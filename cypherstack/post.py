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

Verification is strict about *form*, not just cryptography (internal
adversarial review 2026-12-15, F1/F8/F9): exactly the fields above,
``version == 1``, the author key and signature in canonical lowercase
hex, bounded title/body/tags, and a ``created_at`` that is neither
negative nor absurdly in the future. Without the form checks the same
key had several textual "identities" (uppercase, spaced hex) that
evaded reader-side blocking, a post could be megabytes of tags, and a
post dated in the year 33658 verified, pinned itself to the top of
every feed, and crashed the pages that tried to render its date.
"""

from __future__ import annotations

import hashlib
import heapq
import json
import re
import time
from dataclasses import dataclass, field

from .identity import Identity

VERSION = 1
CID_PREFIX = "cs1-"

#: Hard size limits (F1). A post is an essay, not a file transfer:
#: these bounds are part of verification, so no node is ever asked to
#: store, hash, index, or gossip an unbounded document. The same
#: title/tag limits apply to encrypted envelopes (see encrypted.py).
MAX_TITLE_CHARS = 300
MAX_BODY_BYTES = 256 * 1024
MAX_TAGS = 20
MAX_TAG_CHARS = 64

#: How far in the future an author-asserted timestamp may be before a
#: document is refused (F8). One day absorbs honest clock skew and
#: timezone confusion; it does not let a post (or a tip profile) pin
#: itself to the top of a feed — or fix payment addresses — for years.
#: A document dated further ahead is refused *for now*: gossip will
#: offer it again, and it verifies once real time catches up.
MAX_FUTURE_SKEW_SECONDS = 86_400

_AUTHOR_RE = re.compile(r"^[0-9a-f]{64}$")
_SIGNATURE_RE = re.compile(r"^[0-9a-f]{128}$")
_CID_RE = re.compile(r"^cs1-[0-9a-f]{64}$")

#: The exact wire fields of a post (docs/SPEC.md §2). Anything else —
#: a missing field, an extra field, a different version — is not a
#: v1 post and is refused, never silently normalised.
POST_FIELDS = frozenset({
    "version", "author", "title", "body", "tags", "created_at",
    "cid", "signature",
})


def canonical_bytes(payload: dict) -> bytes:
    """Deterministic serialisation: sorted keys, no whitespace, UTF-8."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def compute_cid(payload: dict) -> str:
    """Content ID of a post body (without the signature field)."""
    digest = hashlib.sha256(canonical_bytes(payload)).hexdigest()
    return f"{CID_PREFIX}{digest}"


# -- shared form validation (posts, envelopes, tips, directories) ----------

def is_canonical_author(value: object) -> bool:
    """True for an author key in canonical form: 64 lowercase hex."""
    return isinstance(value, str) and _AUTHOR_RE.match(value) is not None


def is_canonical_signature(value: object) -> bool:
    """True for a signature in canonical form: 128 lowercase hex."""
    return isinstance(value, str) and _SIGNATURE_RE.match(value) is not None


def is_canonical_cid(value: object) -> bool:
    """True for a post CID in canonical form: ``cs1-`` + 64 lowercase hex."""
    return isinstance(value, str) and _CID_RE.match(value) is not None


def normalize_author_hex(value: object) -> str | None:
    """Canonical author hex for user/reader input, or None if invalid.

    Readers paste keys with capitals or stray spaces; following or
    blocking must land on the same identity the author publishes
    under, so input is normalised (whitespace removed, lowercased)
    and then required to be canonical. Documents on the wire get no
    such leniency — see :func:`is_canonical_author`.
    """
    if not isinstance(value, str):
        return None
    cleaned = "".join(value.split()).lower()
    return cleaned if _AUTHOR_RE.match(cleaned) else None


def is_sane_timestamp(value: object, now: int | None = None) -> bool:
    """True for a real integer timestamp in [0, now + skew] (F8).

    Booleans, floats, and numeric strings are not timestamps, however
    coercible they look: accepting them made the wire form malleable
    (F9). ``now`` is injectable so tests and the peer directory can
    verify against a stated clock.
    """
    if not isinstance(value, int) or isinstance(value, bool):
        return False
    current = int(now if now is not None else time.time())
    return 0 <= value <= current + MAX_FUTURE_SKEW_SECONDS


def is_utf8_text(value: object) -> bool:
    """True for a string encodable as UTF-8 (no unpaired surrogates).

    ``json.loads`` happily accepts ``"\\ud800"``, a lone surrogate
    that is not a Unicode character and cannot be encoded as UTF-8.
    Left unchecked it reached ``canonical_bytes``/the body size check
    inside ``verify()`` and raised UnicodeEncodeError instead of
    returning False, so one unauthenticated poison document could
    abort a whole sync/gossip loop whose callers trust verify() not
    to raise. Every free-text field is therefore required to be real
    UTF-8 text before anything hashes or measures it.
    """
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def valid_title(title: object) -> bool:
    return (is_utf8_text(title) and bool(title.strip())
            and len(title) <= MAX_TITLE_CHARS)


def valid_tags(tags: object) -> bool:
    """Bounded tag list: at most MAX_TAGS unique, non-blank, short tags."""
    if not isinstance(tags, list) or len(tags) > MAX_TAGS:
        return False
    seen: set[str] = set()
    for tag in tags:
        if not is_utf8_text(tag) or not tag.strip() \
                or len(tag) > MAX_TAG_CHARS or tag in seen:
            return False
        seen.add(tag)
    return True


#: Unknown keys named in a check_exact_fields refusal. The sender
#: chooses how many unknown keys a document carries (500,000 keys
#: once built a 5.4 MB error message and took seconds sorting and
#: joining them), so the refusal names a bounded sample and counts
#: the rest — an error message is not a place to echo the attack.
_MAX_NAMED_UNKNOWN_FIELDS = 8
_MAX_NAMED_FIELD_CHARS = 80


def check_exact_fields(data: dict, fields: frozenset, what: str) -> None:
    """Raise ValueError unless ``data`` has exactly ``fields`` (F9).

    The verdict is exact however many keys the document carries;
    only the *message* is bounded (see
    ``_MAX_NAMED_UNKNOWN_FIELDS``). Ordinary documents — a handful
    of short unknown keys — get the same message as always.
    """
    missing = sorted(field for field in fields if field not in data)
    extra_count = len(data) - (len(fields) - len(missing))
    if missing or extra_count:
        named = ""
        if extra_count:
            # One linear pass keeping a bounded sample; the full
            # unknown set is never built, sorted, or joined.
            unknown = (key for key in data if key not in fields)
            try:
                sample = heapq.nsmallest(
                    _MAX_NAMED_UNKNOWN_FIELDS, unknown)
            except TypeError:  # mixed key types, never from JSON
                sample = heapq.nsmallest(
                    _MAX_NAMED_UNKNOWN_FIELDS,
                    (key for key in data if key not in fields),
                    key=repr)
            sample = [
                key if not isinstance(key, str)
                or len(key) <= _MAX_NAMED_FIELD_CHARS
                else key[:_MAX_NAMED_FIELD_CHARS - 3] + "..."
                for key in sample]
            named = f"; unknown {sample}"
            if extra_count > len(sample):
                named += f" and {extra_count - len(sample)} more"
        raise ValueError(
            f"{what} must have exactly the fields {sorted(fields)}"
            + (f"; missing {missing}" if missing else "")
            + named)


def loads_strict_json(raw: str) -> object:
    """json.loads refusing duplicate keys and unpaired surrogates.

    With plain ``json.loads`` a duplicated key silently keeps the
    last value, so two parsers can disagree about which author or
    timestamp a document carried. A signed document gets one reading.
    Plain ``json.loads`` also accepts lone surrogates (``"\\ud800"``)
    in any key or string; those are not UTF-8 text (see
    :func:`is_utf8_text`) and are refused here with ValueError, the
    same clean refusal as malformed JSON, so no document built from
    the wire can carry text that later crashes hashing. Documents
    built some other way are still caught by ``verify()``.

    Nesting depth is the sender's choice too, and ``json.loads``
    itself recurses: a ~200 KB document nested 100,000 deep — far
    under every ingress byte cap — raised ``RecursionError``, which
    no caller catches (they all catch ``ValueError`` and friends),
    so one cheap document killed a request thread outright, aborted
    a whole sync round over one hostile peer listing, and bricked
    startup over one planted file. Depth the parser cannot hold is
    refused here as ``ValueError``, the same clean refusal as
    malformed JSON, without echoing the input. Every document that
    parsed before parses identically; only the crash became a
    refusal.
    """
    def no_duplicates(pairs: list) -> dict:
        obj: dict = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON key: {key!r}")
            obj[key] = value
        return obj

    try:
        parsed = json.loads(raw, object_pairs_hook=no_duplicates)
    except RecursionError:
        raise ValueError(
            "JSON is nested too deeply to parse; documents in this "
            "protocol are flat") from None
    # Iterative walk: nesting depth is the sender's choice, so this
    # must not add a recursion limit of its own.
    stack = [parsed]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if not is_utf8_text(item):
                raise ValueError(
                    "JSON text contains an unpaired surrogate; "
                    "documents must be valid UTF-8 text")
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return parsed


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
    version: int = VERSION           # wire version; only 1 verifies

    # -- creation -----------------------------------------------------------
    @classmethod
    def create(cls, author: Identity, title: str, body: str,
               tags: list[str] | None = None,
               created_at: int | None = None) -> "Post":
        """Author a post and sign it locally. Nothing is sent anywhere."""
        if not isinstance(title, str) or not title.strip():
            raise ValueError("title must not be empty")
        if not is_utf8_text(title):
            raise ValueError("title must be valid UTF-8 text")
        if len(title.strip()) > MAX_TITLE_CHARS:
            raise ValueError(f"title exceeds {MAX_TITLE_CHARS} characters")
        if not isinstance(body, str) or not body.strip():
            raise ValueError("body must not be empty")
        if not is_utf8_text(body):
            raise ValueError("body must be valid UTF-8 text")
        if len(body.encode("utf-8")) > MAX_BODY_BYTES:
            raise ValueError(f"body exceeds {MAX_BODY_BYTES} bytes")
        clean_tags = list(tags or [])
        if not valid_tags(clean_tags):
            raise ValueError(
                f"tags must be at most {MAX_TAGS} unique non-blank "
                f"strings of at most {MAX_TAG_CHARS} characters")
        stamp = int(created_at if created_at is not None else time.time())
        if not is_sane_timestamp(stamp):
            raise ValueError(
                "created_at must be a Unix timestamp not more than "
                f"{MAX_FUTURE_SKEW_SECONDS} seconds in the future")
        post = cls(
            author=author.public_key_hex,
            title=title.strip(),
            body=body,
            created_at=stamp,
            tags=clean_tags,
        )
        payload = post._unsigned_payload()
        post.cid = compute_cid(payload)
        post.signature = author.sign(post.cid.encode("utf-8")).hex()
        return post

    # -- serialisation ------------------------------------------------------
    def _unsigned_payload(self) -> dict:
        return {
            "version": self.version,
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
        """Rebuild a post from a dict. Does NOT verify it — call verify().

        The *form* is strict (F9): exactly the spec fields, real
        types, no coercion. A float or string ``created_at``, a
        ``version`` other than the integer 1, or an unknown field
        raises ValueError here instead of being silently repaired.
        """
        if not isinstance(data, dict):
            raise ValueError("post must be a JSON object")
        check_exact_fields(data, POST_FIELDS, "post")
        if not isinstance(data["created_at"], int) \
                or isinstance(data["created_at"], bool):
            raise ValueError("created_at must be an integer")
        if not isinstance(data["tags"], list):
            raise ValueError("tags must be a list")
        return cls(
            author=data["author"],
            title=data["title"],
            body=data["body"],
            created_at=data["created_at"],
            tags=list(data["tags"]),
            signature=data["signature"],
            cid=data["cid"],
            version=data["version"],
        )

    @classmethod
    def from_json(cls, raw: str) -> "Post":
        return cls.from_dict(loads_strict_json(raw))

    # -- verification -------------------------------------------------------
    def verify(self, now: int | None = None) -> bool:
        """Full verification: canonical form, size and time bounds,
        hash matches CID, signature matches author.

        Returns False for *any* failure: wrong hash, bad signature,
        malformed or non-canonical keys, oversized fields, a
        timestamp outside the sane window. A node or reader must
        reject a post that fails.
        """
        if self.version != VERSION or isinstance(self.version, bool):
            return False
        if not is_canonical_cid(self.cid) \
                or not is_canonical_signature(self.signature) \
                or not is_canonical_author(self.author):
            return False
        if not valid_title(self.title) or not valid_tags(self.tags):
            return False
        if not is_utf8_text(self.body) or not self.body.strip() \
                or len(self.body.encode("utf-8")) > MAX_BODY_BYTES:
            return False
        if not is_sane_timestamp(self.created_at, now):
            return False
        try:
            cid = compute_cid(self._unsigned_payload())
        except UnicodeEncodeError:
            return False  # malformed text: refuse, never raise
        if cid != self.cid:
            return False  # content was altered after addressing
        author_key = bytes.fromhex(self.author)
        signature = bytes.fromhex(self.signature)
        return Identity.verify(author_key, self.cid.encode("utf-8"), signature)

    @property
    def pseudonym(self) -> str:
        return f"anon-{self.author[:12]}"

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Post({self.cid[:18]}..., {self.pseudonym}, {self.title!r})"
