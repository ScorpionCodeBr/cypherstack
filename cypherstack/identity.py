"""Pseudonymous identities.

An identity is an Ed25519 keypair generated locally, on the author's own
machine, and never sent anywhere. The public key *is* the identity: it is
the byline, the follow handle, and the address other readers subscribe to.

No email. No name. No registration. No server ever sees the private key.

The pseudonym is derived from the public key (``anon-<first 12 hex chars>``)
so that a reader can recognise a returning author without knowing anything
about who they are offline. Same key, same pseudonym, every time — that is
the whole reputation system. Lose the key and the pseudonym is gone with
it; there is no password reset, because there is nobody to reset it with.
"""

from __future__ import annotations

import hashlib
import secrets

from nacl.public import PrivateKey as _NaClPrivateKey  # noqa: F401  (re-exported for clarity)
from nacl.signing import SigningKey, VerifyKey
from nacl.exceptions import BadSignatureError

# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------


class Identity:
    """A locally generated Ed25519 identity.

    ``private_key`` is 32 bytes of secret material. Keep it like a diary
    key: anyone who holds it can publish as you. ``public_key`` is 32 bytes
    that may be shared freely — it is your public face.
    """

    def __init__(self, signing_key: SigningKey) -> None:
        self._signing_key = signing_key
        self._verify_key = signing_key.verify_key

    # -- creation -----------------------------------------------------------
    @classmethod
    def generate(cls) -> "Identity":
        """Generate a fresh random identity. Nothing leaves this machine."""
        return cls(SigningKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> "Identity":
        """Deterministic identity from a 32-byte seed (e.g. a saved backup)."""
        if len(seed) != 32:
            raise ValueError("seed must be exactly 32 bytes")
        return cls(SigningKey(seed))

    @classmethod
    def from_private_hex(cls, hex_key: str) -> "Identity":
        """Restore an identity from its hex-encoded private key."""
        raw = bytes.fromhex(hex_key)
        if len(raw) != 32:
            raise ValueError("private key must be 32 bytes (64 hex chars)")
        return cls.from_seed(raw)

    @classmethod
    def from_mnemonic_seed(cls, phrase: str) -> "Identity":
        """Derive an identity from any passphrase (SHA-256 of the phrase).

        Convenience for humans; a long random passphrase is far better than
        a short one. This is a v0.1 helper, not a key-derivation standard.
        """
        seed = hashlib.sha256(phrase.encode("utf-8")).digest()
        return cls.from_seed(seed)

    # -- public face --------------------------------------------------------
    @property
    def public_key(self) -> bytes:
        return bytes(self._verify_key)

    @property
    def public_key_hex(self) -> str:
        return self.public_key.hex()

    @property
    def private_key_hex(self) -> str:
        """Hex-encoded private key. Treat as a secret; never publish it."""
        return bytes(self._signing_key).hex()

    @property
    def pseudonym(self) -> str:
        """Human-recognisable handle derived only from the public key."""
        return f"anon-{self.public_key_hex[:12]}"

    @property
    def fingerprint(self) -> str:
        """Short fingerprint readers can compare out-of-band."""
        return hashlib.sha256(self.public_key).hexdigest()[:16]

    # -- crypto -------------------------------------------------------------
    def sign(self, message: bytes) -> bytes:
        """Sign arbitrary bytes. The signature is 64 bytes."""
        return bytes(self._signing_key.sign(message).signature)

    @staticmethod
    def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Verify a signature against a public key. Never raises."""
        try:
            VerifyKey(public_key).verify(message, signature)
            return True
        except (BadSignatureError, ValueError):
            return False

    # -- serialisation ------------------------------------------------------
    def export_private(self) -> str:
        """Backup string: the private key in hex. Store it offline."""
        return self.private_key_hex

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Identity({self.pseudonym})"


def random_seed() -> bytes:
    """32 bytes of OS randomness, for ``Identity.from_seed``."""
    return secrets.token_bytes(32)
