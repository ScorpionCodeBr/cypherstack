"""TLS for volunteer nodes.

CypherStack posts are self-verifying — a signature, not a transport,
is what makes a post trustworthy — but plain HTTP still lets anyone on
the path watch *who* reads *what*, and lets a network attacker learn
which posts a node holds. TLS fixes the transport half of that: it
hides traffic from observers. It does not hide a post's existence
from the node that stores it; see ``docs/ANONYMITY.md``.

Two ways to run a node over TLS (see ``docs/TLS.md`` for the guide):

1. **Reverse proxy (recommended for public nodes).** Keep the node
   on ``127.0.0.1`` and put Caddy or nginx in front; the proxy
   terminates TLS with a publicly trusted certificate (Let's Encrypt
   via Caddy is automatic). The node itself does not change.
2. **Built-in TLS.** Pass ``--tls-cert`` and ``--tls-key`` to
   ``scripts/run_node.py`` (or ``tls_cert`` / ``tls_key`` to
   :class:`~cypherstack.node.VolunteerNode`); the node serves HTTPS
   directly. Useful for private or gossip-only nodes. A self-signed
   certificate can be generated with :func:`generate_self_signed_cert`
   — peers that gossip with such a node need its certificate as a
   trust anchor (``--tls-cafile``).

Standard library only: no new dependency. Self-signed certificates
are generated with the ``openssl`` command-line tool when present.
"""

from __future__ import annotations

import os
import ssl
import subprocess
from pathlib import Path

#: TLS 1.2 is the floor. TLS 1.0/1.1 are broken and TLS 1.3 is used
#: whenever both sides support it.
MIN_TLS_VERSION = ssl.TLSVersion.TLSv1_2


def load_server_context(certfile: str | Path,
                        keyfile: str | Path) -> ssl.SSLContext:
    """Build a server-side TLS context from a certificate + key.

    Raises :class:`FileNotFoundError` when either file is missing and
    :class:`ssl.SSLError` when either file is not a usable PEM pair.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = MIN_TLS_VERSION
    context.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))
    return context


def load_client_context(cafile: str | Path | None = None) -> ssl.SSLContext:
    """Build a client-side TLS context that verifies the peer.

    By default the system trust store is used, so a node with a
    publicly trusted certificate (e.g. via a reverse proxy) verifies
    with no extra configuration. Pass ``cafile`` to trust a specific
    certificate instead — that is how a node gossips with a peer that
    uses a self-signed certificate: the peer's certificate *is* the
    trust anchor. Hostname verification is always on; there is no
    "trust everything" mode, because that would be worse than plain
    HTTP (it would look secure while a middlebox reads everything).
    """
    # create_default_context, never a bare PROTOCOL_TLS_CLIENT: the
    # bare constructor verifies against an *empty* trust store (no
    # load_default_certs), so every https peer with a publicly
    # trusted certificate failed — HTTPS was broken for exactly the
    # recommended reverse-proxy setup, and only the cafile path the
    # tests exercised worked (rigorous-client review, 2026-12-17).
    # With a cafile, create_default_context trusts that file instead
    # of the system store; without one it loads the system store
    # (honouring SSL_CERT_FILE/SSL_CERT_DIR, as OpenSSL does).
    context = ssl.create_default_context(
        cafile=str(cafile) if cafile is not None else None)
    context.minimum_version = MIN_TLS_VERSION
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def generate_self_signed_cert(certfile: str | Path, keyfile: str | Path,
                              hostname: str = "localhost",
                              days: int = 365) -> None:
    """Generate a self-signed certificate for ``hostname`` with openssl.

    The certificate covers ``hostname`` and ``127.0.0.1``, so it works
    for a node serving on localhost either way. The private key is
    written with mode ``0o600``. A self-signed certificate proves
    nothing about *who* runs the node — it only encrypts the transport
    — so it is right for private gossip between nodes whose operators
    exchanged the certificate out of band, and wrong for a public
    reader-facing node (use a reverse proxy with a public certificate
    for that; see ``docs/TLS.md``).

    Raises :class:`RuntimeError` when the ``openssl`` tool is missing
    or the command fails.
    """
    certfile, keyfile = Path(certfile), Path(keyfile)
    if not _openssl_available():
        raise RuntimeError(
            "openssl is required to generate a self-signed certificate "
            "but was not found on PATH; install OpenSSL or provide "
            "--tls-cert/--tls-key from another source.")
    cmd = [
        "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", str(keyfile), "-out", str(certfile),
        "-days", str(days), "-nodes",
        "-subj", f"/CN={hostname}",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"openssl failed to generate a certificate: "
            f"{result.stderr.strip()}")
    os.chmod(keyfile, 0o600)


def _openssl_available() -> bool:
    from shutil import which
    return which("openssl") is not None


def is_loopback_host(host: str) -> bool:
    """True for addresses that only ever reach this machine."""
    import ipaddress

    name = (host or "").strip().lower().rstrip(".")
    if name == "localhost":
        return True
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return address.is_loopback or bool(mapped and mapped.is_loopback)
