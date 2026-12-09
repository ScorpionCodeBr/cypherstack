"""Tests for node TLS (v0.2): built-in HTTPS, verified gossip, and the
self-signed certificate helper.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import http.client
import json
import shutil
import socket
import ssl
import tempfile
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

import pytest

from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode, publish_post
from cypherstack.post import Post
from cypherstack.tls import (generate_self_signed_cert, is_loopback_host,
                             load_client_context, load_server_context)

OPENSSL = shutil.which("openssl") is not None
needs_openssl = pytest.mark.skipif(not OPENSSL,
                                   reason="openssl CLI not available")


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def cert_pair(tmp_path):
    """A self-signed localhost certificate (DNS + 127.0.0.1 SANs)."""
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    generate_self_signed_cert(cert, key)
    return cert, key


@pytest.fixture()
def author():
    return Identity.generate()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def test_is_loopback_host():
    assert is_loopback_host("127.0.0.1")
    assert is_loopback_host("::1")
    assert is_loopback_host("localhost")
    assert not is_loopback_host("0.0.0.0")
    assert not is_loopback_host("203.0.113.10")


@needs_openssl
def test_generate_self_signed_cert(cert_pair):
    cert, key = cert_pair
    assert cert.exists() and key.exists()
    # The private key must not be world-readable.
    assert (key.stat().st_mode & 0o777) == 0o600
    context = load_server_context(cert, key)
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2


@needs_openssl
def test_generate_self_signed_cert_missing_openssl(tmp_path, monkeypatch):
    monkeypatch.setattr("cypherstack.tls._openssl_available", lambda: False)
    with pytest.raises(RuntimeError, match="openssl"):
        generate_self_signed_cert(tmp_path / "c.pem", tmp_path / "k.pem")


def test_load_server_context_missing_files(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_server_context(tmp_path / "nope.pem", tmp_path / "nope.key")


def test_node_rejects_half_a_tls_config(tmp_path):
    with pytest.raises(ValueError, match="together"):
        VolunteerNode("n", tmp_path, tls_cert="cert.pem")
    with pytest.raises(ValueError, match="together"):
        VolunteerNode("n", tmp_path, tls_key="key.pem")


# ---------------------------------------------------------------------------
# A TLS node, end to end
# ---------------------------------------------------------------------------

@needs_openssl
def test_tls_node_serves_https_and_reports_tls(cert_pair, tmp_path):
    cert, key = cert_pair
    node = VolunteerNode("tls-node", tmp_path / "data", port=_free_port(),
                         tls_cert=cert, tls_key=key)
    assert node.tls_enabled
    assert node.base_url.startswith("https://127.0.0.1:")
    try:
        node.serve()
        context = load_client_context(cafile=cert)
        with urlopen(f"{node.base_url}/info", context=context,
                     timeout=5) as resp:
            info = json.loads(resp.read().decode("utf-8"))
        assert info["tls"] is True
        assert info["node"] == "tls-node"
    finally:
        node.stop()


@needs_openssl
def test_plain_http_node_reports_no_tls(tmp_path):
    node = VolunteerNode("plain-node", tmp_path / "data", port=_free_port())
    assert not node.tls_enabled
    assert node.base_url.startswith("http://127.0.0.1:")
    try:
        node.serve()
        with urlopen(f"{node.base_url}/info", timeout=5) as resp:
            info = json.loads(resp.read().decode("utf-8"))
        assert info["tls"] is False
    finally:
        node.stop()


@needs_openssl
def test_plain_http_request_to_tls_node_fails(cert_pair, tmp_path):
    cert, key = cert_pair
    node = VolunteerNode("tls-node", tmp_path / "data", port=_free_port(),
                         tls_cert=cert, tls_key=key)
    try:
        node.serve()
        # A plaintext request to a TLS socket cannot complete a
        # handshake; the server closes the connection.
        with pytest.raises(Exception):
            urlopen(f"http://127.0.0.1:{node.port}/info", timeout=5)
    finally:
        node.stop()


@needs_openssl
def test_publish_and_gossip_over_https(cert_pair, tmp_path, author):
    cert, key = cert_pair
    # Both nodes share the test certificate; each trusts it as its CA.
    a = VolunteerNode("a", tmp_path / "a", port=_free_port(),
                      tls_cert=cert, tls_key=key, tls_cafile=cert)
    b = VolunteerNode("b", tmp_path / "b", port=_free_port(),
                      tls_cert=cert, tls_key=key, tls_cafile=cert)
    try:
        a.serve()
        b.serve()
        post = Post.create(author, "Over TLS", "Encrypted on the wire.")
        assert publish_post(a.base_url, post, cafile=cert)
        assert a.get_post(post.cid) is not None
        b.add_peer(a.base_url)
        assert b.sync_with_peer(a.base_url) == 1
        assert b.get_post(post.cid).body == "Encrypted on the wire."
    finally:
        a.stop()
        b.stop()


@needs_openssl
def test_untrusted_https_peer_is_unreachable(cert_pair, tmp_path, author):
    """A self-signed peer the client does not trust is not silently
    downgraded to plaintext or to unverified TLS: sync returns 0 and
    publish returns False."""
    cert, key = cert_pair
    a = VolunteerNode("a", tmp_path / "a", port=_free_port(),
                      tls_cert=cert, tls_key=key)
    b = VolunteerNode("b", tmp_path / "b", port=_free_port())
    try:
        a.serve()
        b.serve()
        post = Post.create(author, "Untrusted", "Nobody should fetch this.")
        assert a.publish(post)
        assert b.sync_with_peer(a.base_url) == 0
        assert b.get_post(post.cid) is None
        assert publish_post(a.base_url, post) is False
    finally:
        a.stop()
        b.stop()


@needs_openssl
def test_gossip_falls_back_to_plain_http_for_http_peers(tmp_path, author):
    """TLS support must not break the existing plain-HTTP network."""
    a = VolunteerNode("a", tmp_path / "a", port=_free_port())
    b = VolunteerNode("b", tmp_path / "b", port=_free_port())
    try:
        a.serve()
        b.serve()
        post = Post.create(author, "Plain", "Still works.")
        assert publish_post(a.base_url, post)
        b.add_peer(a.base_url)
        assert b.sync_with_peer(a.base_url) == 1
    finally:
        a.stop()
        b.stop()
