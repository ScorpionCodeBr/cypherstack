"""Tor onion-service support for volunteer nodes.

CypherStack is designed to be Tor-friendly: posts are signed, so the
transport never has to be trusted, and a node never logs who connects.
Running a node as a Tor onion service is the strongest version of
that: the node's real IP address never appears anywhere, readers and
peers reach it only through the Tor network, and no exit node is
involved at all — onion services are end-to-end encrypted by Tor
itself, so plain HTTP *inside* the onion circuit is already private.

What this module does (standard library only, no new dependency):

- Detects ``.onion`` peer addresses, so the node knows when a peer
  can only be reached through Tor.
- Speaks SOCKS5 (RFC 1928, no-auth) to a local Tor daemon — the same
  protocol Tor Browser and ``curl --socks5-hostname`` use — and
  tunnels HTTP(S) requests through it. The ``.onion`` name is sent to
  the proxy, never to a clearnet DNS resolver.
- Fails closed: a ``.onion`` peer with no proxy configured is
  unreachable (sync returns 0, publish returns False), never silently
  resolved or downgraded.

What it does NOT do, deliberately:

- It does not install, start, or configure Tor, and it does not talk
  to Tor's control port. The operator runs ``tor`` with a hidden
  service in ``torrc`` (see ``docs/TOR.md``) and passes
  ``--tor-proxy 127.0.0.1:9050`` to the node. Keeping Tor outside the
  library means the library never has to be trusted with a daemon
  that can de-anonymize its operator.
- It does not create the onion address. The operator reads it from
  Tor's ``hostname`` file and passes it as ``--onion-address`` so the
  node can advertise it in ``/info``.
- It does not authenticate the SOCKS5 proxy (Tor's SOCKS port takes
  no authentication on localhost). A proxy that demanded a password
  would fail the handshake rather than fall back to a direct
  connection.
"""

from __future__ import annotations

import http.client
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .tls import load_client_context

#: Tor's default SOCKS5 port. Only a default — pass the real one.
DEFAULT_TOR_SOCKS_PORT = 9050

#: SOCKS5 protocol version (RFC 1928).
_SOCKS_VERSION = 5
#: No-authentication-required method (RFC 1928 §3). Tor's SOCKS port
#: on localhost uses this; nothing else is offered.
_METHOD_NO_AUTH = 0x00
#: CONNECT command (RFC 1928 §4).
_CMD_CONNECT = 0x01
#: Address types (RFC 1928 §4).
_ATYP_IPV4 = 0x01
_ATYP_DOMAIN = 0x03
_ATYP_IPV6 = 0x04


class Socks5Error(OSError):
    """The SOCKS5 proxy refused the connection or misbehaved."""


def is_onion_host(host: str | None) -> bool:
    """True for a ``.onion`` hostname (case-insensitive).

    Tor onion addresses are 56 characters of base32 for v3 services;
    this check accepts any ``.onion`` host rather than enforcing the
    length, because a malformed name should fail at the proxy (or at
    Tor) with a clear error, not be silently treated as clearnet.
    """
    return bool(host) and host.lower().endswith(".onion")


def is_onion_url(url: str) -> bool:
    """True when ``url`` points at a ``.onion`` host."""
    try:
        return is_onion_host(urllib.parse.urlparse(url).hostname)
    except ValueError:
        return False


def parse_proxy(value: str) -> tuple[str, int]:
    """Parse a SOCKS5 proxy address of the form ``host:port``.

    Returns ``(host, port)``. Raises :class:`ValueError` on anything
    that is not a host and a port number — a bad proxy address is a
    configuration error at startup, not a silent no-proxy.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError("SOCKS5 proxy must be a 'host:port' string")
    value = value.strip()
    if value.startswith("["):  # IPv6 literal, e.g. [::1]:9050
        host, _, rest = value[1:].partition("]:")
        if not rest:
            raise ValueError(f"SOCKS5 proxy needs a port: {value!r}")
        port_text = rest
    else:
        host, sep, port_text = value.rpartition(":")
        if not sep or not host or ":" in host:
            raise ValueError(f"SOCKS5 proxy needs a 'host:port': {value!r}")
    try:
        port = int(port_text, 10)
    except ValueError:
        raise ValueError(f"SOCKS5 proxy port is not a number: {value!r}") from None
    if not 1 <= port <= 65535:
        raise ValueError(f"SOCKS5 proxy port out of range: {value!r}")
    return host, port


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    """Read exactly ``count`` bytes or raise :class:`Socks5Error`."""
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise Socks5Error("SOCKS5 proxy closed the connection")
        data += chunk
    return data


def socks5_connect(proxy_host: str, proxy_port: int,
                   host: str, port: int,
                   timeout: int = 10) -> socket.socket:
    """Open a TCP connection to ``host:port`` through a SOCKS5 proxy.

    Implements the RFC 1928 handshake with no authentication: greeting
    (``VER=5, NMETHODS=1, METHODS=[no-auth]``), then a CONNECT request
    carrying the target as a domain name — the proxy (Tor) resolves
    it, which is exactly what ``.onion`` needs, since no clearnet
    resolver can resolve it. Returns a connected socket; the caller
    owns it and must close it.

    Raises :class:`Socks5Error` when the proxy refuses, replies with
    an error code, or speaks anything other than SOCKS5, and
    :class:`socket.timeout` / :class:`OSError` when the proxy itself
    cannot be reached.
    """
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        # Greeting: version 5, one method, no authentication.
        sock.sendall(bytes([_SOCKS_VERSION, 1, _METHOD_NO_AUTH]))
        version, method = _recv_exact(sock, 2)
        if version != _SOCKS_VERSION:
            raise Socks5Error(
                f"proxy at {proxy_host}:{proxy_port} is not SOCKS5 "
                f"(version {version})")
        if method != _METHOD_NO_AUTH:
            raise Socks5Error(
                f"proxy at {proxy_host}:{proxy_port} requires "
                f"authentication (method {method:#x}); this library "
                f"only speaks no-auth SOCKS5, as Tor provides")
        # CONNECT request: version, command, reserved, address type,
        # then the target as a domain name (the proxy resolves it).
        target = host.encode("idna")
        if len(target) > 255:
            raise Socks5Error(f"target hostname too long for SOCKS5: {host!r}")
        sock.sendall(bytes([_SOCKS_VERSION, _CMD_CONNECT, 0x00, _ATYP_DOMAIN,
                            len(target)]) + target + port.to_bytes(2, "big"))
        version, reply, _reserved, atyp = _recv_exact(sock, 4)
        if version != _SOCKS_VERSION:
            raise Socks5Error(
                f"proxy at {proxy_host}:{proxy_port} is not SOCKS5 "
                f"(version {version})")
        if reply != 0x00:
            raise Socks5Error(
                f"SOCKS5 proxy refused CONNECT to {host}:{port} "
                f"(reply code {reply:#x})")
        # Bound address in the reply: skip it, the tunnel is open.
        if atyp == _ATYP_IPV4:
            _recv_exact(sock, 4 + 2)
        elif atyp == _ATYP_DOMAIN:
            length = _recv_exact(sock, 1)[0]
            _recv_exact(sock, length + 2)
        elif atyp == _ATYP_IPV6:
            _recv_exact(sock, 16 + 2)
        else:
            raise Socks5Error(
                f"SOCKS5 proxy returned unknown address type {atyp:#x}")
        return sock
    except BaseException:
        sock.close()
        raise


# -- HTTP(S) over a SOCKS5 tunnel -------------------------------------------
#
# urllib's handlers build http.client connections; these subclasses
# swap the plain TCP connect for a SOCKS5 CONNECT, then (for HTTPS)
# wrap the tunnel in TLS exactly as http.client would have.

class _Socks5HTTPConnection(http.client.HTTPConnection):
    """An HTTP connection whose TCP socket comes from a SOCKS5 proxy."""

    def __init__(self, host, port=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
                 proxy: tuple[str, int] | None = None, **kwargs):
        super().__init__(host, port, timeout=timeout, **kwargs)
        self._socks5_proxy = proxy

    def connect(self) -> None:
        proxy_host, proxy_port = self._socks5_proxy
        self.sock = socks5_connect(proxy_host, proxy_port,
                                   self.host, self.port,
                                   timeout=self.timeout)


class _Socks5HTTPSConnection(http.client.HTTPSConnection):
    """An HTTPS connection whose TCP socket comes from a SOCKS5 proxy,
    then wrapped in TLS (verified, hostname-checked) as usual."""

    def __init__(self, host, port=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
                 proxy: tuple[str, int] | None = None, **kwargs):
        super().__init__(host, port, timeout=timeout, **kwargs)
        self._socks5_proxy = proxy

    def connect(self) -> None:
        proxy_host, proxy_port = self._socks5_proxy
        sock = socks5_connect(proxy_host, proxy_port,
                              self.host, self.port,
                              timeout=self.timeout)
        if self._context is not None:
            self.sock = self._context.wrap_socket(
                sock, server_hostname=self.host)
        else:  # pragma: no cover - HTTPSConnection always sets a context
            self.sock = sock


class _Socks5HTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, proxy: tuple[str, int]):
        super().__init__()
        self._proxy = proxy

    def http_open(self, req):
        return self.do_open(_Socks5HTTPConnection, req, proxy=self._proxy)


class _Socks5HTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, proxy: tuple[str, int],
                 cafile: str | Path | None = None):
        super().__init__(context=load_client_context(cafile))
        self._proxy = proxy

    def https_open(self, req):
        return self.do_open(_Socks5HTTPSConnection, req,
                            context=self._context, proxy=self._proxy)


def build_tor_opener(proxy: tuple[str, int],
                     cafile: str | Path | None = None) -> urllib.request.OpenerDirector:
    """Build a urllib opener that tunnels every request through a
    SOCKS5 proxy (Tor). Use it only for ``.onion`` URLs — clearnet
    requests keep the normal opener, so a proxy outage cannot take
    the whole node offline.

    The opener installs an empty ProxyHandler on purpose: urllib
    otherwise reads ``http_proxy`` from the environment, which would
    hand the .onion name (and the request) to an unrelated HTTP
    proxy — exactly the leak Tor is meant to prevent.
    """
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _Socks5HTTPHandler(proxy), _Socks5HTTPSHandler(proxy, cafile))


def open_via_socks5(url: str, *, proxy: tuple[str, int],
                    cafile: str | Path | None = None,
                    timeout: int = 10,
                    data: bytes | None = None,
                    headers: dict[str, str] | None = None,
                    method: str | None = None):
    """Open ``url`` through a SOCKS5 proxy, returning a response object
    usable as a context manager (like :func:`urllib.request.urlopen`).

    The target hostname is sent to the proxy and resolved there — a
    ``.onion`` name never touches a clearnet DNS resolver. For
    ``https://`` URLs the TLS handshake happens *inside* the tunnel
    and the certificate is verified (system trust store, or
    ``cafile``), exactly as for a direct connection.
    """
    opener = build_tor_opener(proxy, cafile)
    req = urllib.request.Request(url, data=data,
                                 headers=headers or {}, method=method)
    return opener.open(req, timeout=timeout)


def open_onion_url(url: str, *, proxy: tuple[str, int] | None,
                   cafile: str | Path | None = None,
                   timeout: int = 10,
                   data: bytes | None = None,
                   headers: dict[str, str] | None = None,
                   method: str | None = None):
    """Open a ``.onion`` URL through Tor — or fail closed without one.

    Raises :class:`urllib.error.URLError` when no proxy is configured:
    a ``.onion`` name must never be handed to a clearnet resolver, so
    "no Tor" means "unreachable", never "try direct".
    """
    if proxy is None:
        raise urllib.error.URLError(
            f"cannot reach .onion address {url!r} without a Tor SOCKS5 "
            f"proxy (run tor and pass tor_proxy='127.0.0.1:9050'); "
            f"see docs/TOR.md")
    return open_via_socks5(url, proxy=proxy, cafile=cafile, timeout=timeout,
                           data=data, headers=headers, method=method)
