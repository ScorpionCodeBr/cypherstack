"""WebSocket transport for gossip (RFC 6455).

HTTP gossip works, but it is chatty: one sync round costs a request
for the CID list plus one request *per missing post*, and a new post
only reaches a peer on the next polling round. A WebSocket connection
carries the whole round in both directions at once — hello, have-lists,
posts, done — over a single connection, and it can stay open afterwards
so a node can *push* a fresh post to a subscriber the moment it is
published, instead of waiting for the next round.

Standard library only: no new dependency. This is a small, deliberate
subset of RFC 6455 — text frames (fragmented or not), ping/pong, and
the close handshake — which is everything gossip needs. It is not a
general-purpose WebSocket library and does not try to be one.

Security notes, kept short because they matter:

- Clients mask every frame they send, as the RFC requires; a server
  that receives an *unmasked* client frame treats it as a protocol
  error and closes the connection.
- A single message larger than ``MAX_MESSAGE_BYTES`` (1 MiB) is
  refused with close code 1009 — counted across *all fragments* of
  the message, not per frame (internal adversarial review
  2026-12-15, F3: six 900 KB fragments reassembled into a 5.4 MB
  message under a per-frame check). Posts are small JSON documents;
  a peer that tries to push a giant message is either broken or
  hostile, and either way the node does not need to hold it in
  memory.
- The transport proves nothing about a post. Every post received
  over a WebSocket still goes through ``store.put`` and is verified
  exactly like one received over HTTP — a forged post is dropped at
  the door, no matter who served it (see ``docs/SPEC.md`` §4).
- ``wss://`` verifies the peer's certificate (system trust store, or
  ``cafile`` for a self-signed peer), exactly like ``https://``
  gossip. A ``.onion`` peer is reached only through the configured
  Tor SOCKS5 proxy; without one it is unreachable by design — a
  ``.onion`` name is never handed to a clearnet resolver.
"""

from __future__ import annotations

import base64
import hashlib
import os
import socket
import ssl
import struct
from urllib.parse import urlparse

from .tls import load_client_context
from .tor import is_onion_host, socks5_connect

#: The fixed GUID every WebSocket handshake mixes into the accept key.
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

#: Largest single message a peer may send (1 MiB). Posts are small
#: JSON documents; anything bigger is refused, not buffered.
MAX_MESSAGE_BYTES = 1_048_576

#: How long a client waits for the 101 Switching Protocols reply.
HANDSHAKE_TIMEOUT = 10

# Frame opcodes (RFC 6455 §5.2).
_OP_CONTINUATION = 0x0
_OP_TEXT = 0x1
_OP_BINARY = 0x2
_OP_CLOSE = 0x8
_OP_PING = 0x9
_OP_PONG = 0xA

# Close codes (RFC 6455 §7.4).
CLOSE_NORMAL = 1000
CLOSE_GOING_AWAY = 1001
CLOSE_PROTOCOL_ERROR = 1002
CLOSE_MESSAGE_TOO_BIG = 1009


class WebSocketError(Exception):
    """A WebSocket handshake or framing failure."""


def compute_accept(key: str) -> str:
    """The Sec-WebSocket-Accept value for a client's Sec-WebSocket-Key."""
    digest = hashlib.sha1(
        (key.strip() + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise WebSocketError("connection closed mid-frame")
        data += chunk
    return data


class WebSocketConnection:
    """One WebSocket connection: framed text messages over a socket.

    ``mask`` must be True for a client (the RFC requires clients to
    mask every frame) and False for a server. The connection owns its
    socket and closes it on :meth:`close`.
    """

    def __init__(self, sock: socket.socket, *, mask: bool) -> None:
        self._sock = sock
        self._mask = mask
        self._closed = False
        self._close_sent = False

    # -- sending ---------------------------------------------------------
    def send_text(self, data: str) -> None:
        """Send one text message (UTF-8). Raises on a closed socket."""
        self._send_frame(_OP_TEXT, data.encode("utf-8"))

    def send_ping(self, payload: bytes = b"") -> None:
        """Send a ping. The peer's pong is consumed by ``recv_text``."""
        self._send_frame(_OP_PING, payload)

    def close(self, code: int = CLOSE_NORMAL) -> None:
        """Send a close frame (if not already sent) and close the socket."""
        if not self._close_sent:
            self._close_sent = True
            try:
                self._send_frame(_OP_CLOSE, struct.pack("!H", code))
            except (OSError, WebSocketError):
                pass  # the peer is already gone; just close locally
        self._closed = True
        try:
            self._sock.close()
        except OSError:
            pass

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        if self._closed:
            raise WebSocketError("send on a closed WebSocket")
        header = bytearray([0x80 | opcode])
        length = len(payload)
        mask_bit = 0x80 if self._mask else 0x00
        if length < 126:
            header.append(mask_bit | length)
        elif length < 65536:
            header.append(mask_bit | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(mask_bit | 127)
            header.extend(struct.pack("!Q", length))
        if self._mask:
            mask_key = os.urandom(4)
            header.extend(mask_key)
            payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        try:
            self._sock.sendall(bytes(header) + payload)
        except OSError as exc:
            raise WebSocketError(f"send failed: {exc}") from exc

    # -- receiving -------------------------------------------------------
    def recv_text(self, timeout: float | None = None) -> str | None:
        """Receive one text message, or None when the peer closed cleanly.

        Ping frames are answered with a pong automatically; pong frames
        are ignored; fragmented messages are reassembled. A binary
        frame or an unmasked client frame is a protocol error: the
        connection is closed with code 1002 and :class:`WebSocketError`
        is raised. A message over ``MAX_MESSAGE_BYTES`` is refused
        with code 1009.

        Raises :class:`TimeoutError` when ``timeout`` elapses with no
        complete message — callers that poll (for example a live
        subscriber checking a stop flag) use this to wake up.
        """
        self._sock.settimeout(timeout)
        fragments: list[bytes] = []
        total = 0
        try:
            while True:
                opcode, payload, fin = self._recv_frame()
                if opcode in (_OP_CLOSE, _OP_PING, _OP_PONG):
                    # Control frames are never fragmented and carry at
                    # most 125 bytes (RFC 6455 §5.5).
                    if not fin or len(payload) > 125:
                        self.close(CLOSE_PROTOCOL_ERROR)
                        raise WebSocketError("malformed control frame")
                    if opcode == _OP_CLOSE:
                        self.close()
                        return None
                    if opcode == _OP_PING:
                        self._send_frame(_OP_PONG, payload)
                    continue
                if opcode == _OP_BINARY:
                    self.close(CLOSE_PROTOCOL_ERROR)
                    raise WebSocketError("binary frames are not accepted")
                if opcode == _OP_TEXT:
                    if fragments:
                        self.close(CLOSE_PROTOCOL_ERROR)
                        raise WebSocketError(
                            "new message started before the previous "
                            "fragmented message finished")
                elif opcode == _OP_CONTINUATION:
                    if not fragments:
                        self.close(CLOSE_PROTOCOL_ERROR)
                        raise WebSocketError(
                            "continuation frame without a message")
                else:
                    self.close(CLOSE_PROTOCOL_ERROR)
                    raise WebSocketError(f"unknown opcode {opcode:#x}")
                total += len(payload)
                if total > MAX_MESSAGE_BYTES:
                    # The cap is on the reassembled message (F3), and
                    # it is enforced before buffering the fragment
                    # that crosses it.
                    self.close(CLOSE_MESSAGE_TOO_BIG)
                    raise WebSocketError(
                        f"message exceeds the {MAX_MESSAGE_BYTES}-byte "
                        "limit")
                fragments.append(payload)
                if fin:
                    return b"".join(fragments).decode("utf-8")
        except socket.timeout:
            raise TimeoutError("timed out waiting for a WebSocket message")
        except UnicodeDecodeError as exc:
            self.close(CLOSE_PROTOCOL_ERROR)
            raise WebSocketError("message is not valid UTF-8") from exc

    def _recv_frame(self) -> tuple[int, bytes, bool]:
        first, second = _recv_exact(self._sock, 2)
        fin = bool(first & 0x80)
        opcode = first & 0x0F
        masked = bool(second & 0x80)
        length = second & 0x7F
        if length == 126:
            length = struct.unpack("!H", _recv_exact(self._sock, 2))[0]
        elif length == 127:
            length = struct.unpack("!Q", _recv_exact(self._sock, 8))[0]
        if length > MAX_MESSAGE_BYTES:
            # Read nothing more: refuse at once, before buffering.
            self.close(CLOSE_MESSAGE_TOO_BIG)
            raise WebSocketError(
                f"frame of {length} bytes exceeds the "
                f"{MAX_MESSAGE_BYTES}-byte limit")
        if masked:
            mask_key = _recv_exact(self._sock, 4)
            if self._mask:
                # We are the client: a server must never mask its frames.
                self.close(CLOSE_PROTOCOL_ERROR)
                raise WebSocketError("server sent a masked frame")
        elif not self._mask:
            # We are the server: a client must mask every frame it
            # sends. An unmasked client frame is a protocol error.
            self.close(CLOSE_PROTOCOL_ERROR)
            raise WebSocketError("client sent an unmasked frame")
        payload = _recv_exact(self._sock, length) if length else b""
        if masked:
            payload = bytes(b ^ mask_key[i % 4]
                            for i, b in enumerate(payload))
        return opcode, payload, fin

    # -- context manager ---------------------------------------------------
    def __enter__(self) -> "WebSocketConnection":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


# -- client side ---------------------------------------------------------------

def client_connect(url: str, *, cafile: str | None = None,
                   tor_proxy: tuple[str, int] | None = None,
                   timeout: int = HANDSHAKE_TIMEOUT) -> WebSocketConnection:
    """Open a WebSocket connection to ``ws://`` or ``wss://`` ``url``.

    ``wss://`` wraps the socket in TLS and verifies the peer's
    certificate (system trust store, or ``cafile`` for a self-signed
    peer). A ``.onion`` host is reached only through ``tor_proxy``
    (a ``(host, port)`` SOCKS5 pair); without one it raises
    :class:`WebSocketError` instead of leaking the name to clearnet
    DNS. Raises :class:`WebSocketError` on any handshake failure.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("ws", "wss"):
        raise WebSocketError(
            f"not a WebSocket URL (expected ws:// or wss://): {url!r}")
    host = parsed.hostname
    if not host:
        raise WebSocketError(f"WebSocket URL has no host: {url!r}")
    port = parsed.port or (443 if parsed.scheme == "wss" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"

    try:
        if is_onion_host(host):
            if tor_proxy is None:
                raise WebSocketError(
                    f".onion peer {host!r} needs a Tor proxy; refusing "
                    "to resolve it on the clearnet")
            sock = socks5_connect(tor_proxy[0], tor_proxy[1],
                                  host, port, timeout=timeout)
        else:
            sock = socket.create_connection((host, port), timeout=timeout)
        if parsed.scheme == "wss":
            sock = load_client_context(cafile).wrap_socket(
                sock, server_hostname=host)
    except (OSError, ssl.SSLError) as exc:
        raise WebSocketError(f"could not connect to {url!r}: {exc}") from exc

    key = base64.b64encode(os.urandom(16)).decode("ascii")
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    ).encode("ascii")
    try:
        sock.settimeout(timeout)
        sock.sendall(request)
        response = _read_http_response(sock)
    except (OSError, WebSocketError) as exc:
        sock.close()
        raise WebSocketError(f"handshake with {url!r} failed: {exc}") from exc
    if not response.startswith(b"HTTP/1.1 101"):
        sock.close()
        raise WebSocketError(
            f"peer did not switch protocols: {response.splitlines()[0]!r}")
    headers = _parse_headers(response)
    accept = headers.get("sec-websocket-accept", "")
    if accept != compute_accept(key):
        sock.close()
        raise WebSocketError("peer returned a wrong Sec-WebSocket-Accept")
    return WebSocketConnection(sock, mask=True)


def _read_http_response(sock: socket.socket) -> bytes:
    """Read bytes until the end of the HTTP headers (``\\r\\n\\r\\n``)."""
    data = b""
    while b"\r\n\r\n" not in data:
        if len(data) > 8192:
            raise WebSocketError("handshake response headers too large")
        chunk = sock.recv(4096)
        if not chunk:
            raise WebSocketError("connection closed during handshake")
        data += chunk
    return data


def _parse_headers(response: bytes) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in response.decode("iso-8859-1").split("\r\n")[1:]:
        if not line or ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()
    return headers


# -- server side ---------------------------------------------------------------

def server_accept(handler) -> WebSocketConnection | None:
    """Accept a WebSocket upgrade on a ``BaseHTTPRequestHandler``.

    Returns a server-side connection, or None when the request is not
    a valid WebSocket upgrade (wrong method is the caller's problem —
    call this only from ``do_GET`` — missing ``Upgrade`` header, no
    ``Sec-WebSocket-Key``, or a version other than 13). The caller
    sends its own error response when this returns None.

    The 101 response is written straight to the raw socket: after the
    upgrade, the handler's buffered writers must not be used again
    for this connection.
    """
    headers = handler.headers
    upgrade = (headers.get("Upgrade") or "").lower()
    connection = (headers.get("Connection") or "").lower()
    key = headers.get("Sec-WebSocket-Key")
    version = (headers.get("Sec-WebSocket-Version") or "").strip()
    if (upgrade != "websocket" or "upgrade" not in connection
            or not key or version != "13"):
        return None
    response = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {compute_accept(key)}\r\n"
        "\r\n"
    ).encode("ascii")
    try:
        handler.connection.sendall(response)
    except OSError as exc:
        raise WebSocketError(f"could not send 101 response: {exc}") from exc
    return WebSocketConnection(handler.connection, mask=False)


def is_websocket_request(handler) -> bool:
    """True when the request looks like a WebSocket upgrade attempt."""
    headers = handler.headers
    return ((headers.get("Upgrade") or "").lower() == "websocket"
            and "upgrade" in (headers.get("Connection") or "").lower())
