"""The one way this code talks HTTP to a peer, and the framing
rules for HTTP it serves.

Peer traffic used to go through ``urllib.request.urlopen``, whose
defaults are a browser's defaults, not a node's — an internal
rigorous-client review (2026-12-17) executed each of these:

- **Redirects were followed.** A peer the person added could answer
  ``302 Location: http://192.168.0.1/admin`` and the app dialed the
  LAN service (or loopback, or a cloud metadata address) for it:
  SSRF by invitation. A node base address that redirects is a
  misconfigured or hostile peer; the honest answer is to record
  ``http_302`` and dial nothing else. So redirects are never
  followed here — not "revalidated", never — because the address
  the person pasted is the whole consent.
- **``http_proxy`` from the environment was honoured**, handing
  peer names and traffic to whatever proxy the environment named.
  Peer traffic is direct (or Tor, when the person configured it);
  the environment gets no vote.
- **The timeout was per socket operation**, so a peer dripping two
  bytes every two seconds held a request — and, item by item, a
  sync round — for hours. Here ``timeout`` is a *total* deadline
  for the whole request (connect, headers, body), enforced by a
  watchdog that shuts the socket down when it passes, and a caller
  may pass an earlier round ``deadline`` that caps it further.
  (One honest caveat: name resolution inside the connect is the
  operating system's and cannot be interrupted from here; the
  deadline is re-checked the moment the socket exists, and
  everything after that is hard-bounded.)

A ``.onion`` host (trailing dot included — ``x.onion.`` is the same
name, and used to slip past the fail-closed check) is reached only
through the configured Tor SOCKS5 proxy, or not at all. HTTPS is
always verified (see ``tls.py``). Non-2xx answers raise
:class:`urllib.error.HTTPError` exactly as urllib did, so callers
keep one error vocabulary; transport breakage raises ``OSError``
(``TimeoutError`` for the deadline), never an ``http.client``
exception a caller forgot to catch.

The server half is :func:`declared_body_length`: the single reading
of a request's framing. A handler that answers a refusal without
reading the body and without closing the connection lets the body
be parsed as the *next* request on that connection — request
smuggling, executed against the desktop app by the same review (a
cross-origin ``fetch`` whose text body was a forged local control
request). The rule the handlers follow: framing that is not one
plain ``Content-Length`` (chunked, duplicated, negative,
non-numeric) is refused and the connection closed; a body on a
method that reads none is refused and closed; every refusal issued
before the body was read closes the connection.
"""

from __future__ import annotations

import http.client
import socket
import threading
import time
import urllib.error
import urllib.parse
from pathlib import Path

from .tls import load_client_context
from .tor import is_onion_host, socks5_connect

__all__ = ["declared_body_length", "open_peer", "PeerResponse"]


def declared_body_length(headers) -> int | None:
    """The request's body length, or None for framing we refuse.

    Exactly one plain ``Content-Length`` (or none, meaning no body)
    is the only framing these servers speak. ``Transfer-Encoding``
    of any kind, a duplicated ``Content-Length``, or a negative or
    non-numeric one returns None: the caller must refuse *and close
    the connection*, because there is no safe place where this
    request ends and the next one begins.
    """
    if headers.get("Transfer-Encoding") is not None:
        return None
    values = headers.get_all("Content-Length") or []
    if len(values) > 1:
        return None
    if not values:
        return 0
    text = values[0].strip()
    if not (text.isascii() and text.isdigit()):
        # no sign, no spaces inside, no junk, no exotic digits
        return None
    return int(text)


class PeerResponse:
    """One peer answer: status, headers, bounded-time body reads.

    A context manager like urllib's response. ``read`` raises
    ``TimeoutError`` when the request's total deadline has passed
    (even if the socket shutdown would otherwise look like a clean
    end of body) and ``OSError`` for any other transport breakage,
    so a truncated or nonsense answer can never be mistaken for a
    complete one.
    """

    def __init__(self, connection: http.client.HTTPConnection,
                 response: http.client.HTTPResponse,
                 deadline: float, expired: threading.Event,
                 watchdog: threading.Timer) -> None:
        self._connection = connection
        self._response = response
        self._deadline = deadline
        self._expired = expired
        self._watchdog = watchdog
        self.status = response.status
        self.headers = response.headers

    def getheader(self, name: str, default=None):
        return self._response.getheader(name, default)

    def read(self, amount: int = -1) -> bytes:
        try:
            data = self._response.read(amount)
        except http.client.HTTPException as exc:
            if self._expired.is_set():
                raise TimeoutError(
                    "peer request exceeded its total deadline") from exc
            raise OSError(f"peer answer broke mid-body: {exc}") from exc
        except OSError:
            if self._expired.is_set():
                raise TimeoutError(
                    "peer request exceeded its total deadline") from None
            raise
        if self._expired.is_set() and time.monotonic() >= self._deadline:
            # The watchdog shut the socket; whatever arrived is a
            # prefix, not the answer.
            raise TimeoutError("peer request exceeded its total deadline")
        return data

    def close(self) -> None:
        self._watchdog.cancel()
        try:
            self._response.close()
        finally:
            self._connection.close()

    def __enter__(self) -> "PeerResponse":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def open_peer(url: str, *, data: bytes | None = None,
              headers: dict[str, str] | None = None,
              method: str | None = None,
              timeout: float = 10,
              cafile: str | Path | None = None,
              tor_proxy: tuple[str, int] | None = None,
              deadline: float | None = None,
              force_proxy: bool = False) -> PeerResponse:
    """One HTTP(S) request to a peer, under this module's rules.

    ``timeout`` is the total budget in seconds for connect, headers
    and body together; ``deadline`` (a ``time.monotonic()`` instant,
    e.g. the sync round's end) caps it earlier. Redirects are
    answers, not instructions: a 3xx raises ``HTTPError`` like any
    other non-2xx. Only ``http``/``https`` exist here.
    """
    end = time.monotonic() + max(0.0, float(timeout))
    if deadline is not None:
        end = min(end, deadline)
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise urllib.error.URLError(
            f"peer address must be http:// or https://: {url!r}")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise urllib.error.URLError(
            f"peer address has an invalid port: {url!r}") from exc
    host = parsed.hostname.rstrip(".")
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"

    def remaining() -> float:
        left = end - time.monotonic()
        if left <= 0:
            raise TimeoutError("peer request exceeded its total deadline")
        return left

    onion = is_onion_host(host)
    if onion and tor_proxy is None:
        raise urllib.error.URLError(
            f"cannot reach .onion address {url!r} without a Tor SOCKS5 "
            f"proxy (run tor and pass tor_proxy='127.0.0.1:9050'); "
            f"see docs/TOR.md")
    if scheme == "https":
        connection: http.client.HTTPConnection = \
            http.client.HTTPSConnection(
                host, port, timeout=remaining(),
                context=load_client_context(cafile))
    else:
        connection = http.client.HTTPConnection(
            host, port, timeout=remaining())
    expired = threading.Event()
    watchdog: threading.Timer | None = None
    try:
        if onion or (force_proxy and tor_proxy is not None):
            sock = socks5_connect(tor_proxy[0], tor_proxy[1], host, port,
                                  timeout=remaining())
            if scheme == "https":
                sock = load_client_context(cafile).wrap_socket(
                    sock, server_hostname=host)
            connection.sock = sock
        else:
            connection.connect()
        # From here the deadline is hard: when it passes, the socket
        # is shut down under whatever read is dripping.
        sock = connection.sock

        def _expire() -> None:
            expired.set()
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        watchdog = threading.Timer(remaining(), _expire)
        watchdog.daemon = True
        watchdog.start()
        sock.settimeout(remaining())
        sent = {"Connection": "close",
                "User-Agent": "cypherstack-node"}
        sent.update(headers or {})
        connection.request(
            method or ("POST" if data is not None else "GET"),
            path, body=data, headers=sent)
        response = connection.getresponse()
    except (http.client.HTTPException, UnicodeEncodeError) as exc:
        if watchdog is not None:
            watchdog.cancel()
        connection.close()
        if expired.is_set():
            raise TimeoutError(
                "peer request exceeded its total deadline") from exc
        raise OSError(f"peer did not answer HTTP: {exc}") from exc
    except BaseException:
        if watchdog is not None:
            watchdog.cancel()
        connection.close()
        if expired.is_set():
            raise TimeoutError(
                "peer request exceeded its total deadline") from None
        raise
    peer = PeerResponse(connection, response, end, expired, watchdog)
    if not 200 <= response.status <= 299:
        # urllib's vocabulary, kept: callers record http_<code> or
        # read the error body. A redirect lands here too — the
        # Location is never dialed.
        raise urllib.error.HTTPError(
            url, response.status, response.reason,
            response.headers, peer)
    return peer
