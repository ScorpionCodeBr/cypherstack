"""The local desktop app: reader + your own node, one loopback origin.

Until now a common reader needed a terminal (``scripts/run_node.py``)
or somebody else's node. This module is the layer the installed app
runs instead — no terminal, no account, no server of ours:

    python -m cypherstack.desktop --data DIR --host 127.0.0.1 \
        --ready-file PATH

The origin is **stable per data folder**, and that is load-bearing:
the reader keeps identity, draft and caches in browser storage,
which browsers scope per origin, so an ephemeral port would make
the person "lose" their identity on every opening. On first run a
free high port is chosen at random, bound, and only then persisted
in ``<data>/app-origin.json`` (with a random instance id, so a
launcher can prove a running app is this folder's own and reuse
it); every later run reuses exactly that port. If another program
holds it, the app retries for a few seconds (a closing copy) and
then refuses with a plain Portuguese explanation — it never
silently moves to another address and orphans the identity.
``--port 0`` still picks an ephemeral port, for tests and proofs
only, and an explicit ``--port N`` uses exactly N without
persisting anything. When the app is ready it writes
``{"url": "http://127.0.0.1:PORT/", "port": PORT}`` to the ready
file (atomically); a stable-port refusal writes ``{"error": ...}``
there instead, so the launcher can show the real reason. One
origin serves three things:

- the reader's static assets (``CYPHERSTACK_WEB_DIR``, else the
  packaged ``cypherstack/web/``, else a checkout's ``frontend/dist/``),
  with an SPA fallback for page routes;
- the volunteer-node API (``/posts``, ``/post/<cid>``, ``/info``,
  ``/author/...`` and the rest), proxied to a real
  :class:`~cypherstack.node.VolunteerNode` embedded in this process
  and bound only to ``127.0.0.1`` on its own internal port — the
  same verified store, admission quotas and tombstone rules as a
  public node, because it *is* the same code;
- a small local control API (``GET``/``POST /app/network`` and
  ``POST /app/import-item``, the quota-exempt restore of the
  person's own work file — see :meth:`DesktopApp.import_item`)
  that exists only here and is never exposed by a public volunteer
  node.

The network is **off by default, and off means zero outbound
connections**. The choice and the peer list persist in
``<data>/app-settings.json`` (atomic writes; a missing or corrupt
file means off, never on, and a corrupt file is preserved beside the
new one rather than erased). Two design points make "off" airtight
rather than a promise about call sites: the embedded node's own peer
list is always empty — this module owns the peers and dials them
itself — so the node's ``/status.json`` and ``POST /sync`` can never
poll anyone behind the switch's back; and ``POST /sync`` is answered
here, in the node's own response shape, doing a real round only when
the network is on.

When the person switches the network on, the app syncs periodically
(every five minutes by default) and on demand with the peers *they*
added — there is no bundled bootstrap, no registry, no default peer.
A round pulls everything the peer has that we lack (posts, encrypted
envelopes, tip profiles, revocation statements, retract tombstones,
each verified at the store door exactly as node gossip does) and
pushes back, bounded per round, what we hold that the peer lacks, so
a post published in the installed app actually leaves the machine
once its author opts in. A peer that is down or speaking nonsense is
recorded per peer (``last_error``) and skipped; it never takes the
app down. Adding a peer while the network is off stores the address
without connecting to it.

Honest limits, stated rather than papered over:

- **No automatic peer discovery.** A node's ``/info`` peer list is
  unsigned — adopting it would let one peer you added make this app
  dial arbitrary hosts, including addresses on your own LAN
  (eclipse/SSRF by invitation). Signed directories exist
  (``directory.py``) but no node serves one and no maintainer is
  trusted by default, so there is nothing safe to adopt from yet.
  Peers are the addresses the person pasted, full stop. Transitive
  *content* gossip still works: a post travels A -> B -> C when B
  syncs with A and C syncs with B (proved with three real processes
  in ``scripts/prove_network.py``).
- **This app is a client of the network, not a public node.** It
  binds loopback only, so other machines cannot pull from it; two
  installed apps meet through a volunteer node both can reach (or
  directly only on the same machine, as in the proof). Running a
  public node remains ``scripts/run_node.py``.
- **Without Tor, peers see your IP address** when the network is on,
  and plain-``http`` peers are readable on the path. ``--tor-proxy``
  routes ``.onion`` peers through a local Tor daemon (fail-closed:
  an onion peer without a proxy is refused at the door, so its name
  never reaches a clearnet resolver); clearnet peers still go direct.
- The WebSocket gossip upgrade (``GET /gossip``) is not proxied; a
  plain request gets the node's own ``426``. The reader and the
  sync rounds here speak plain HTTP.

Local security is the heart of this module, because a loopback HTTP
server is reachable by every web page in the person's browser:

- bind loopback only (a non-loopback ``--host`` is a startup error);
- the ``Host`` header must name this app on loopback, which defeats
  DNS rebinding (a hostile name resolving to 127.0.0.1 arrives with
  the hostile name in ``Host``);
- any ``POST`` carrying an ``Origin`` from another origin is refused,
  so a random site cannot publish, retract or flip the network
  switch through the local app (non-browser clients send no
  ``Origin`` and keep working — they are already on this machine);
- control POSTs additionally require ``X-CypherStack-App: 1``, a
  header a cross-origin page cannot add without a CORS preflight
  this app never grants; no CORS headers are sent at all, so a
  cross-origin page cannot read ``/app/network`` either;
- request bodies are bounded, static paths cannot escape the web
  directory, and nothing about the reader is logged;
- one plain framing only, and every refusal issued before the body
  was read closes the connection — unread body bytes on a
  kept-alive connection are parsed as the next request, which is
  how a cross-origin page forged a local control request out of
  its own text body in the 2026-12-17 rigorous-client review;
- the embedded node's socket is not a second, open door: it
  demands a per-run secret only this module's proxy knows, checks
  Host, and sends no CORS grant (the public volunteer node stays
  open by design; the installed app's offline texts are not public
  until their author says so);
- peer traffic never follows a redirect, never honours an
  environment proxy, and carries a total deadline per request and
  per round (``transport.py``); switching the network off returns
  at once and nothing a slow peer sends afterwards lands.

What this cannot defend against is another program already running
as the same user on this machine — it could read the data directory
directly. That is the operating system's boundary, not this app's.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import json
import mimetypes
import os
import secrets
import signal
import socket
import ssl
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlparse

from .encrypted import EncryptedPost
from .node import (
    INTERNAL_TOKEN_HEADER,
    MAX_ENVELOPE_JSON_BYTES,
    MAX_LISTING_BYTES,
    MAX_NODE_PEERS,
    MAX_POST_JSON_BYTES,
    MAX_RETRACT_JSON_BYTES,
    MAX_REVOCATION_JSON_BYTES,
    MAX_TIPS_JSON_BYTES,
    VolunteerNode,
    canonical_peer_host,
    is_self_peer_url,
    publish_encrypted_post,
    publish_post,
    publish_retract_statement,
    publish_revocation_statement,
    publish_tips,
)
from .post import Post, loads_strict_json
from .tor import is_onion_host
from .transport import declared_body_length

SETTINGS_FILENAME = "app-settings.json"
#: The stable origin, kept apart from settings on purpose: corrupt
#: settings mean "network off" and may be set aside, but the port
#: is the address the browser storage (identity!) lives under, so
#: nothing routine may rewrite or drop it.
ORIGIN_FILENAME = "app-origin.json"
ORIGIN_FORMAT = "cypherstack-origin/1"
#: First-run ports are drawn from here: high, below the operating
#: systems' ephemeral ranges (Windows starts at 49152), so a random
#: outgoing connection is unlikely to be squatting on ours later.
STABLE_PORT_MIN = 20000
STABLE_PORT_MAX = 45000
STABLE_PORT_RETRY_SECONDS = 5.0
SETTINGS_FORMAT = "cypherstack-app/1"
MAX_SETTINGS_BYTES = 256 * 1024
#: The origin file this program writes is three short fields (a
#: format name, a port, a 32-hex-character instance id) — a few
#: hundred bytes. Anything past this is damaged, and is refused by
#: a bounded read instead of being read and parsed whole.
MAX_ORIGIN_BYTES = 16 * 1024

#: Fixed, identical for every installation: the node name is shown in
#: the app and in the loopback ``/info``, and a random per-install
#: name would be a fingerprint bought for nothing.
NODE_NAME = "cypherstack-desktop"

DEFAULT_SYNC_INTERVAL_SECONDS = 300.0
MIN_SYNC_INTERVAL_SECONDS = 1.0

#: Bounded push per peer per round (the pull side has the node's own
#: MAX_SYNC_ITEMS bounds). A peer's direct-ingress limit is 120 items
#: a minute; staying well under it keeps a big local store from
#: looking like a flood, and the next round continues.
MAX_PUSH_POSTS = 50
MAX_PUSH_ENCRYPTED = 20
MAX_PUSH_STATEMENTS = 50

#: Peers synced at once in one round. Sequential sync would let one
#: dead peer's timeouts delay everyone behind it.
SYNC_WORKERS = 4
#: Total budget for one peer request — connect, headers and body
#: together, not per socket operation (a dripping peer used to hold
#: a round for hours two bytes at a time).
PEER_TIMEOUT_SECONDS = 10
#: Total budget for one whole sync round, every peer included. The
#: next round continues where this one stopped.
SYNC_ROUND_DEADLINE_SECONDS = 240.0
#: Most stored content sync will grow this app to. Admission quotas
#: bound the rate, not the total, and an installed app must not
#: quietly eat a person's disk over months of gossip. Only sync is
#: capped — the person's own writing is never refused by it — and
#: a capped round says so (``last_error: "disk_full"``).
MAX_SYNC_DISK_BYTES = 2 * 1024 * 1024 * 1024

#: Content-Security-Policy for the reader this app serves. The
#: built reader is its own assets with no inline script or style,
#: so script/style stay ``'self'`` with no unsafe-inline/eval: a
#: text that somehow reached the page as markup still cannot run.
#: ``connect-src`` also allows http(s) because Advanced lets the
#: person point the reader at a volunteer node they chose; that
#: address is their choice, and breaking it would be a worse lie
#: than the wider connect rule.
READER_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data: blob:; font-src 'self' data:; "
    "connect-src 'self' http: https:; worker-src 'self' blob:; "
    "manifest-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'")

MAX_CONTROL_BYTES = 16 * 1024
#: Largest ``/app/import-item`` body: one document at the node's own
#: wire cap (2 MiB, post or envelope) plus the small
#: ``{"kind": ..., "document": ...}`` wrapper around it. The
#: document's real limits are its verified field limits, exactly as
#: at the node's door; this only bounds what is read and parsed.
MAX_IMPORT_BYTES = max(MAX_POST_JSON_BYTES,
                       MAX_ENVELOPE_JSON_BYTES) + MAX_CONTROL_BYTES
#: Largest node response proxied back (a /posts listing of a very
#: large local store is the big one). The node is ours, on loopback;
#: the bound exists so a bug cannot buffer without limit.
MAX_RESPONSE_BYTES = 64 * 1024 * 1024

APP_HEADER = "X-CypherStack-App"

# The volunteer-node API surface, proxied verbatim. Keep in step with
# VolunteerNode.serve: anything not listed here is a reader page or a
# 404, never a guess forwarded to the node.
_NODE_GET_EXACT = frozenset({
    "/posts", "/encrypted", "/tips", "/revocations", "/retracts",
    "/gossip", "/status", "/status.json", "/info",
})
_NODE_GET_PREFIXES = ("/post/", "/encrypted/", "/retract/",
                      "/author/", "/page/")
#: Proxied POST routes, each with the node's own body cap for it.
#: The cap is enforced here, before forwarding, because the node
#: refuses an oversized body without reading it and closes — which
#: the proxy could only report as "local node did not answer" (a
#: 3 MB post came back 502, not 413). Same numbers as the node's
#: door, imported rather than copied, so no legitimate request the
#: node would accept is refused here.
_NODE_POST_CAPS = {
    "/post": MAX_POST_JSON_BYTES,
    "/tips": MAX_TIPS_JSON_BYTES,
    "/revocation": MAX_REVOCATION_JSON_BYTES,
    "/retract": MAX_RETRACT_JSON_BYTES,
    "/encrypted-post": MAX_ENVELOPE_JSON_BYTES,
}

_LOOPBACK_NAMES = frozenset({"127.0.0.1", "localhost", "::1"})


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_text_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


class AppError(Exception):
    """A control-API refusal: stable code for the UI, English message."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class OriginPortError(OSError):
    """The stable address cannot be used; the message is for a person.

    Portuguese and plain, because the launcher shows it verbatim:
    refusing to start is only defensible if the person learns why
    and that nothing was lost.
    """


def validate_peer_url(raw: object, *, tor_proxy: str | None) -> str:
    """Normalize a peer address the person pasted, or refuse it.

    Only ``http``/``https`` base URLs: no credentials (they would be
    persisted in settings and sent on every round), no query or
    fragment, a real host and port. A path prefix is allowed — a
    volunteer node may sit behind a reverse proxy under a subpath.
    An ``.onion`` peer needs a Tor proxy, refused here rather than
    resolved on the clearnet later.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise AppError("invalid_url", "peer address must be a URL")
    url = raw.strip()
    if len(url) > 2048 or any(c.isspace() for c in url):
        raise AppError("invalid_url", "peer address is not a valid URL")
    try:
        parsed = urlparse(url)
        port = parsed.port  # raises on a malformed/out-of-range port
    except ValueError:
        raise AppError("invalid_url", "peer address is not a valid URL")
    if parsed.scheme.lower() not in ("http", "https"):
        raise AppError(
            "invalid_url",
            "peer address must start with http:// or https://")
    if not parsed.hostname:
        raise AppError("invalid_url", "peer address has no host")
    if parsed.username or parsed.password:
        raise AppError(
            "invalid_url",
            "peer address must not contain a user name or password")
    if parsed.query or parsed.fragment:
        raise AppError(
            "invalid_url",
            "peer address must be a node base address, "
            "without ?query or #fragment")
    if port is not None and not (1 <= port <= 65535):
        raise AppError("invalid_url", "peer address has an invalid port")
    if "\\" in url or any(ord(c) < 0x20 or ord(c) == 0x7F for c in url):
        raise AppError("invalid_url", "peer address is not a valid URL")
    if "%" in parsed.hostname:
        # %31%32%37.0.0.1 and friends: a host is never percent-coded
        # in an address a person should paste, and resolvers and
        # proxies disagree about what it means.
        raise AppError("invalid_url", "peer address has an invalid host")
    host = canonical_peer_host(parsed.hostname)
    if host is None:
        raise AppError("invalid_url", "peer address has an invalid host")
    # The path is judged decoded, repeatedly: %2e%2e, ..%2f and
    # double-coded spellings are the same traversal a reverse proxy
    # may decode on the way, and a decoded control character or
    # backslash has no business in a node base address.
    decoded = parsed.path
    for _ in range(3):
        again = unquote(decoded)
        if again == decoded:
            break
        decoded = again
    if (".." in decoded.split("/") or "." in decoded.split("/")
            or "\\" in decoded or "\ufffd" in decoded
            or any(ord(c) < 0x20 or ord(c) == 0x7F for c in decoded)):
        raise AppError("invalid_url", "peer address has an invalid path")
    if is_onion_host(host) and not tor_proxy:
        raise AppError(
            "invalid_url",
            "this is a .onion address and the app has no Tor proxy "
            "configured (CYPHERSTACK_TOR_PROXY, or --tor-proxy), "
            "so it cannot be reached safely")
    # Rebuild from the parsed parts so what is stored and dialed is
    # exactly what was validated: the host canonicalised (trailing
    # dot dropped, 2130706433/127.1/0x7f000001 written 127.0.0.1),
    # no trailing slash, default port left implicit.
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    netloc = host if port is None else f"{host}:{port}"
    path = parsed.path.rstrip("/")
    return f"{parsed.scheme.lower()}://{netloc}{path}"


class _SyncRound:
    """One round's cancellation, deadline and disk budget.

    ``going()`` is checked before every request; ``admit()`` wraps
    every store and re-checks under the app lock — the same lock the
    switch takes — so "still on?" and the store are one atomic
    step and nothing lands after the person switched off, however
    the threads interleave. The generation pins the round to the
    switch-on it began under: off-and-on-again does not resurrect
    it. Disk is re-measured every few stores (walking the store
    per post would tax a big round; the overshoot is a handful of
    bounded documents).
    """

    def __init__(self, app: "DesktopApp", deadline: float,
                 generation: int) -> None:
        self._app = app
        self.deadline = deadline
        self._generation = generation
        self.disk_full = False
        self._stores = 0

    def _current(self) -> bool:
        app = self._app
        return (app._enabled
                and app._sync_generation == self._generation
                and not app._stopping.is_set()
                and not self.disk_full
                and time.monotonic() < self.deadline)

    def going(self) -> bool:
        with self._app._lock:
            return self._current()

    def cancelled(self) -> bool:
        """Switched off (or stopping), as opposed to out of time."""
        app = self._app
        with app._lock:
            return (not app._enabled
                    or app._sync_generation != self._generation
                    or app._stopping.is_set())

    def admit(self, publish):
        app = self._app
        with app._lock:
            if not self._current():
                return None
            if self._stores % 16 == 0 and \
                    app.node.disk_usage_bytes() \
                    >= app.max_sync_disk_bytes:
                self.disk_full = True
                return None
            self._stores += 1
            return publish()


class DesktopApp:
    """Embedded node + persisted opt-in network + the HTTP surface.

    Constructing it connects to nothing: the node loads its store
    from disk, settings load (off unless the file plainly says on),
    and sockets appear only in :meth:`start`.
    """

    def __init__(self, data_dir: str | Path, *,
                 host: str = "127.0.0.1", port: int | None = None,
                 web_dir: str | Path | None = None,
                 sync_interval: float = DEFAULT_SYNC_INTERVAL_SECONDS,
                 tor_proxy: str | None = None,
                 port_retry_seconds: float
                 = STABLE_PORT_RETRY_SECONDS,
                 peer_timeout: float = PEER_TIMEOUT_SECONDS,
                 round_deadline: float = SYNC_ROUND_DEADLINE_SECONDS,
                 max_sync_disk_bytes: int = MAX_SYNC_DISK_BYTES) -> None:
        if host not in ("127.0.0.1", "localhost"):
            raise ValueError(
                "the desktop app binds loopback only "
                f"(127.0.0.1), not {host!r}; to serve other machines "
                "run a volunteer node (scripts/run_node.py)")
        self.host = "127.0.0.1"
        # None = the stable per-folder origin (the product); 0 =
        # ephemeral (tests/proofs); N = exactly N, never persisted.
        self._requested_port = port
        self.port = port or 0
        self.instance: str | None = None
        self._port_retry_seconds = max(0.0, float(port_retry_seconds))
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.tor_proxy = tor_proxy
        self.sync_interval = max(MIN_SYNC_INTERVAL_SECONDS,
                                 float(sync_interval))
        self.web_dir = (Path(web_dir) if web_dir is not None
                        else find_web_dir())
        # The embedded node: same store and rules as a public node,
        # ephemeral internal port, and — load-bearing — an always
        # empty peer list (see the module docstring).
        self.peer_timeout = max(0.1, float(peer_timeout))
        self.round_deadline_seconds = max(0.1, float(round_deadline))
        self.max_sync_disk_bytes = int(max_sync_disk_bytes)
        # Per-run secret for the embedded node's socket, known only
        # to this process's proxy: never persisted, never in a
        # status answer, never logged. Without it the node port is
        # a wall, not a second open door beside the guarded one.
        self._node_token = secrets.token_urlsafe(32)
        self.node = VolunteerNode(NODE_NAME, self.data_dir, port=0,
                                  tor_proxy=tor_proxy,
                                  internal_token=self._node_token)
        # Bumped on every switch-off, so a round that began before
        # it stays cancelled even if the person switches back on
        # while a slow peer is still answering it.
        self._sync_generation = 0
        self._lock = threading.RLock()       # settings + peer stats
        self._sync_lock = threading.Lock()   # one round at a time
        self._wake = threading.Event()       # scheduler nudge
        self._stopping = threading.Event()
        self._stop_lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._scheduler: threading.Thread | None = None
        self._server_thread: threading.Thread | None = None
        self._enabled = False
        # url -> {"last_sync": iso|None, "last_error": str|None,
        #         "posts_received": int}, insertion-ordered.
        self._peers: dict[str, dict] = {}
        self._load_settings()

    # -- settings -----------------------------------------------------------

    @property
    def settings_path(self) -> Path:
        return self.data_dir / SETTINGS_FILENAME

    def _load_settings(self) -> None:
        """Load persisted choice; anything doubtful means off.

        A corrupt file is preserved as ``app-settings.json.corrupt``
        (never erased — it may hold the only copy of a peer list a
        person can still read by eye) and the app starts off with no
        peers rather than guessing.
        """
        path = self.settings_path
        try:
            # Bounded read: the cap is enforced while reading, so a
            # giant file planted here is never loaded whole first.
            with path.open("rb") as handle:
                raw = handle.read(MAX_SETTINGS_BYTES + 1)
        except OSError:
            return  # first run: off, no peers
        try:
            if len(raw) > MAX_SETTINGS_BYTES:
                raise ValueError("settings file too large")
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("settings must be an object")
        except (ValueError, UnicodeDecodeError, RecursionError):
            # RecursionError: json.loads recurses, so a settings
            # file nested ~100,000 deep fits the byte cap; it is
            # corrupt like any other, preserved and set aside,
            # never a crash before the app can start.
            try:
                # A second corrupt file is preserved beside the
                # first, never left in place to be overwritten by
                # the next save: each may hold a peer list the
                # person can still read by eye.
                preserved = path.with_name(path.name + ".corrupt")
                counter = 1
                while preserved.exists():
                    counter += 1
                    preserved = path.with_name(
                        f"{path.name}.corrupt-{counter}")
                os.replace(path, preserved)
            except OSError:
                pass
            return
        self._enabled = data.get("network_enabled") is True
        peers = data.get("peers")
        if isinstance(peers, list):
            for entry in peers[:MAX_NODE_PEERS]:
                if not isinstance(entry, dict):
                    continue
                try:
                    url = validate_peer_url(entry.get("url"),
                                            tor_proxy=self.tor_proxy)
                except AppError:
                    continue  # a stored address that no longer
                    # validates (e.g. onion, Tor gone) is dropped,
                    # never dialed
                received = entry.get("posts_received")
                self._peers[url] = {
                    "last_sync": entry.get("last_sync")
                    if isinstance(entry.get("last_sync"), str) else None,
                    "last_error": entry.get("last_error")
                    if isinstance(entry.get("last_error"), str) else None,
                    # bool is an int in Python; "posts_received":
                    # true is damage, not one post.
                    "posts_received": received
                    if (isinstance(received, int)
                        and not isinstance(received, bool)
                        and received >= 0) else 0,
                }

    def _save_settings_locked(self) -> None:
        payload = {
            "format": SETTINGS_FORMAT,
            "network_enabled": self._enabled,
            "peers": [{"url": url, **stats}
                      for url, stats in self._peers.items()],
        }
        _write_text_atomic(
            self.settings_path,
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n")

    # -- control API state ----------------------------------------------------

    @property
    def enabled(self) -> bool:
        with self._lock:
            return self._enabled

    def network_status(self) -> dict:
        with self._lock:
            peers = [{"url": url,
                      "last_sync": stats["last_sync"],
                      "last_error": stats["last_error"],
                      "posts_received": stats["posts_received"]}
                     for url, stats in self._peers.items()]
            enabled = self._enabled
        return {"enabled": enabled, "peers": peers,
                "post_count": self.node.post_count(),
                "node_name": self.node.name,
                # Proves to the launcher that a running app on the
                # stable port is this data folder's own instance.
                # Loopback-only, no CORS; a local program could
                # read the data folder anyway.
                "instance": self.instance}

    def _is_self(self, url: str) -> bool:
        """This app or its embedded node, under any loopback spelling."""
        ports = {self.port, self.node.port} - {0}
        return any(is_self_peer_url(url, port) for port in ports)

    def apply_action(self, payload: object) -> dict:
        """One control action; returns the new status or raises AppError."""
        if not isinstance(payload, dict):
            raise AppError("bad_action", "request must be a JSON object")
        action = payload.get("action")
        if action == "enable":
            with self._lock:
                self._enabled = True
                self._save_settings_locked()
            self._wake.set()  # first round now, not in five minutes
        elif action == "disable":
            with self._lock:
                self._enabled = False
                self._sync_generation += 1
                self._save_settings_locked()
            self._wake.set()
            # Off returns at once, and off means off. The old
            # contract waited for a round in flight — a slow peer
            # held the switch for its whole answer, and the post it
            # was dripping still landed after the person said stop
            # (2026-12-17 review). Now the flag and the generation
            # move first, every request and store in the round
            # checks them (the store atomically, under this same
            # lock), and each request has a total deadline — so
            # the round unwinds on its own and nothing it was
            # carrying lands.
        elif action == "add_peer":
            url = validate_peer_url(payload.get("url"),
                                    tor_proxy=self.tor_proxy)
            if self._is_self(url):
                raise AppError(
                    "self_peer",
                    "that address is this app itself; paste the "
                    "address of another node")
            with self._lock:
                if url not in self._peers:
                    if len(self._peers) >= MAX_NODE_PEERS:
                        raise AppError(
                            "bad_action",
                            f"peer limit reached ({MAX_NODE_PEERS}); "
                            "remove a peer first")
                    # Stored without connecting, on or off: the next
                    # round (or sync_now) is what dials it, and only
                    # when the network is on.
                    self._peers[url] = {"last_sync": None,
                                        "last_error": None,
                                        "posts_received": 0}
                    self._save_settings_locked()
        elif action == "remove_peer":
            url = validate_peer_url(payload.get("url"),
                                    tor_proxy=self.tor_proxy)
            with self._lock:
                if url not in self._peers:
                    raise AppError("unknown_peer",
                                   "that peer is not in the list")
                del self._peers[url]
                self._save_settings_locked()
        elif action == "sync_now":
            if not self.enabled:
                raise AppError(
                    "network_off",
                    "the network is off; switch it on before syncing")
            self.sync_round()
        else:
            raise AppError(
                "bad_action",
                "action must be enable, disable, add_peer, "
                "remove_peer or sync_now")
        return self.network_status()

    def import_item(self, payload: object) -> str:
        """Restore one signed document from the person's own file.

        ``{"kind": "post"|"encrypted", "document": {...}}``, the
        document exactly as the reader would POST it to ``/post`` or
        ``/encrypted-post``; returns "new", "present", or "refused"
        (an operator denial here, or the author's own tombstone), and
        raises :class:`AppError` for anything malformed or unverified.

        This exists because restoring through ``POST /post`` silently
        lost work: the public door's anti-spam quota keeps 20 posts
        per author per hour and answers the rest exactly like stored
        ones (no oracle, F5), and its 120-a-minute ingress limit cut
        a large restore off with 429s — so a person migrating
        computers with 60 texts was told "imported" while the node
        held 20 and the rest never synced. A restore on the person's
        own machine is not ingress: it takes the node's in-process
        archive-restore path instead (verified item by item, quota
        neither applied nor charged, pruned memory lifted, denials
        and tombstones never lifted, the truthful outcome reported).
        The HTTP door to it is this app's guarded control surface
        only — loopback Host, own Origin, the app header — and the
        embedded node is called in-process, so no new route appears
        on any node's public surface and the per-run internal token
        still walls the node's own socket.
        """
        if not isinstance(payload, dict):
            raise AppError("invalid_import",
                           "request must be a JSON object")
        kind = payload.get("kind")
        document = payload.get("document")
        if kind not in ("post", "encrypted") \
                or not isinstance(document, dict):
            raise AppError(
                "invalid_import",
                'kind must be "post" or "encrypted" and document '
                "the signed document object")
        try:
            item = Post.from_dict(document) if kind == "post" \
                else EncryptedPost.from_dict(document)
        except (ValueError, KeyError, TypeError):
            raise AppError("invalid_import",
                           "document is not a well-formed "
                           f"{'post' if kind == 'post' else 'envelope'}")
        status = self.node.restore_post_status(item) \
            if kind == "post" \
            else self.node.restore_envelope_status(item)
        if status == "invalid":
            raise AppError("invalid_import", "verification failed")
        return status

    # -- sync -----------------------------------------------------------------

    def _peer_json(self, url: str,
                   round_: _SyncRound | None = None) -> dict:
        """One bounded JSON listing from a peer (raises on any failure).

        Under transport.py's rules: verified HTTPS, ``.onion`` only
        through Tor, no redirect followed, a total deadline.
        """
        with self.node._open(
                url, timeout=self.peer_timeout,
                deadline=round_.deadline if round_ else None) as resp:
            raw = resp.read(MAX_LISTING_BYTES + 1)
        if len(raw) > MAX_LISTING_BYTES:
            raise ValueError("peer listing is too large")
        # Strict, like the node's own peer parsing: duplicate keys
        # get one reading, and nesting too deep for the parser is a
        # ValueError the per-peer handlers already catch — one
        # hostile listing skips that peer, never the whole round.
        data = loads_strict_json(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("peer listing is not a JSON object")
        return data

    @staticmethod
    def _listed(listing: dict, key: str) -> set[str]:
        value = listing.get(key)
        if not isinstance(value, list):
            return set()
        return {item for item in value if isinstance(item, str)}

    def _push_to_peer(self, peer: str, peer_cids: set[str],
                      round_: _SyncRound) -> None:
        """Send, bounded, what we hold that the peer lacks.

        Every item is a signed document the peer verifies at its own
        door, and each publish helper confirms by read-back; a peer
        that silently drops something (quota, its own denylist) is
        its right and not an error here. Failures of individual
        categories never abort the round — the pull already happened
        and the next round retries. Tip profiles and revocations:
        revocation statements are small and safety-critical, so all
        of them go (bounded) every round; tips go for authors the
        peer has no profile for (a newer profile for a known author
        travels when the peer pulls from someone who has it, or not
        at all — a stated limit of the bounded push).
        """
        node = self.node
        sent = 0
        for post in node.list_posts():
            if sent >= MAX_PUSH_POSTS or not round_.going():
                break
            if post.cid not in peer_cids:
                sent += 1
                publish_post(peer, post, timeout=self.peer_timeout,
                             tor_proxy=self.tor_proxy,
                             deadline=round_.deadline)
        if not round_.going():
            return
        try:
            peer_retracts = self._listed(
                self._peer_json(f"{peer}/retracts", round_), "cids")
            for cid in node.retract_cids()[:MAX_PUSH_STATEMENTS]:
                if not round_.going():
                    break
                statement = node.get_retract(cid)
                if statement is not None and cid not in peer_retracts:
                    publish_retract_statement(
                        peer, statement, timeout=self.peer_timeout,
                        tor_proxy=self.tor_proxy,
                        deadline=round_.deadline)
        except (URLError, OSError, ValueError):
            pass
        if not round_.going():
            return
        try:
            peer_encrypted = self._listed(
                self._peer_json(f"{peer}/encrypted", round_), "cids")
            sent = 0
            for cid in node.encrypted_cids():
                if sent >= MAX_PUSH_ENCRYPTED or not round_.going():
                    break
                envelope = node.get_encrypted(cid)
                if envelope is not None and cid not in peer_encrypted:
                    sent += 1
                    publish_encrypted_post(
                        peer, envelope, timeout=self.peer_timeout,
                        tor_proxy=self.tor_proxy,
                        deadline=round_.deadline)
        except (URLError, OSError, ValueError):
            pass
        sent = 0
        for author in node.revocation_authors():
            if not round_.going():
                break
            for statement in node.get_revocation_statements(author):
                if sent >= MAX_PUSH_STATEMENTS or not round_.going():
                    break
                sent += 1
                publish_revocation_statement(
                    peer, statement, timeout=self.peer_timeout,
                    tor_proxy=self.tor_proxy,
                    deadline=round_.deadline)
        if not round_.going():
            return
        try:
            peer_tips = self._listed(self._peer_json(f"{peer}/tips", round_),
                                     "authors")
            sent = 0
            for author in node.tip_authors():
                if sent >= MAX_PUSH_STATEMENTS or not round_.going():
                    break
                profile = node.get_tips(author)
                if profile is not None and author not in peer_tips:
                    sent += 1
                    publish_tips(peer, profile,
                                 timeout=self.peer_timeout,
                                 tor_proxy=self.tor_proxy,
                                 deadline=round_.deadline)
        except (URLError, OSError, ValueError):
            pass

    def _sync_one_peer(self, peer: str, round_: _SyncRound) -> int:
        """Pull then push with one peer; record the outcome per peer.

        The probe listing comes first because the node's gossip
        swallows peer failures into a healthy-looking zero — here a
        dead peer must say so in ``last_error``. Returns new posts
        received (0 on failure).
        """
        if not round_.going():
            return 0
        try:
            listing = self._peer_json(f"{peer}/posts", round_)
            peer_cids = self._listed(listing, "cids")
        except HTTPError as exc:
            self._record_peer(peer, error=f"http_{exc.code}")
            return 0
        except (URLError, OSError, ValueError) as exc:
            self._record_peer(peer, error=_short_error(exc))
            return 0
        if not round_.going():
            return 0  # switched off during the probe: pull nothing
        received = self.node.sync_with_peer(
            peer, request_timeout=self.peer_timeout,
            deadline=round_.deadline, should_continue=round_.going,
            admit=round_.admit)
        if round_.going():
            try:
                self._push_to_peer(peer, peer_cids, round_)
            except Exception:  # a push failure is not a failed sync:
                pass            # the pull landed, next round retries
        if round_.disk_full:
            # Honest, stable code: sync stopped at the disk budget,
            # not because the peer failed.
            self._record_peer(peer, received=received,
                              error="disk_full")
        elif not round_.cancelled():
            self._record_peer(peer, received=received)
        return received

    def _record_peer(self, peer: str, *, received: int = 0,
                     error: str | None = None) -> None:
        with self._lock:
            stats = self._peers.get(peer)
            if stats is None:
                return  # removed mid-round; its stats go with it
            stats["posts_received"] += received
            if error is None:
                stats["last_sync"] = _now_iso()
                stats["last_error"] = None
            else:
                stats["last_error"] = error
            try:
                self._save_settings_locked()
            except OSError:
                pass  # stats are a courtesy; a full disk must not
                # kill the round (the switch itself saves loudly)

    def sync_round(self) -> dict[str, int]:
        """One round with every peer, if on. Returns {peer: new posts}.

        Single-flight: a manual sync during a scheduled round waits
        for it and then runs its own, rather than dialing every peer
        twice at once. The whole round — every peer, pull and push
        — ends by one deadline, and a switch-off cancels it where
        it stands (see _SyncRound); peers still queued when either
        happens are simply not dialed.
        """
        with self._sync_lock:
            if not self.enabled:
                return {}
            with self._lock:
                peers = list(self._peers)
                generation = self._sync_generation
            round_ = _SyncRound(
                self, time.monotonic() + self.round_deadline_seconds,
                generation)
            if not peers:
                return {}
            results: dict[str, int] = {}
            with concurrent.futures.ThreadPoolExecutor(
                    max_workers=min(SYNC_WORKERS, len(peers))) as pool:
                futures = {pool.submit(self._sync_one_peer, peer,
                                       round_): peer
                           for peer in peers}
                for future in concurrent.futures.as_completed(futures):
                    peer = futures[future]
                    try:
                        results[peer] = future.result()
                    except Exception as exc:  # never lose the round
                        self._record_peer(peer, error=_short_error(exc))
                        results[peer] = 0
            return results

    def _scheduler_loop(self) -> None:
        """Sync on enable, then every interval while on; idle while off.

        While off this thread only waits on an event — no socket, no
        timer traffic, nothing to observe from outside.
        """
        while not self._stopping.is_set():
            if self.enabled:
                try:
                    self.sync_round()
                except Exception:
                    pass  # per-peer errors are recorded; the loop lives
                self._wake.wait(self.sync_interval)
            else:
                self._wake.wait()
            self._wake.clear()

    # -- HTTP surface -----------------------------------------------------------

    # -- the stable origin -----------------------------------------------------

    @property
    def origin_path(self) -> Path:
        return self.data_dir / ORIGIN_FILENAME

    def _read_origin(self) -> tuple[int, str] | None:
        """The persisted (port, instance), or None on first run.

        A present-but-unreadable file is a refusal, never a fresh
        draw: the identity in browser storage lives under whatever
        port that file named, and guessing a new one would orphan
        it silently.
        """
        try:
            # Bounded read: an oversized planted file is damaged
            # (refused below), never read and parsed whole, and
            # with no stat/read race.
            with self.origin_path.open("rb") as fh:
                raw = fh.read(MAX_ORIGIN_BYTES + 1)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise OriginPortError(
                "Não consegui ler o arquivo do endereço do "
                f"CypherStack ({self.origin_path}). Nada foi "
                "alterado. Verifique se a pasta de dados está "
                "acessível e tente de novo.") from exc
        try:
            if len(raw) > MAX_ORIGIN_BYTES:
                raise ValueError("origin file too large")
            data = json.loads(raw.decode("utf-8"))
            port = data["port"]
            instance = data["instance"]
            if not (isinstance(port, int) and not isinstance(port, bool)
                    and 1024 <= port <= 65535
                    and isinstance(instance, str) and instance):
                raise ValueError("origin out of shape")
        except (ValueError, KeyError, TypeError, UnicodeDecodeError,
                RecursionError) as exc:
            # RecursionError included: a deeply nested origin file
            # is damaged, and damaged means this refusal, in words,
            # never a traceback.
            raise OriginPortError(
                "O arquivo que guarda o endereço fixo do "
                f"CypherStack está danificado ({self.origin_path}). "
                "Não vou escolher outro endereço em silêncio, "
                "porque a sua identidade mora no endereço antigo. "
                "Restaure esse arquivo de uma cópia, se tiver; "
                "nada dos seus textos foi alterado.") from exc
        return port, instance

    def _bind(self, port: int) -> ThreadingHTTPServer:
        return _AppServer((self.host, port), _make_handler(self))

    def _own_instance_running(self, port: int) -> bool:
        """True when this data folder's own app answers on ``port``.

        One short loopback probe of ``/app/network``, whose instance
        id only this folder's app reports. Anything else — silence,
        another program, another folder's app — is False, and the
        caller keeps the generic refusal.
        """
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
        try:
            conn.request("GET", "/app/network")
            resp = conn.getresponse()
            # A full peer list makes this answer tens of KiB; the
            # bound only keeps a squatter from feeding us a novel.
            data = resp.read(1024 * 1024 + 1)
            if resp.status != 200 or len(data) > 1024 * 1024:
                return False
            status = loads_strict_json(data.decode("utf-8"))
            return isinstance(status, dict) \
                and status.get("instance") == self.instance
        except (OSError, ValueError, UnicodeDecodeError,
                http.client.HTTPException):
            return False
        finally:
            conn.close()

    def _bind_stable(self) -> ThreadingHTTPServer:
        existing = self._read_origin()
        if existing is not None:
            port, self.instance = existing
            deadline = time.monotonic() + self._port_retry_seconds
            probed = False
            while True:
                try:
                    return self._bind(port)
                except OSError as exc:
                    if not probed:
                        probed = True
                        if self._own_instance_running(port):
                            # A second copy used to wait out the whole
                            # retry in silence and then blame "another
                            # program". It is us: say so at once.
                            raise OriginPortError(
                                "O CypherStack já está aberto neste "
                                "computador "
                                f"(http://127.0.0.1:{port}/). Use a "
                                "janela que já está aberta — uma "
                                "segunda cópia da mesma pasta não é "
                                "necessária, e nada foi alterado. Se "
                                "você não encontra a janela, reinicie "
                                "o computador e abra o CypherStack "
                                "de novo.") from exc
                    if time.monotonic() >= deadline:
                        raise OriginPortError(
                            "Outro programa está usando o endereço "
                            f"fixo do CypherStack neste computador "
                            f"(porta {port}), e ele não liberou em "
                            f"{self._port_retry_seconds:.0f} segundos. "
                            "Não vou mudar o endereço em silêncio, "
                            "porque a sua identidade e os seus "
                            "rascunhos moram nele. Feche o outro "
                            "programa (ou reinicie o computador) e "
                            "abra o CypherStack de novo — nada foi "
                            "perdido.") from exc
                    time.sleep(0.25)
        # First run: draw until one binds, persist only what bound,
        # and never run unpersisted — an identity created under an
        # address nobody wrote down is an identity lost on close.
        for _ in range(64):
            port = STABLE_PORT_MIN + secrets.randbelow(
                STABLE_PORT_MAX - STABLE_PORT_MIN + 1)
            try:
                server = self._bind(port)
            except OSError:
                continue
            self.instance = secrets.token_hex(16)
            try:
                _write_text_atomic(self.origin_path, json.dumps({
                    "format": ORIGIN_FORMAT, "port": port,
                    "instance": self.instance}, indent=2) + "\n")
            except OSError as exc:
                server.server_close()
                raise OriginPortError(
                    "Não consegui gravar o endereço fixo do "
                    f"CypherStack em {self.origin_path}, então não "
                    "abri o programa: sem esse arquivo, a identidade "
                    "criada agora sumiria ao fechar. Verifique o "
                    "espaço e as permissões da pasta de dados e "
                    "tente de novo.") from exc
            return server
        raise OriginPortError(
            "Não encontrei nenhuma porta livre para o endereço "
            "fixo do CypherStack. Feche alguns programas e tente "
            "de novo — nada foi alterado.")

    def start(self) -> str:
        """Bind node + app on loopback, start the scheduler, return URL."""
        self.node.serve(host="127.0.0.1")
        # serve() bound port 0; learn the real internal port so the
        # proxy and the self-peer check name the node correctly.
        self.node.port = self.node._server.server_address[1]
        try:
            if self._requested_port is None:
                self._server = self._bind_stable()
            else:
                if self.instance is None:
                    self.instance = secrets.token_hex(16)
                self._server = self._bind(self._requested_port)
        except BaseException:
            self.node.stop()  # never leave the embedded node behind
            raise
        self.port = self._server.server_address[1]
        self._server_thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.25}, daemon=True,
            name="cypherstack-desktop")
        self._server_thread.start()
        self._scheduler = threading.Thread(
            target=self._scheduler_loop, daemon=True,
            name="cypherstack-sync")
        self._scheduler.start()
        return self.url

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    def serve_forever(self) -> None:
        """Block until stopped (start() already serves in a thread)."""
        if self._server_thread is not None:
            while self._server_thread.is_alive():
                self._server_thread.join(timeout=0.5)

    def stop(self) -> None:
        with self._stop_lock:  # signal thread + finally may race here
            self._stopping.set()
            self._wake.set()
            if self._server is not None:
                self._server.shutdown()
                self._server.server_close()
                self._server = None
            self.node.stop()


def _short_error(exc: BaseException) -> str:
    """A stable, translatable code — never raw exception text.

    ``last_error`` is shown to a person ("Último problema: ..."), so
    an English socket traceback fragment is a bug, not diagnostics.
    The reader maps these codes to plain Portuguese/English; an
    unmapped code falls back to a generic sentence there.
    """
    # URLError wraps the cause; an SSLError's .reason is only text.
    reason = exc.reason if isinstance(exc, URLError) else exc
    if isinstance(reason, TimeoutError) or isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(reason, ConnectionRefusedError):
        return "unreachable"
    if isinstance(reason, socket.gaierror):
        return "unknown_host"  # name resolution failed
    if isinstance(reason, ssl.SSLError):
        # Also a ValueError, so this must come first: an untrusted
        # or broken certificate is not "not a CypherStack node".
        return "tls_error"
    if isinstance(exc, ValueError):
        return "bad_response"
    if isinstance(reason, OSError) or isinstance(exc, URLError):
        return "unreachable"
    return "sync_failed"


def find_web_dir() -> Path | None:
    """Reader assets: env override, packaged web/, checkout dist/.

    A candidate counts only with an ``index.html`` in it; an override
    pointing at nothing falls through instead of bricking the app.
    """
    here = Path(__file__).resolve().parent
    candidates = []
    override = os.environ.get("CYPHERSTACK_WEB_DIR")
    if override:
        candidates.append(Path(override))
    candidates.append(here / "web")
    candidates.append(here.parent / "frontend" / "dist")
    for candidate in candidates:
        if (candidate / "index.html").is_file():
            return candidate
    return None


class _AppServer(ThreadingHTTPServer):
    daemon_threads = True
    # POSIX: reuse lets a reopened app rebind its stable port while
    # closed connections linger in TIME_WAIT. Windows: SO_REUSEADDR
    # would let us bind a port another program is actively
    # listening on — exactly the silent theft the stable origin
    # must refuse — so there the retry loop does the waiting.
    allow_reuse_address = os.name != "nt"

    def handle_error(self, request, client_address):
        # Type-only, like the node: a handler bug must not become a
        # reader log with addresses in it.
        print("desktop request handler error (details suppressed)",
              file=sys.stderr)


_MISSING_WEB_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>CypherStack</title></head><body>
<h1>CypherStack</h1>
<p>Your local node is running, but the reader pages were not found
in this installation. Your data is untouched. Reinstalling the app,
or building the reader (<code>frontend/dist</code>), fixes this.</p>
</body></html>
"""


def _make_handler(app: DesktopApp):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30
        server_version = "CypherStack"
        sys_version = ""

        def log_message(self, *args):  # no access logs, by design
            pass

        def send_error(self, *args, **kwargs):
            # 501 for PUT/DELETE/anything unimplemented, a bad
            # request line: the body was never read, so this
            # connection must not be parsed further (smuggling).
            self.close_connection = True
            super().send_error(*args, **kwargs)

        def _refuse(self, status: int, payload: dict):
            """A refusal issued before the body was read: always close.

            Unread body bytes on a kept-alive connection are parsed
            as the next request — the 2026-12-17 review turned a
            cross-origin fetch's text body into a forged local
            control request (app header included) through exactly
            the Origin, Host, header, 413 and 404 refusals. Closing
            is the whole fix, and it is applied at every such door.
            """
            self.close_connection = True
            self._send_json(status, payload)

        def _guard_framing(self, *, body_allowed: bool) -> bool:
            """One plain Content-Length, or refuse and close.

            Chunked encoding, a duplicated or broken length, or a
            body on GET/HEAD leaves no safe request boundary.
            """
            length = declared_body_length(self.headers)
            if length is None or (length and not body_allowed):
                self._refuse(400, {"error": "invalid request framing"})
                return False
            self._declared_length = length
            return True

        # -- guards -----------------------------------------------------

        def _host_ok(self) -> bool:
            """Host must name this app on loopback (DNS rebinding)."""
            host = (self.headers.get("Host") or "").strip().lower()
            if not host:
                return False
            try:
                parsed = urlparse(f"//{host}")
                name, port = parsed.hostname, parsed.port
            except ValueError:
                return False
            return name in _LOOPBACK_NAMES and port == app.port

        def _origin_ok(self) -> bool:
            """No Origin (a local program) or this app's own origin."""
            origin = self.headers.get("Origin")
            if origin is None:
                return True
            try:
                parsed = urlparse(origin.strip())
                name, port = parsed.hostname, parsed.port
            except ValueError:
                return False
            return (parsed.scheme == "http"
                    and name in _LOOPBACK_NAMES and port == app.port)

        # -- plumbing -----------------------------------------------------

        def _send(self, status: int, body: bytes,
                  content_type: str, *, cache: str | None = None,
                  csp: str | None = None):
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Frame-Options", "DENY")
                if csp:
                    self.send_header("Content-Security-Policy", csp)
                if self.close_connection:
                    self.send_header("Connection", "close")
                if cache:
                    self.send_header("Cache-Control", cache)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

        def _send_json(self, status: int, payload: dict):
            self._send(status,
                       json.dumps(payload, ensure_ascii=False)
                       .encode("utf-8"),
                       "application/json; charset=utf-8",
                       cache="no-store")

        def _read_body(self, limit: int) -> bytes | None:
            """The body, or None when it is over ``limit`` (the caller
            refuses and closes — the unread bytes are never parsed
            as another request). Framing was settled by the guard."""
            length = self._declared_length
            if length > limit:
                return None
            return self.rfile.read(length) if length else b""

        def _proxy(self, method: str, path_qs: str, body: bytes):
            """Forward one API call to the embedded node, verbatim.

            Only Content-Type travels with it: cookies, Origin and
            anything else a browser attached stay at this door, and
            no CORS header is passed back — the reader is
            same-origin here and no other origin gets a grant. The
            per-run internal secret is added here and nowhere else:
            this proxy is the embedded node's only caller.
            """
            conn = http.client.HTTPConnection(
                "127.0.0.1", app.node.port, timeout=60)
            try:
                headers = {INTERNAL_TOKEN_HEADER: app._node_token}
                content_type = self.headers.get("Content-Type")
                if content_type:
                    headers["Content-Type"] = content_type
                conn.request(method, path_qs,
                             body=body if method == "POST" else None,
                             headers=headers)
                resp = conn.getresponse()
                data = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(data) > MAX_RESPONSE_BYTES:
                    self._send_json(502, {"error": "node response "
                                                   "too large"})
                    return
                self._send(resp.status, data,
                           resp.getheader("Content-Type")
                           or "application/json",
                           cache="no-store")
            except (OSError, http.client.HTTPException):
                self._send_json(502, {"error": "local node did not "
                                               "answer"})
            finally:
                conn.close()

        def _serve_static(self, path: str):
            web = app.web_dir
            if web is None:
                if path in ("/", "/index.html"):
                    self._send(200, _MISSING_WEB_PAGE.encode(),
                               "text/html; charset=utf-8",
                               cache="no-store", csp=READER_CSP)
                else:
                    self._send_json(404, {"error": "not found"})
                return
            relative = unquote(path).lstrip("/")
            target = (web / relative).resolve() if relative else None
            root = web.resolve()
            if target is not None and target.is_file() \
                    and target.is_relative_to(root):
                self._send_file(target)
                return
            if Path(relative).suffix:
                # A missing asset is a 404, not the SPA shell:
                # answering index.html for a .js hides the breakage
                # behind a blank page.
                self._send_json(404, {"error": "not found"})
                return
            self._send_file(root / "index.html")  # SPA page route

        def _send_file(self, path: Path):
            try:
                data = path.read_bytes()
            except OSError:
                self._send_json(404, {"error": "not found"})
                return
            kind, _ = mimetypes.guess_type(path.name)
            if path.suffix == ".js":
                kind = "text/javascript"
            elif path.suffix == ".mjs":
                kind = "text/javascript"
            cache = ("no-cache" if path.suffix == ".html"
                     else "public, max-age=3600")
            self._send(200, data,
                       (kind or "application/octet-stream")
                       + ("; charset=utf-8" if (kind or "").startswith(
                           ("text/", "application/json",
                            "image/svg")) else ""),
                       cache=cache, csp=READER_CSP)

        # -- routes ---------------------------------------------------------

        def do_GET(self):  # noqa: N802 - http.server naming
            if not self._guard_framing(body_allowed=False):
                return
            if not self._host_ok():
                self._refuse(403, {"error": "forbidden host"})
                return
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/app/network":
                self._send_json(200, app.network_status())
            elif path.startswith("/app/"):
                self._send_json(404, {"error": "unknown endpoint"})
            elif path in _NODE_GET_EXACT \
                    or path.startswith(_NODE_GET_PREFIXES):
                query = f"?{parsed.query}" if parsed.query else ""
                self._proxy("GET", path + query, b"")
            else:
                self._serve_static(path)

        def do_HEAD(self):  # noqa: N802
            self.do_GET()

        def do_POST(self):  # noqa: N802
            if not self._guard_framing(body_allowed=True):
                return
            if not self._host_ok():
                self._refuse(403, {"error": "forbidden host"})
                return
            if not self._origin_ok():
                # A web page from another origin cannot publish,
                # retract or flip the switch through this app.
                self._refuse(403, {"error": "forbidden origin"})
                return
            path = urlparse(self.path).path
            if path in ("/app/network", "/app/import-item"):
                # Both control POSTs behind the same guards: loopback
                # Host and own Origin above, the app header here. The
                # import path is quota-exempt and truthful, so it
                # must never be easier to reach than the switch.
                if self.headers.get(APP_HEADER) != "1":
                    self._refuse(403, {
                        "error": f"{APP_HEADER}: 1 header required"})
                    return
                body = self._read_body(
                    MAX_CONTROL_BYTES if path == "/app/network"
                    else MAX_IMPORT_BYTES)
                if body is None:
                    self._refuse(413, {"error": "request too large"})
                    return
                try:
                    # The strict loader, like every other door: a
                    # duplicated key, a lone surrogate, or nesting
                    # the parser cannot hold is one clean refusal.
                    payload = loads_strict_json(body.decode("utf-8")) \
                        if body else None
                except (ValueError, UnicodeDecodeError):
                    payload = None
                if payload is None:
                    self._send_json(400, {
                        "error_code": "bad_action"
                        if path == "/app/network" else "invalid_import",
                        "message": "request must be a JSON object"})
                    return
                try:
                    if path == "/app/network":
                        self._send_json(200, app.apply_action(payload))
                    else:
                        self._send_json(
                            200, {"status": app.import_item(payload)})
                except AppError as exc:
                    self._send_json(400, {"error_code": exc.code,
                                          "message": exc.message})
                return
            if path.startswith("/app/"):
                self._refuse(404, {"error": "unknown endpoint"})
                return
            if path == "/sync":
                # Answered here, in the node's shape: the embedded
                # node's peer list is empty by design, and a round
                # happens only when the person switched the network
                # on. Off is an honest empty result, not a dial.
                if self._read_body(MAX_CONTROL_BYTES) is None:
                    self._refuse(413, {"error": "request too large"})
                    return
                self._send_json(200, {"synced": app.sync_round()})
                return
            if path in _NODE_POST_CAPS:
                body = self._read_body(_NODE_POST_CAPS[path])
                if body is None:
                    self._refuse(413, {"error": "request too large"})
                    return
                self._proxy("POST", path, body)
                return
            self._refuse(404, {"error": "unknown endpoint"})

    return Handler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cypherstack.desktop",
        description="CypherStack local app: reader + your own node "
                    "on loopback, network off until you switch it on.")
    parser.add_argument("--data", default=str(Path.home() / ".cypherstack"),
                        help="data directory (posts + app settings)")
    parser.add_argument("--host", default="127.0.0.1",
                        help="loopback only (127.0.0.1)")
    parser.add_argument("--port", type=int, default=None,
                        help="port to serve on; default is the stable "
                             "per-data-folder origin (identity lives "
                             "under it), 0 is ephemeral for tests")
    parser.add_argument("--ready-file", default=None,
                        help="write {\"url\", \"port\"} JSON here when ready")
    parser.add_argument("--sync-interval", type=float,
                        default=DEFAULT_SYNC_INTERVAL_SECONDS,
                        help="seconds between sync rounds while the "
                             "network is on (default 300)")
    parser.add_argument("--tor-proxy", default=None,
                        help="Tor SOCKS5 proxy host:port for .onion peers")
    args = parser.parse_args(argv)
    try:
        app = DesktopApp(args.data, host=args.host, port=args.port,
                         sync_interval=args.sync_interval,
                         tor_proxy=args.tor_proxy)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        url = app.start()
    except OriginPortError as exc:
        # A person is waiting on this: the launcher reads the reason
        # from the ready file and shows it verbatim.
        if args.ready_file:
            try:
                _write_text_atomic(Path(args.ready_file), json.dumps(
                    {"error": str(exc)}, ensure_ascii=False) + "\n")
            except OSError:
                pass
        print(str(exc), file=sys.stderr)
        return 3
    except OSError as exc:
        print(f"error: could not start on {args.host}:{args.port}: {exc}",
              file=sys.stderr)
        return 2
    if args.ready_file:
        _write_text_atomic(Path(args.ready_file), json.dumps(
            {"url": url, "port": app.port}) + "\n")
    print(f"CypherStack running at {url}", flush=True)

    def _terminate(signum, frame):  # clean stop on terminate
        threading.Thread(target=app.stop, daemon=True).start()

    for name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, name, None)
        if sig is not None:
            try:
                signal.signal(sig, _terminate)
            except (ValueError, OSError):
                pass  # not the main thread / unsupported platform
    try:
        app.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
