"""Volunteer node.

A volunteer node is the only "server" CypherStack has — and there is no
center, because anyone can run one and every node is equal:

- it stores verified posts (content-addressed, on disk);
- it serves them over plain HTTP to readers and to other nodes;
- it gossips with its peers, pulling any post it does not have yet;
- it logs nothing about readers by default — no IPs, no user agents,
  no access log at all. A node operator who wants logs must opt in
  explicitly, and readers are told so by the node's own policy.

There is no account system, no admin panel, no delete button that works
across the network. A node operator can delete a post from *their own*
disk; the post survives on every other node that replicated it. That is
the point: taking down one node takes down nothing.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import URLError

from .directory import PeerDirectory
from .post import Post
from .store import ContentStore

DEFAULT_PORT = 8777


class VolunteerNode:
    """A store + HTTP server + gossip peer, all in one small object."""

    def __init__(self, name: str, data_dir: str | Path,
                 port: int = DEFAULT_PORT) -> None:
        self.name = name
        self.port = port
        self.store = ContentStore(Path(data_dir))
        self.peers: list[str] = []          # peer base URLs, e.g. http://host:8777
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # -- publishing & reading ----------------------------------------------
    def publish(self, post: Post) -> bool:
        """Accept a post into this node (verified at the store door)."""
        return self.store.put(post)

    def get_post(self, cid: str) -> Post | None:
        return self.store.get(cid)

    def list_posts(self) -> list[Post]:
        return self.store.all()

    def post_count(self) -> int:
        return len(self.store)

    # -- peers & gossip ------------------------------------------------------
    def add_peer(self, base_url: str) -> None:
        base_url = base_url.rstrip("/")
        if base_url not in self.peers and base_url != self.base_url:
            self.peers.append(base_url)

    def load_directory(self, directory: PeerDirectory,
                       now: int | None = None) -> int:
        """Adopt the peers from a signed directory. Returns peers added.

        The directory is verified first (signature, expiry, well-formed
        URLs); a directory that fails verification adds nothing. Trust
        in the *maintainer* is the operator's decision — this method
        only checks that the list really came from them, unaltered.
        """
        if not directory.verify(now):
            return 0
        added = 0
        for peer in directory.peer_urls:
            if peer not in self.peers and peer != self.base_url:
                self.peers.append(peer)
                added += 1
        return added

    def load_directory_json(self, raw: str, now: int | None = None) -> int:
        """Load a directory from its JSON text. Returns peers added (0 if
        the JSON is malformed or the directory fails verification)."""
        try:
            directory = PeerDirectory.from_json(raw)
        except (ValueError, KeyError, json.JSONDecodeError):
            return 0
        return self.load_directory(directory, now)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def sync_with_peer(self, peer_url: str) -> int:
        """Pull every post the peer has that we lack. Returns new posts."""
        try:
            with urlopen(f"{peer_url.rstrip('/')}/posts", timeout=10) as resp:
                listing = json.loads(resp.read().decode("utf-8"))
        except (URLError, OSError, ValueError, json.JSONDecodeError):
            return 0
        new = 0
        for cid in listing.get("cids", []):
            if self.store.has(cid):
                continue
            try:
                with urlopen(f"{peer_url.rstrip('/')}/post/{cid}", timeout=10) as resp:
                    post = Post.from_json(resp.read().decode("utf-8"))
            except (URLError, OSError, ValueError, json.JSONDecodeError):
                continue
            if self.store.put(post):
                new += 1
        return new

    def gossip(self) -> dict[str, int]:
        """One sync round with every known peer. Returns {peer: new_posts}."""
        return {peer: self.sync_with_peer(peer) for peer in self.peers}

    # -- HTTP serving ---------------------------------------------------------
    def serve(self, host: str = "127.0.0.1") -> None:
        """Serve the HTTP API in a background thread (non-blocking)."""
        node = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):  # no access logs, by design
                pass

            def _send_json(self, payload: dict | list, status: int = 200) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802 - http.server naming
                if self.path == "/posts":
                    self._send_json({"cids": sorted(node.store.cids())})
                elif self.path.startswith("/post/"):
                    cid = self.path[len("/post/"):]
                    post = node.store.get(cid)
                    if post is None:
                        self._send_json({"error": "not found"}, status=404)
                    else:
                        self._send_json(post.to_dict())
                elif self.path == "/info":
                    self._send_json({
                        "node": node.name,
                        "posts": node.post_count(),
                        "peers": node.peers,
                        "version": "cypherstack/0.1",
                    })
                else:
                    self._send_json({"error": "unknown endpoint"}, status=404)

            def do_POST(self):  # noqa: N802 - http.server naming
                if self.path == "/post":
                    length = int(self.headers.get("Content-Length", 0))
                    try:
                        post = Post.from_json(self.rfile.read(length).decode("utf-8"))
                    except (ValueError, KeyError, json.JSONDecodeError):
                        self._send_json({"error": "invalid post"}, status=400)
                        return
                    if node.publish(post):
                        self._send_json({"stored": True, "cid": post.cid})
                    else:
                        self._send_json({"error": "verification failed"}, status=400)
                elif self.path == "/sync":
                    results = node.gossip()
                    self._send_json({"synced": results})
                else:
                    self._send_json({"error": "unknown endpoint"}, status=404)

        self._server = ThreadingHTTPServer((host, self.port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    # -- local push (used by the demo and tests, no HTTP needed) -------------
    def push_to(self, other: "VolunteerNode") -> int:
        """Copy every post we hold into another node object. Returns new."""
        new = 0
        for post in self.store.all():
            if not other.store.has(post.cid) and other.publish(post):
                new += 1
        return new


def publish_post(node_url: str, post: Post, timeout: int = 10) -> bool:
    """Publish a post to a remote node over HTTP. Returns success."""
    try:
        req = Request(f"{node_url.rstrip('/')}/post",
                      data=post.to_json().encode("utf-8"),
                      headers={"Content-Type": "application/json"},
                      method="POST")
        with urlopen(req, timeout=timeout) as resp:
            return resp.status == 200
    except (URLError, OSError):
        return False
