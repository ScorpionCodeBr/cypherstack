"""Regression tests for the hidden-client reader/node findings.

A first-time user following the README, opening the reader from a
different origin than the node, and mistyping CLI flags found:
the reader claimed "Published" (and deleted the draft) for a post
the node had silently refused under its anti-spam quota, the node
sent no CORS headers so a cross-origin reader could not talk to it
at all, and operator mistakes in the CLI produced tracebacks.

The reader half of the publish fix lives in the frontend
(``publish``/``publishEncrypted`` confirm by read-back and the
draft is only cleared on confirmation); the node-side contract
that makes read-back necessary — and sufficient — is pinned here:
an over-quota POST still answers ``{"stored": true}`` (no quota
oracle), while the read-back GET honestly 404s.

Run with:  .venv/bin/python -m pytest tests/test_reader_node_fixes.py -v
"""

import json
import socket
import subprocess
import sys
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from cypherstack.antispam import AdmissionPolicy
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post

ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _request(method: str, url: str, body: bytes | None = None,
             headers: dict | None = None):
    """(status, headers, body) without raising on HTTP errors."""
    request = Request(url, data=body, method=method,
                      headers=headers or {})
    try:
        with urlopen(request, timeout=5) as resp:
            return resp.status, resp.headers, resp.read()
    except HTTPError as exc:
        return exc.code, exc.headers, exc.read()


def _serving_node(tmp_path, **kwargs) -> VolunteerNode:
    node = VolunteerNode("cors-node", tmp_path / "node",
                         port=_free_port(), **kwargs)
    node.serve()
    return node


def test_cors_preflight_allows_browser_publish(tmp_path):
    node = _serving_node(tmp_path)
    try:
        status, headers, body = _request(
            "OPTIONS", f"{node.base_url}/post",
            headers={
                "Origin": "https://reader.example",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            })
        assert status == 204
        assert body == b""
        assert headers.get("Access-Control-Allow-Origin") == "*"
        methods = headers.get("Access-Control-Allow-Methods", "")
        assert "GET" in methods and "POST" in methods
        assert "Content-Type" in headers.get(
            "Access-Control-Allow-Headers", "")
        # The API is unauthenticated: credentials are never allowed,
        # so a browser can never be made to attach any.
        assert headers.get("Access-Control-Allow-Credentials") is None
    finally:
        node.stop()


def test_cors_headers_on_success_and_error_responses(tmp_path):
    node = _serving_node(tmp_path)
    try:
        author = Identity.generate()
        post = Post.create(author, "Cross-origin", "Readable anywhere.")
        cases = [
            _request("GET", f"{node.base_url}/info",
                     headers={"Origin": "https://reader.example"}),
            _request("GET", f"{node.base_url}/post/{post.cid}",
                     headers={"Origin": "https://reader.example"}),
            _request("POST", f"{node.base_url}/post",
                     body=post.to_json().encode("utf-8"),
                     headers={"Origin": "https://reader.example",
                              "Content-Type": "application/json"}),
            _request("POST", f"{node.base_url}/post", body=b"not json",
                     headers={"Origin": "https://reader.example",
                              "Content-Type": "application/json"}),
        ]
        assert [status for status, _, _ in cases] == [200, 404, 200, 400]
        for _, headers, _ in cases:
            assert headers.get("Access-Control-Allow-Origin") == "*"
            assert headers.get("Access-Control-Allow-Credentials") is None
    finally:
        node.stop()


def test_quota_refused_post_answers_stored_but_read_back_404s(tmp_path):
    """The contract the reader's read-back relies on: the POST
    response must not become a quota oracle, so it says "stored"
    even when local policy dropped the post — and the only honest
    confirmation is reading the post back, which 404s here. A
    reader that trusts the POST response claims "Published" for a
    post nobody holds."""
    node = _serving_node(
        tmp_path,
        admission_policy=AdmissionPolicy(
            max_posts_per_author_per_hour=0,
            max_posts_per_author_per_day=0,
            max_new_authors_per_day=0))
    try:
        author = Identity.generate()
        post = Post.create(author, "Over quota", "Refused silently.")
        status, _, body = _request(
            "POST", f"{node.base_url}/post",
            body=post.to_json().encode("utf-8"),
            headers={"Content-Type": "application/json"})
        assert status == 200
        assert json.loads(body) == {"stored": True, "cid": post.cid}
        # Read-back: the node does not hold it. Not published.
        status, _, _ = _request("GET", f"{node.base_url}/post/{post.cid}")
        assert status == 404
        assert node.post_count() == 0
    finally:
        node.stop()


def _run_cli(script: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / script), *args],
        capture_output=True, text=True, timeout=30, cwd=ROOT)


def test_cli_run_node_operator_errors_are_clean(tmp_path):
    data_file = tmp_path / "not-a-directory"
    data_file.write_text("occupied", encoding="utf-8")
    cases = [
        ("--port", "99999"),
        ("--port", "0"),
        ("--sync-every", "0"),
        ("--max-posts", "-1"),
        ("--tls-cert", "cert.pem"),
        ("--peer", "notaurl"),
        ("--peer", "http://localhost:8777"),  # this node itself
        ("--peer", "ws://127.0.0.1:8777"),
        ("--data", str(data_file), "--port", str(_free_port())),
        ("--data", str(tmp_path / "tls"), "--port", str(_free_port()),
         "--tls-cert", str(tmp_path / "missing-cert.pem"),
         "--tls-key", str(tmp_path / "missing-key.pem")),
        ("--data", str(tmp_path / "del"), "--port", str(_free_port()),
         "--delete-cid", "garbage"),
    ]
    for args in cases:
        result = _run_cli("run_node.py", *args)
        assert result.returncode != 0, args
        assert "Traceback" not in result.stderr, args
        assert "error" in result.stderr.lower(), args


def test_cli_run_node_address_in_use_is_clean(tmp_path):
    with socket.socket() as blocker:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        port = blocker.getsockname()[1]
        result = _run_cli(
            "run_node.py", "--data", str(tmp_path / "node"),
            "--port", str(port))
    assert result.returncode == 1
    assert "Traceback" not in result.stderr
    assert "cannot start node" in result.stderr


def test_cli_status_page_unwritable_out_is_clean(tmp_path):
    result = _run_cli(
        "status_page.py", "--peer", "http://127.0.0.1:9",
        "--out", str(tmp_path / "missing-dir" / "status.html"))
    assert result.returncode == 1
    assert "Traceback" not in result.stderr
    assert "cannot write" in result.stderr
