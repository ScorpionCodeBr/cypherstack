"""Operator peer URLs are public, so they are validated like the rest.

``GET /info`` serves a node's peer list verbatim and the status
page republishes it, yet an operator ``--peer`` used to be adopted
exactly as typed: credentials or a query token pasted into it were
handed to anyone who asked ``/info``, and a query, fragment,
missing host or impossible port made a peer gossip could only ever
fail against, silently, every round. Signed-directory peers and
the reader's node address already had this discipline.

Run with:  .venv/bin/python -m pytest tests/test_peer_url.py -v
"""

import json
import socket
import subprocess
import sys
from pathlib import Path
from urllib.request import urlopen

import pytest

from cypherstack.node import VolunteerNode, validate_peer_url

ROOT = Path(__file__).resolve().parent.parent

REFUSED = (
    "https://operator:hunter2-secret@peer.example:8777",
    "https://@peer.example:8777",
    "http://peer.example:8777/?token=hunter2-secret",
    "http://peer.example:8777/#hunter2-secret",
    "http://peer.example:99999",
    "http://peer.example:notaport",
    "http://peer.example:0",
    "ftp://peer.example:21",
    "http:///no-host",
    "not a url",
    "http://peer.example:8777/po sts",
    "http://peer.example\\@other.example:8777",
    "http://peer%0a.example:8777",
    "http://[::1",
    "",
)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_refused_peer_urls_never_reach_the_public_info_list(tmp_path):
    node = VolunteerNode("n", tmp_path / "node", port=_free_port())
    for url in REFUSED:
        with pytest.raises(ValueError) as excinfo:
            validate_peer_url(url)
        # The refusal itself never echoes the pasted secret.
        assert "hunter2-secret" not in str(excinfo.value)
        assert node.add_peer(url) is False, url
        assert node.sync_with_peer(url) == 0, url
    assert node.peers == []
    node.serve()
    try:
        with urlopen(node.base_url + "/info", timeout=5) as resp:
            info = json.loads(resp.read())
        assert info["peers"] == []
        assert "hunter2-secret" not in json.dumps(info)
    finally:
        node.stop()


def test_genuine_peers_still_work_and_normalize(tmp_path):
    node = VolunteerNode("n", tmp_path / "node", port=_free_port())
    onion = "b" * 56 + ".onion"
    # Loopback, LAN, onion, WebSocket, IPv6 and a reverse-proxy
    # subpath are all genuine operator choices.
    assert node.add_peer(" HTTP://Localhost:18800/ ")
    assert node.add_peer("http://192.168.1.20:8777")
    assert node.add_peer(f"http://{onion}:8777")
    assert node.add_peer("wss://peer.example:8777/")
    assert node.add_peer("http://[::1]:18801")
    assert node.add_peer("https://peer.example/cypherstack/")
    assert node.peers == [
        "http://localhost:18800",
        "http://192.168.1.20:8777",
        f"http://{onion}:8777",
        "wss://peer.example:8777",
        "http://[::1]:18801",
        "https://peer.example/cypherstack",
    ]
    # Another spelling of an adopted peer is the same peer, for
    # both adding and removing.
    assert node.add_peer("http://LOCALHOST:18800") is False
    assert node.remove_peer("HTTP://localhost:18800/")
    assert "http://localhost:18800" not in node.peers


def test_clis_refuse_secret_peer_urls_without_echoing_them(tmp_path):
    cases = (
        ("run_node.py", "--data", str(tmp_path / "n"),
         "--port", str(_free_port()),
         "--peer", "https://operator:hunter2-secret@peer.example:8777"),
        ("run_node.py", "--data", str(tmp_path / "n"),
         "--port", str(_free_port()),
         "--peer", "http://peer.example:99999"),
        ("status_page.py",
         "--peer", "http://peer.example:8777/?token=hunter2-secret"),
    )
    for script, *args in cases:
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / script), *args],
            capture_output=True, text=True, timeout=30, cwd=ROOT)
        assert result.returncode != 0, args
        assert "Traceback" not in result.stderr
        assert "--peer" in result.stderr
        assert "hunter2-secret" not in result.stderr + result.stdout
