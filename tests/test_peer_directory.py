"""Tests for the signed peer directory (CypherStack v0.2).

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import tempfile
import time
from pathlib import Path

import pytest

from cypherstack.directory import PeerDirectory, compute_directory_id
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode


@pytest.fixture()
def maintainer():
    return Identity.generate()


PEERS = ["http://node-a.example:8777", "http://node-b.example:8777",
         "http://abcdefghijklmnop1234567890abcdefghijklmnop1234567890abcd.onion:8777"]


def test_directory_is_signed_and_verifies(maintainer):
    directory = PeerDirectory.create(maintainer, PEERS)
    assert directory.directory_id.startswith("csd1-")
    assert directory.signature
    assert directory.verify()
    assert directory.peer_urls == sorted(PEERS)


def test_directory_json_roundtrip(maintainer):
    directory = PeerDirectory.create(maintainer, PEERS, valid_days=7)
    restored = PeerDirectory.from_json(directory.to_json())
    assert restored.verify()
    assert restored.directory_id == directory.directory_id
    assert restored.peer_urls == directory.peer_urls
    assert restored.valid_until == directory.created_at + 7 * 86400


def test_directory_id_matches_content(maintainer):
    directory = PeerDirectory.create(maintainer, PEERS)
    assert directory.directory_id == compute_directory_id(
        directory._unsigned_payload())


def test_tampered_peer_list_is_rejected(maintainer):
    directory = PeerDirectory.create(maintainer, PEERS)
    data = directory.to_dict()
    data["peers"] = ["http://evil.example:8777"]
    assert not PeerDirectory.from_dict(data).verify()


def test_tampered_signature_is_rejected(maintainer):
    directory = PeerDirectory.create(maintainer, PEERS)
    data = directory.to_dict()
    data["signature"] = "00" * 64
    assert not PeerDirectory.from_dict(data).verify()


def test_tampered_maintainer_is_rejected(maintainer):
    directory = PeerDirectory.create(maintainer, PEERS)
    data = directory.to_dict()
    data["maintainer"] = Identity.generate().public_key_hex
    assert not PeerDirectory.from_dict(data).verify()


def test_expired_directory_is_rejected(maintainer):
    directory = PeerDirectory.create(maintainer, PEERS,
                                     valid_days=1, created_at=1000)
    assert directory.verify(now=1000 + 3600)
    assert not directory.verify(now=1000 + 86400)
    assert directory.is_expired(now=1000 + 86400)


def test_directory_dedupes_and_sorts_peers(maintainer):
    directory = PeerDirectory.create(
        maintainer, ["http://b.example:8777", "http://a.example:8777",
                     "http://b.example:8777", "http://a.example:8777/"])
    assert directory.peer_urls == ["http://a.example:8777",
                                   "http://b.example:8777"]


def test_directory_rejects_bad_peer_urls(maintainer):
    for bad in ["ftp://node.example:8777", "not-a-url", "",
                "http://node.example:8777/path", "http://node.example:8777/?x=1"]:
        with pytest.raises(ValueError):
            PeerDirectory.create(maintainer, [bad])
    with pytest.raises(ValueError):
        PeerDirectory.create(maintainer, [])
    with pytest.raises(ValueError):
        PeerDirectory.create(maintainer, PEERS, valid_days=0)


def test_node_loads_verified_directory(maintainer):
    with tempfile.TemporaryDirectory() as tmp:
        node = VolunteerNode("reader", Path(tmp) / "node", port=18796)
        directory = PeerDirectory.create(maintainer, PEERS)
        assert node.load_directory(directory) == 3
        assert node.peers == sorted(PEERS)
        # Loading the same directory again adds nothing new.
        assert node.load_directory(directory) == 0


def test_node_skips_itself_when_listed(maintainer):
    # A directory naming this node's own loopback address is refused
    # whole (F7): directory peers must be public or .onion, so the
    # node never adopts itself — or any internal address — from a
    # third party's list. The operator may still add_peer a LAN
    # address explicitly.
    with tempfile.TemporaryDirectory() as tmp:
        node = VolunteerNode("reader", Path(tmp) / "node", port=18797)
        with pytest.raises(ValueError):
            PeerDirectory.create(
                maintainer, [node.base_url, "http://other.example:8777"])
        assert node.add_peer(node.base_url) is False  # never itself
        assert node.peers == []


def test_node_refuses_itself_under_any_spelling():
    # Copying this node's own address into --peer was caught only
    # for the exact http://127.0.0.1:<port> spelling: localhost,
    # ws://, 0.0.0.0, [::1], https and the node's own .onion were
    # adopted as a "peer", so gossip synced the node with itself
    # and reported a healthy zero while no other node was contacted.
    own_onion = "a" * 56 + ".onion"
    with tempfile.TemporaryDirectory() as tmp:
        node = VolunteerNode("reader", Path(tmp) / "node", port=18799,
                             onion_address=own_onion)
        for url in ("http://localhost:18799", "ws://127.0.0.1:18799",
                    "http://0.0.0.0:18799", "http://[::1]:18799",
                    "https://127.0.0.1:18799", "wss://localhost:18799/",
                    f"http://{own_onion}:18799", f"http://{own_onion}"):
            assert node.add_peer(url) is False, url
        assert node.peers == []
        # Another local node (different port) and another onion are
        # genuine peers and stay allowed.
        assert node.add_peer("http://localhost:18800")
        assert node.add_peer("http://" + "b" * 56 + ".onion:18799")
        # Bound to one specific non-loopback address, loopback at
        # the same port is a different local node, not itself.
        node._bind_host = "192.0.2.10"
        assert node.add_peer("http://127.0.0.1:18799")


def test_node_rejects_forged_or_expired_directory(maintainer):
    with tempfile.TemporaryDirectory() as tmp:
        node = VolunteerNode("reader", Path(tmp) / "node", port=18798)
        forged = PeerDirectory.from_dict({
            **PeerDirectory.create(maintainer, PEERS).to_dict(),
            "peers": ["http://evil.example:8777"],
        })
        assert node.load_directory(forged) == 0
        assert node.peers == []
        expired = PeerDirectory.create(maintainer, PEERS,
                                       valid_days=1, created_at=1000)
        assert node.load_directory(expired, now=1000 + 86400) == 0
        assert node.peers == []


def test_node_loads_directory_from_json(maintainer):
    with tempfile.TemporaryDirectory() as tmp:
        node = VolunteerNode("reader", Path(tmp) / "node", port=18799)
        directory = PeerDirectory.create(maintainer, PEERS[:2])
        assert node.load_directory_json(directory.to_json()) == 2
        assert node.load_directory_json("not json at all") == 0
        assert node.load_directory_json(json.dumps({"bogus": True})) == 0
