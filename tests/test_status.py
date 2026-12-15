"""Tests for the public network-status page (v1.0).

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import socket
from urllib.request import urlopen

import pytest

from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.status import (
    MAX_STATUS_CIDS_PER_PEER,
    MAX_STATUS_PEERS,
    NodeSample,
    collect_status,
    render_status_page,
    sample_from_listing,
)

CID_A = "cs1-" + "a" * 64
CID_B = "cs1-" + "b" * 64
CID_C = "cs1-" + "c" * 64


def _fetch(listings):
    def fetch(url):
        value = listings[url]
        if isinstance(value, Exception):
            raise value
        return value
    return fetch


def test_copies_counted_once_per_node_and_unreachable_counted():
    status = collect_status(
        ["http://one", "http://two", "http://down"],
        _fetch({
            "http://one": {"cids": [CID_A, CID_A, CID_B]},
            "http://two": {"cids": [CID_A]},
            "http://down": OSError("refused"),
        }),
        now=1234)
    assert status.nodes_sampled == 3
    assert status.nodes_reachable == 2
    assert status.nodes_unreachable == 1
    assert status.copies_per_post() == {CID_A: 2, CID_B: 1}
    data = status.to_dict()
    assert data["generated_at"] == 1234
    assert data["distinct_posts"] == 2
    assert data["copies_histogram"] == {"1": 1, "2": 1}
    # Least-copied first: the fragile post leads.
    assert data["posts"][0] == {"cid": CID_B, "copies": 1}
    assert "no reader data" in data["basis"]


def test_malformed_listings_are_unreachable_never_invented():
    for listing in (None, [], "cids", {}, {"cids": "nope"},
                    {"cids": [123, None, "../../info", "cs1-XYZ"]}):
        sample = sample_from_listing("http://x", listing)
        if isinstance(listing, dict) and isinstance(
                listing.get("cids"), list):
            assert sample.reachable and sample.cids == frozenset()
        else:
            assert not sample.reachable


def test_duplicate_peers_sampled_once_and_peer_cap():
    urls = [f"http://n{i}" for i in range(MAX_STATUS_PEERS + 50)]
    status = collect_status(
        urls + urls[:5], _fetch({url: {"cids": []} for url in urls}),
        now=1)
    assert status.nodes_sampled == MAX_STATUS_PEERS


def test_listing_truncation_is_reported():
    many = [f"cs1-{i:064x}" for i in range(MAX_STATUS_CIDS_PER_PEER + 5)]
    sample = sample_from_listing("http://big", {"cids": many})
    assert sample.truncated
    assert len(sample.cids) == MAX_STATUS_CIDS_PER_PEER


def test_local_sample_included_without_polling_itself():
    local = NodeSample(url="http://me", reachable=True,
                       cids=frozenset({CID_C}))
    status = collect_status(
        ["http://me", "http://peer"],
        _fetch({"http://peer": {"cids": [CID_C]}}),
        now=1, local=local)
    assert status.nodes_sampled == 2
    assert status.copies_per_post() == {CID_C: 2}


def test_page_escapes_peer_urls_and_tracks_nobody():
    evil = 'http://x"><script>alert(1)</script>'
    status = collect_status(
        [evil], _fetch({evil: {"cids": [CID_A]}}), now=1)
    page = render_status_page(status)
    assert "<script>" not in page
    assert "&lt;script&gt;" in page
    assert "not a census" in page
    assert "No reader data" in page
    assert "http://" not in page.split("Sampled nodes")[0].split(
        "<body>")[1].replace("<code>GET /posts</code>", "")


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def two_nodes(tmp_path):
    one = VolunteerNode("one", tmp_path / "one", port=_free_port())
    two = VolunteerNode("two", tmp_path / "two", port=_free_port())
    author = Identity.generate()
    shared = Post.create(author, "Shared", "on both", created_at=1000)
    only_one = Post.create(author, "Only one", "fragile",
                           created_at=1001)
    assert one.publish(shared) and one.publish(only_one)
    assert two.publish(shared)
    one.add_peer(two.base_url)
    one.add_peer("http://127.0.0.1:1")  # nothing listens: unreachable
    one.serve()
    two.serve()
    yield one, shared, only_one
    one.stop()
    two.stop()


def test_node_serves_status_page_and_json(two_nodes):
    node, shared, only_one = two_nodes
    with urlopen(f"{node.base_url}/status.json") as resp:
        data = json.loads(resp.read().decode("utf-8"))
    assert data["nodes_sampled"] == 3
    assert data["nodes_reachable"] == 2
    assert data["nodes_unreachable"] == 1
    copies = {row["cid"]: row["copies"] for row in data["posts"]}
    assert copies == {shared.cid: 2, only_one.cid: 1}
    with urlopen(f"{node.base_url}/status") as resp:
        assert resp.headers.get("Content-Type").startswith("text/html")
        page = resp.read().decode("utf-8")
    assert "2 of 3" in page and shared.cid in page
    with urlopen(f"{node.base_url}/info") as resp:
        assert json.loads(resp.read())["status_page"] is True


def test_status_is_cached_so_requests_do_not_repoll(two_nodes):
    node, shared, _ = two_nodes
    first = node.network_status()
    # A new local post must not appear until the cache expires or a
    # forced recomputation: /status is not a polling amplifier.
    author = Identity.generate()
    node.publish(Post.create(author, "Later", "cached out",
                             created_at=1002))
    assert node.network_status() is first
    refreshed = node.network_status(force=True)
    assert refreshed is not first
    assert refreshed.to_dict()["distinct_posts"] == 3
