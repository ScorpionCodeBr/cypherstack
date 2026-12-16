"""Tests for the public network-status page (v1.0).

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import socket
from urllib.request import urlopen

import pytest

from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.retract import create_retract_statement
from cypherstack.revocation import create_revoke_statement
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
ENC_A = "cs1-enc-" + "a" * 64
ENC_B = "cs1-enc-" + "b" * 64
AUTHOR_A = "a" * 64
AUTHOR_B = "b" * 64
RID_A = "cs1-rev-" + "a" * 64
RID_B = "cs1-rev-" + "b" * 64
REV_A = {"author": AUTHOR_A, "kind": "revoke", "seq": 2, "rid": RID_A}
REV_B = {"author": AUTHOR_B, "kind": "commit", "seq": 1, "rid": RID_B}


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
    intro = page.split("Sampled nodes")[0].split("<body>")[1]
    intro = intro.replace("<code>GET /posts</code>", "")
    intro = intro.replace("<code>GET /encrypted</code>", "")
    intro = intro.replace("<code>GET /retracts</code>", "")
    intro = intro.replace("<code>GET /revocations</code>", "")
    assert "http://" not in intro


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


def test_encrypted_copies_counted_once_per_node():
    status = collect_status(
        ["http://one", "http://two"],
        _fetch({
            "http://one": {"cids": [CID_A],
                           "encrypted_cids": [ENC_A, ENC_A, ENC_B]},
            "http://two": {"cids": [],
                           "encrypted_cids": [ENC_A, "cs1-enc-XYZ", 123]},
        }),
        now=1)
    assert status.copies_per_encrypted_post() == {ENC_A: 2, ENC_B: 1}
    data = status.to_dict()
    assert data["distinct_encrypted_posts"] == 2
    assert data["encrypted_copies_histogram"] == {"1": 1, "2": 1}
    # Least-copied first: the fragile envelope leads.
    assert data["encrypted_posts"][0] == {"cid": ENC_B, "copies": 1}
    assert data["encrypted_posts_truncated"] is False
    assert [node["encrypted_posts"] for node in data["nodes"]] == [2, 1]
    assert "GET /encrypted" in data["basis"]
    page = render_status_page(status)
    assert "Copies per encrypted post (least-copied first)" in page
    assert ENC_B in page and "2 distinct encrypted posts" in page


def test_encrypted_unknown_is_not_zero_and_node_stays_reachable():
    # Absent key (older peer/fetcher) and malformed value both mean
    # unknown, never zero; the posts listing still counts.
    for listing in ({"cids": [CID_A]},
                    {"cids": [CID_A], "encrypted_cids": "nope"},
                    {"cids": [CID_A], "encrypted_cids": None}):
        sample = sample_from_listing("http://x", listing)
        assert sample.reachable and sample.cids == frozenset({CID_A})
        assert sample.encrypted_cids is None
    status = collect_status(
        ["http://old", "http://empty"],
        _fetch({
            "http://old": {"cids": [CID_A]},
            "http://empty": {"cids": [], "encrypted_cids": []},
        }),
        now=1)
    data = status.to_dict()
    assert data["nodes_reachable"] == 2
    assert data["distinct_encrypted_posts"] == 0
    by_url = {node["url"]: node for node in data["nodes"]}
    assert by_url["http://old"]["encrypted_posts"] is None
    # Known-empty is a real zero claimed, distinct from unknown.
    assert by_url["http://empty"]["encrypted_posts"] == 0
    page = render_status_page(status)
    assert "unknown is not the same as holding none" in page
    assert "No encrypted posts seen in this sample." in page


def test_encrypted_listing_truncation_reported_separately():
    many = [f"cs1-enc-{i:064x}"
            for i in range(MAX_STATUS_CIDS_PER_PEER + 5)]
    sample = sample_from_listing(
        "http://big", {"cids": [CID_A], "encrypted_cids": many})
    assert sample.reachable and not sample.truncated
    assert sample.encrypted_truncated
    assert len(sample.encrypted_cids) == MAX_STATUS_CIDS_PER_PEER
    status = collect_status(
        ["http://big"],
        _fetch({"http://big": {"cids": [], "encrypted_cids": many}}),
        now=1)
    node = status.to_dict()["nodes"][0]
    assert node["encrypted_listing_truncated"] is True
    assert node["listing_truncated"] is False
    assert "(encrypted listing truncated)" in render_status_page(status)


def test_node_status_counts_encrypted_envelope_copies(two_nodes):
    node, shared, only_one = two_nodes
    author = Identity.generate()
    envelope, _key = EncryptedPost.create(
        author, "Sealed", "secret body", created_at=1000)
    assert node.publish_encrypted(envelope)
    with urlopen(f"{node.base_url}/status.json") as resp:
        data = json.loads(resp.read().decode("utf-8"))
    # Only this node holds the envelope; the peer was sampled over
    # GET /encrypted and honestly claims none, the dead peer is
    # unknown/unreachable.
    assert data["distinct_encrypted_posts"] == 1
    assert data["encrypted_posts"] == [
        {"cid": envelope.cid, "copies": 1}]
    assert data["encrypted_copies_histogram"] == {"1": 1}
    claimed = sorted(
        (node_row["encrypted_posts"] for node_row in data["nodes"]),
        key=lambda value: (value is None, value))
    assert claimed == [0, 1, None]
    with urlopen(f"{node.base_url}/status") as resp:
        page = resp.read().decode("utf-8")
    assert "Copies per encrypted post (least-copied first)" in page
    assert envelope.cid in page
    # Envelope CID only: no title or ciphertext on the status page.
    assert "Sealed" not in page
    assert envelope.ciphertext not in page


def test_retract_copies_counted_once_per_node():
    status = collect_status(
        ["http://one", "http://two"],
        _fetch({
            "http://one": {"cids": [CID_C],
                           "retracted_cids": [CID_A, CID_A, CID_B]},
            # A retract names a plain post CID: envelope CIDs and
            # junk are dropped, never counted as tombstones.
            "http://two": {"cids": [],
                           "retracted_cids": [CID_A, ENC_A,
                                              "cs1-XYZ", 123]},
        }),
        now=1)
    assert status.copies_per_retract() == {CID_A: 2, CID_B: 1}
    data = status.to_dict()
    assert data["distinct_retracts"] == 2
    assert data["retract_copies_histogram"] == {"1": 1, "2": 1}
    # Least-copied first: the fragile tombstone leads.
    assert data["retracts"][0] == {"cid": CID_B, "copies": 1}
    assert data["retracts_truncated"] is False
    assert [node["retracts"] for node in data["nodes"]] == [2, 1]
    assert "GET /retracts" in data["basis"]
    page = render_status_page(status)
    assert "Copies per retract tombstone (least-copied first)" in page
    assert CID_B in page and "2 distinct retract tombstones" in page


def test_retract_unknown_is_not_zero_and_node_stays_reachable():
    # Absent key (older peer/fetcher) and malformed value both mean
    # unknown, never zero; the posts listing still counts.
    for listing in ({"cids": [CID_A]},
                    {"cids": [CID_A], "retracted_cids": "nope"},
                    {"cids": [CID_A], "retracted_cids": None}):
        sample = sample_from_listing("http://x", listing)
        assert sample.reachable and sample.cids == frozenset({CID_A})
        assert sample.retracted_cids is None
    status = collect_status(
        ["http://old", "http://empty"],
        _fetch({
            "http://old": {"cids": [CID_A]},
            "http://empty": {"cids": [], "retracted_cids": []},
        }),
        now=1)
    data = status.to_dict()
    assert data["nodes_reachable"] == 2
    assert data["distinct_retracts"] == 0
    by_url = {node["url"]: node for node in data["nodes"]}
    assert by_url["http://old"]["retracts"] is None
    # Known-empty is a real zero claimed, distinct from unknown.
    assert by_url["http://empty"]["retracts"] == 0
    page = render_status_page(status)
    assert "unknown is not the same as holding none" in page
    assert "No retract tombstones seen in this sample." in page


def test_retract_listing_truncation_reported_separately():
    many = [f"cs1-{i:064x}" for i in range(MAX_STATUS_CIDS_PER_PEER + 5)]
    sample = sample_from_listing(
        "http://big", {"cids": [CID_A], "retracted_cids": many})
    assert sample.reachable and not sample.truncated
    assert sample.retracted_truncated
    assert len(sample.retracted_cids) == MAX_STATUS_CIDS_PER_PEER
    status = collect_status(
        ["http://big"],
        _fetch({"http://big": {"cids": [], "retracted_cids": many}}),
        now=1)
    node = status.to_dict()["nodes"][0]
    assert node["retract_listing_truncated"] is True
    assert node["listing_truncated"] is False
    assert "(retract listing truncated)" in render_status_page(status)


def test_node_status_counts_retract_tombstone_copies(two_nodes):
    node, shared, only_one = two_nodes
    author = Identity.generate()
    doomed = Post.create(author, "Doomed", "retract me",
                         created_at=1000)
    assert node.publish(doomed)
    assert node.publish_retract(
        create_retract_statement(author, doomed.cid))
    with urlopen(f"{node.base_url}/status.json") as resp:
        data = json.loads(resp.read().decode("utf-8"))
    # Only this node holds the tombstone; the peer was sampled over
    # GET /retracts and honestly claims none, the dead peer is
    # unknown/unreachable. The retracted post itself is gone from
    # the local listing, so distinct posts stay shared + only_one.
    assert data["distinct_posts"] == 2
    assert doomed.cid not in {row["cid"] for row in data["posts"]}
    assert data["distinct_retracts"] == 1
    assert data["retracts"] == [{"cid": doomed.cid, "copies": 1}]
    assert data["retract_copies_histogram"] == {"1": 1}
    claimed = sorted(
        (node_row["retracts"] for node_row in data["nodes"]),
        key=lambda value: (value is None, value))
    assert claimed == [0, 1, None]
    with urlopen(f"{node.base_url}/status") as resp:
        page = resp.read().decode("utf-8")
    assert "Copies per retract tombstone (least-copied first)" in page
    assert doomed.cid in page


def test_revocation_copies_counted_once_per_node():
    status = collect_status(
        ["http://one", "http://two"],
        _fetch({
            "http://one": {"cids": [CID_A],
                           "revocation_statements": [REV_A, REV_A,
                                                     REV_B]},
            # Malformed summaries are dropped, never counted: bad
            # author form, unknown kind, out-of-range/bool/string
            # seq, malformed RID, non-object entries. An entry
            # carrying extra fields counts by its public summary
            # only; the smuggled successor is never shown.
            "http://two": {"cids": [],
                           "revocation_statements": [
                               {**REV_A, "successor": "c" * 64,
                                "signature": "d" * 128},
                               {**REV_B, "author": AUTHOR_B.upper()},
                               {**REV_B, "kind": "delete"},
                               {**REV_B, "seq": 0},
                               {**REV_B, "seq": True},
                               {**REV_B, "seq": "1"},
                               {**REV_B, "rid": "cs1-rev-XYZ"},
                               "nonsense", 123, None]},
        }),
        now=1)
    key_a = (RID_A, AUTHOR_A, "revoke", 2)
    key_b = (RID_B, AUTHOR_B, "commit", 1)
    assert status.copies_per_revocation() == {key_a: 2, key_b: 1}
    data = status.to_dict()
    assert data["distinct_revocations"] == 2
    assert data["revocation_copies_histogram"] == {"1": 1, "2": 1}
    # Least-copied first: the single-copy statement leads, visible
    # instead of invisible.
    assert data["revocations"][0] == {
        "rid": RID_B, "author": AUTHOR_B, "kind": "commit",
        "seq": 1, "copies": 1}
    assert data["revocations_truncated"] is False
    assert [node["revocations"] for node in data["nodes"]] == [2, 1]
    assert "GET /revocations" in data["basis"]
    page = render_status_page(status)
    assert "Copies per revocation statement (least-copied first)" \
        in page
    assert RID_B in page and "2 distinct revocation statements" in page
    # Nothing beyond the public summary: no successor, no signature.
    assert "c" * 64 not in page and "d" * 128 not in page
    assert "successor" not in json.dumps(data["revocations"])


def test_revocation_unknown_is_not_zero_and_node_stays_reachable():
    # Absent key (older peer/fetcher, or a /revocations listing
    # without summaries) and malformed value both mean unknown,
    # never zero; the posts listing still counts.
    for listing in ({"cids": [CID_A]},
                    {"cids": [CID_A], "revocation_statements": "nope"},
                    {"cids": [CID_A], "revocation_statements": None}):
        sample = sample_from_listing("http://x", listing)
        assert sample.reachable and sample.cids == frozenset({CID_A})
        assert sample.revocations is None
    status = collect_status(
        ["http://old", "http://empty"],
        _fetch({
            "http://old": {"cids": [CID_A]},
            "http://empty": {"cids": [], "revocation_statements": []},
        }),
        now=1)
    data = status.to_dict()
    assert data["nodes_reachable"] == 2
    assert data["distinct_revocations"] == 0
    by_url = {node["url"]: node for node in data["nodes"]}
    assert by_url["http://old"]["revocations"] is None
    # Known-empty is a real zero claimed, distinct from unknown.
    assert by_url["http://empty"]["revocations"] == 0
    page = render_status_page(status)
    assert "unknown is not the same as holding none" in page
    assert "No revocation statements seen in this sample." in page


def test_revocation_listing_truncation_reported_separately():
    many = [{"author": f"{i:064x}", "kind": "revoke", "seq": 1,
             "rid": f"cs1-rev-{i:064x}"}
            for i in range(MAX_STATUS_CIDS_PER_PEER + 5)]
    sample = sample_from_listing(
        "http://big", {"cids": [CID_A],
                       "revocation_statements": many})
    assert sample.reachable and not sample.truncated
    assert sample.revocation_truncated
    assert len(sample.revocations) == MAX_STATUS_CIDS_PER_PEER
    status = collect_status(
        ["http://big"],
        _fetch({"http://big": {"cids": [],
                               "revocation_statements": many}}),
        now=1)
    node = status.to_dict()["nodes"][0]
    assert node["revocation_listing_truncated"] is True
    assert node["listing_truncated"] is False
    assert "(revocation listing truncated)" in \
        render_status_page(status)


def test_status_script_fetcher_strips_smuggled_and_unknown(
        monkeypatch):
    # The standalone script's fetcher: a revocation_statements key
    # smuggled into /posts is stripped (only the real /revocations
    # listing sets it), an older peer whose /revocations names
    # authors without summaries is unknown coverage, and a failed
    # /revocations fetch is unknown too — never zero, and the node
    # stays reachable for posts in every case.
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location(
        "status_page_script",
        Path(__file__).resolve().parent.parent
        / "scripts" / "status_page.py")
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)

    class _Resp:
        def __init__(self, payload):
            self._body = json.dumps(payload).encode("utf-8")

        def read(self, limit=-1):
            return self._body[:limit] if limit >= 0 else self._body

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def serve(routes):
        def fake_urlopen(request, timeout=None):
            for suffix, payload in routes.items():
                if request.full_url.endswith(suffix):
                    if isinstance(payload, Exception):
                        raise payload
                    return _Resp(payload)
            raise OSError("no route")
        return fake_urlopen

    smuggled = {"cids": [CID_A], "revocation_statements": [REV_B]}
    monkeypatch.setattr(script, "urlopen", serve({
        "/posts": smuggled,
        "/revocations": {"authors": [AUTHOR_A],
                         "statements": [REV_A]},
    }))
    sample = sample_from_listing(
        "http://peer", script.fetch_listing("http://peer"))
    assert sample.reachable
    assert sample.revocations == frozenset(
        {(RID_A, AUTHOR_A, "revoke", 2)})

    for revocations_route in ({"authors": [AUTHOR_A]},
                              OSError("refused")):
        monkeypatch.setattr(script, "urlopen", serve({
            "/posts": smuggled,
            "/revocations": revocations_route,
        }))
        sample = sample_from_listing(
            "http://peer", script.fetch_listing("http://peer"))
        assert sample.reachable and sample.cids == frozenset({CID_A})
        assert sample.revocations is None


def test_node_status_counts_revocation_statement_copies(two_nodes):
    node, shared, only_one = two_nodes
    author = Identity.generate()
    successor = Identity.generate()
    statement = create_revoke_statement(
        author, successor.public_key_hex, seq=1)
    assert node.publish_revocation(statement)
    # The public listing carries the summary beside the authors.
    with urlopen(f"{node.base_url}/revocations") as resp:
        listing = json.loads(resp.read().decode("utf-8"))
    assert listing["authors"] == [author.public_key_hex]
    assert listing["statements"] == [{
        "author": author.public_key_hex, "kind": "revoke", "seq": 1,
        "rid": statement.rid}]
    with urlopen(f"{node.base_url}/status.json") as resp:
        data = json.loads(resp.read().decode("utf-8"))
    # Only this node holds the statement; the peer was sampled over
    # GET /revocations and honestly claims none, the dead peer is
    # unknown/unreachable. A single-copy revocation is visible.
    assert data["distinct_revocations"] == 1
    assert data["revocations"] == [{
        "rid": statement.rid, "author": author.public_key_hex,
        "kind": "revoke", "seq": 1, "copies": 1}]
    assert data["revocation_copies_histogram"] == {"1": 1}
    claimed = sorted(
        (node_row["revocations"] for node_row in data["nodes"]),
        key=lambda value: (value is None, value))
    assert claimed == [0, 1, None]
    with urlopen(f"{node.base_url}/status") as resp:
        page = resp.read().decode("utf-8")
    assert "Copies per revocation statement (least-copied first)" \
        in page
    assert statement.rid in page
    # Summary only: the successor key and signature never appear.
    assert successor.public_key_hex not in page
    assert statement.signature not in page
