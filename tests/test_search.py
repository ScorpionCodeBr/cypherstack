"""Tests for full-text search over the local store (v0.3).

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import tempfile
from pathlib import Path

import pytest

from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.pruning import PrunePolicy
from cypherstack.search import (
    SearchIndex,
    parse_query,
    search_encrypted_posts,
    search_encrypted_posts_scored,
    search_posts,
    tokenize,
)
from cypherstack.store import ContentStore


@pytest.fixture()
def author():
    return Identity.generate()


def _post(author, title, body, tags=None, created_at=1000):
    return Post.create(author, title, body, tags=tags, created_at=created_at)


# ---------------------------------------------------------------------------
# Tokenization
# ---------------------------------------------------------------------------

def test_tokenize_lowercases_and_splits_punctuation():
    assert tokenize("Hello, World! Mesh-networks.") == [
        "hello", "world", "mesh", "networks",
    ]


def test_tokenize_folds_accents():
    assert tokenize("Café naïve façade") == ["cafe", "naive", "facade"]


def test_tokenize_drops_one_letter_tokens():
    assert tokenize("a I x ray") == ["ray"]


def test_tokenize_keeps_non_ascii_words():
    # Accents fold away (ü→u, ñ→n, ï→i, ç→c, é→e); ø has no
    # decomposition, so it stays.
    assert tokenize("üñïçødé tambaqui") == ["unicøde", "tambaqui"]


# ---------------------------------------------------------------------------
# Query parsing
# ---------------------------------------------------------------------------

def test_parse_query_empty_is_no_clauses():
    assert parse_query("") == []
    assert parse_query("   ") == []
    assert parse_query('""') == []


def test_parse_query_phrase_and_prefix():
    clauses = parse_query('"mesh network" censorship mesh*')
    assert len(clauses) == 3
    assert clauses[0].phrase == "mesh network"
    assert clauses[1].term == "censorship" and not clauses[1].prefix
    assert clauses[2].term == "mesh" and clauses[2].prefix


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

def test_empty_query_finds_nothing(author):
    index = SearchIndex([_post(author, "Hello", "world")])
    assert index.search("") == []
    assert index.search("   ") == []


def test_single_term_matches_body(author):
    post = _post(author, "Unrelated title", "the mesh keeps messages moving")
    assert SearchIndex([post]).search("mesh") == [post]


def test_search_is_case_and_accent_insensitive(author):
    post = _post(author, "Café society", "naïve thoughts on the façade")
    index = SearchIndex([post])
    assert index.search("CAFE") == [post]
    assert index.search("naive") == [post]
    assert index.search("facade") == [post]


def test_all_terms_must_match(author):
    both = _post(author, "Mesh", "censorship and mesh", created_at=2000)
    one = _post(author, "Mesh only", "mesh alone", created_at=1000)
    index = SearchIndex([both, one])
    assert index.search("mesh censorship") == [both]


def test_no_match_returns_empty(author):
    index = SearchIndex([_post(author, "Hello", "world")])
    assert index.search("zebra") == []


def test_phrase_requires_order_and_adjacency(author):
    exact = _post(author, "Notes", "the mesh network survives", created_at=2000)
    scattered = _post(author, "Notes", "the network has a mesh", created_at=1000)
    index = SearchIndex([exact, scattered])
    assert index.search('"mesh network"') == [exact]


def test_prefix_term_matches_longer_words(author):
    post = _post(author, "Meshes", "meshing the network together")
    index = SearchIndex([post])
    assert index.search("mesh*") == [post]
    assert index.search("mes*") == [post]
    # An exact term does not match longer words — that is what "*" is for.
    assert index.search("mesh") == []


def test_tag_match_outranks_body_match(author):
    tagged = _post(author, "Other title", "other body", tags=["mesh"],
                   created_at=1000)
    bodied = _post(author, "Other title", "mesh in the body", created_at=2000)
    index = SearchIndex([tagged, bodied])
    assert index.search("mesh") == [tagged, bodied]


def test_title_match_outranks_body_match(author):
    titled = _post(author, "Mesh", "other body", created_at=1000)
    bodied = _post(author, "Other title", "mesh in the body", created_at=2000)
    index = SearchIndex([titled, bodied])
    assert index.search("mesh") == [titled, bodied]


def test_ties_break_newest_first(author):
    older = _post(author, "Mesh", "body", created_at=1000)
    newer = _post(author, "Mesh", "body", created_at=2000)
    assert SearchIndex([older, newer]).search("mesh") == [newer, older]


def test_limit_caps_results(author):
    posts = [_post(author, f"Mesh {i}", "mesh", created_at=1000 + i)
             for i in range(5)]
    assert len(SearchIndex(posts).search("mesh", limit=2)) == 2


def test_search_scores_explain_ranking(author):
    tagged = _post(author, "Other", "other", tags=["mesh"], created_at=1000)
    titled = _post(author, "Mesh", "other", created_at=1000)
    results = SearchIndex([tagged, titled]).search_scored("mesh")
    assert [r.post for r in results] == [tagged, titled]
    assert results[0].score > results[1].score  # tag (4) beats title (3)


def test_remove_unindexes(author):
    post = _post(author, "Mesh", "mesh body")
    index = SearchIndex([post])
    index.remove(post.cid)
    assert index.search("mesh") == []
    assert len(index) == 0


def test_search_posts_one_shot_helper(author):
    post = _post(author, "Mesh", "mesh body")
    assert search_posts([post], "mesh") == [post]
    assert search_posts([post], "zebra") == []


# ---------------------------------------------------------------------------
# Store integration
# ---------------------------------------------------------------------------

def test_store_search_finds_stored_posts(author):
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(Path(tmp))
        post = _post(author, "Mesh diary", "notes on the mesh network")
        assert store.put(post)
        assert store.search("mesh") == [post]
        assert store.search("zebra") == []


def test_store_search_rebuilds_from_disk(author):
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(Path(tmp))
        post = _post(author, "Mesh diary", "notes on the mesh network")
        store.put(post)
        reopened = ContentStore(Path(tmp))
        assert reopened.search("mesh") == [post]


def test_store_search_ignores_unverified_posts(author):
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(Path(tmp))
        post = _post(author, "Mesh diary", "notes on the mesh network")
        post.body = "tampered mesh body"  # breaks the CID/signature
        assert not store.put(post)
        assert store.search("mesh") == []


def test_pruned_posts_leave_the_search_index(author):
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(Path(tmp))
        old = _post(author, "Old mesh post", "mesh", created_at=1000)
        # A past "new" post: far-future created_at no longer verifies
        # (F8), so the fixture cannot live in 2027 any more.
        new = _post(author, "New mesh post", "mesh", created_at=1_700_000_000)
        # Receipt times are injected to match the fixture's era:
        # pruning age is measured from node-observed first_seen,
        # never the author-asserted created_at (RELIABLE_TIME.md),
        # so the old post must have been *received* long ago too.
        store.put(old, now=1000)
        store.put(new, now=1_700_000_000)
        pruned = store.prune(PrunePolicy(max_age_seconds=100),
                             now=1_700_000_000)
        assert pruned == [old.cid]
        assert store.search("mesh") == [new]


# ---------------------------------------------------------------------------
# Encrypted envelopes: title/tags only, same query language as open posts
# ---------------------------------------------------------------------------

def _envelope(author, title, body="locked body", tags=None, created_at=1000):
    envelope, _key = EncryptedPost.create(
        author, title, body, tags=tags, created_at=created_at)
    return envelope


def test_encrypted_search_matches_title_and_tags(author):
    tagged = _envelope(author, "Field notes", tags=["mesh"])
    titled = _envelope(author, "Mesh diary")
    other = _envelope(author, "Cooking", tags=["food"])
    # Tag hit (4) outranks title hit (3), exactly as open posts rank.
    assert search_encrypted_posts(
        [titled, other, tagged], "mesh") == [tagged, titled]


def test_encrypted_search_is_accent_phrase_and_prefix_aware(author):
    env = _envelope(author, "Café mesh network", tags=["meshing"])
    assert search_encrypted_posts([env], "CAFE") == [env]
    assert search_encrypted_posts([env], '"mesh network"') == [env]
    assert search_encrypted_posts([env], '"network mesh"') == []
    assert search_encrypted_posts([env], "mesh*") == [env]
    assert search_encrypted_posts([env], "cafe zebra") == []
    assert search_encrypted_posts([env], "") == []


def test_encrypted_search_never_searches_the_locked_body(author):
    env = _envelope(author, "Field notes", body="zebra secrets inside")
    assert search_encrypted_posts([env], "zebra") == []
    assert search_encrypted_posts([env], "secrets") == []


def test_encrypted_search_scores_and_limit(author):
    older = _envelope(author, "Mesh one", created_at=1000)
    newer = _envelope(author, "Mesh two", created_at=2000)
    scored = search_encrypted_posts_scored([older, newer], "mesh")
    assert [(r.post, r.score) for r in scored] == [(newer, 3), (older, 3)]
    assert search_encrypted_posts([older, newer], "mesh", limit=1) == [newer]


def test_node_search_encrypted_finds_held_envelopes(author, tmp_path):
    node = VolunteerNode("search-enc", tmp_path / "n", port=0)
    env = _envelope(author, "Café mesh diary", tags=["locked"])
    assert node.publish_encrypted(env)
    assert node.search_encrypted("cafe") == [env]
    assert node.search_encrypted("zebra") == []


# ---------------------------------------------------------------------------
# Reliable time: score ties break by effective time, not the claim
# ---------------------------------------------------------------------------

def test_search_ties_use_effective_time_when_first_seen_supplied(author):
    earlier = _post(author, "Mesh", "body", created_at=2000)
    future = _post(author, "Mesh", "body", created_at=9000)
    index = SearchIndex([earlier, future])
    # Equal scores: without a receipt record the author-asserted
    # claim breaks the tie (pre-policy behaviour, unchanged).
    assert index.search("mesh") == [future, earlier]
    # With one, the future-dated post is capped at receipt (1500)
    # and loses to the post received earlier — it cannot win a
    # search tie any more than it can pin the feed.
    seen = {future.cid: 1500, earlier.cid: 2000}
    assert index.search("mesh", first_seen=seen) == [earlier, future]
    assert [r.post for r in index.search_scored(
        "mesh", first_seen=seen)] == [earlier, future]
    assert search_posts([earlier, future], "mesh",
                        first_seen=seen) == [earlier, future]


def test_search_first_seen_missing_or_malformed_falls_back_to_claim(author):
    earlier = _post(author, "Mesh", "body", created_at=2000)
    future = _post(author, "Mesh", "body", created_at=9000)
    index = SearchIndex([earlier, future])
    # A CID missing from the record keeps its claim; an empty
    # record changes nothing.
    assert index.search("mesh", first_seen={}) == [future, earlier]
    assert index.search(
        "mesh", first_seen={earlier.cid: 2000}) == [future, earlier]
    # Malformed entries are ignored, never trusted (the
    # publication._order_time rule): boolean, negative, and
    # non-integer stamps do not cap the claim.
    for bogus in (True, -5, "1500", 1500.5, None):
        assert index.search(
            "mesh", first_seen={future.cid: bogus}) == [future, earlier]


def test_encrypted_search_ties_use_effective_time(author):
    earlier = _envelope(author, "Mesh diary", created_at=2000)
    future = _envelope(author, "Mesh bulletin", created_at=9000)
    envelopes = [earlier, future]
    assert search_encrypted_posts(envelopes, "mesh") == [future, earlier]
    seen = {future.cid: 1500, earlier.cid: 2000}
    assert search_encrypted_posts(
        envelopes, "mesh", first_seen=seen) == [earlier, future]
    assert [r.post for r in search_encrypted_posts_scored(
        envelopes, "mesh", first_seen=seen)] == [earlier, future]
    # Missing from the record: the claim still breaks the tie.
    assert search_encrypted_posts(
        envelopes, "mesh",
        first_seen={earlier.cid: 2000}) == [future, earlier]


def test_store_search_ties_use_recorded_first_seen(author):
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(Path(tmp))
        earlier = _post(author, "Mesh", "body", created_at=2000)
        future = _post(author, "Mesh", "body", created_at=9000)
        assert store.put(earlier, now=2000)
        assert store.put(future, now=1500)  # received before earlier
        assert store.first_seen(future.cid) == 1500
        # The store passes its own receipt record: the future-dated
        # post orders by receipt, not by its claim.
        assert store.search("mesh") == [earlier, future]


def test_node_search_encrypted_ties_use_recorded_first_seen(
        author, tmp_path):
    node = VolunteerNode("search-enc-time", tmp_path / "n", port=0)
    earlier = _envelope(author, "Mesh diary", created_at=2000)
    future = _envelope(author, "Mesh bulletin", created_at=9000)
    assert node.publish_encrypted(earlier)
    assert node.publish_encrypted(future)
    # Publishing stamped both at wall-clock receipt; restamp to the
    # fixture's era (forget + record, the store's own API) so the
    # future-dated envelope was received before the earlier one.
    for envelope, stamp in ((earlier, 2000), (future, 1500)):
        assert node.store.forget_first_seen(envelope.cid)
        assert node.store.record_first_seen(
            envelope.cid, now=stamp) == stamp
    assert node.search_encrypted("mesh") == [earlier, future]
