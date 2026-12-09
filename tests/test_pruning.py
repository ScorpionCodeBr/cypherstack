"""Tests for the storage pruning policy (v0.2).

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import tempfile
from pathlib import Path

import pytest

from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.pruning import (
    PrunePolicy,
    read_archive,
    restore_archive,
    select_for_prune,
    write_archive,
)
from cypherstack.store import ContentStore

NOW = 1_800_000_000  # fixed "now" so age tests are deterministic


@pytest.fixture()
def author():
    return Identity.generate()


def _posts(author, count, start=1000, step=1000):
    """`count` posts, oldest first, one per `step` seconds."""
    return [Post.create(author, f"Post {i}", f"body {i}",
                        created_at=start + i * step)
            for i in range(count)]


# ---------------------------------------------------------------------------
# Policy validation
# ---------------------------------------------------------------------------

def test_policy_rejects_negative_limits():
    with pytest.raises(ValueError):
        PrunePolicy(max_posts=-1)
    with pytest.raises(ValueError):
        PrunePolicy(max_bytes=-1)
    with pytest.raises(ValueError):
        PrunePolicy(max_age_seconds=-1)


def test_empty_policy_prunes_nothing(author):
    posts = _posts(author, 5)
    assert select_for_prune(posts, PrunePolicy(), now=NOW) == []


# ---------------------------------------------------------------------------
# Opt-in expiry
# ---------------------------------------------------------------------------

def test_age_expiry_prunes_only_old_posts(author):
    posts = _posts(author, 5, start=1000, step=1000)  # 1000..5000
    policy = PrunePolicy(max_age_seconds=1_800_000_000 - 3000)  # cutoff 3000
    pruned = select_for_prune(posts, policy, now=NOW)
    assert [p.created_at for p in pruned] == [1000, 2000, 3000]
    assert all(p.created_at > 3000 for p in posts if p not in pruned)


def test_pinned_post_is_never_pruned(author):
    posts = _posts(author, 3, start=1000, step=1000)
    policy = PrunePolicy(max_age_seconds=1, pinned_cids=frozenset({posts[0].cid}))
    pruned = select_for_prune(posts, policy, now=NOW)
    assert posts[0] not in pruned
    assert len(pruned) == 2


def test_pinned_author_is_never_pruned(author):
    bob = Identity.generate()
    posts = _posts(author, 2, start=1000, step=1000) + _posts(bob, 2, start=1000, step=1000)
    policy = PrunePolicy(max_age_seconds=1,
                         pinned_authors=frozenset({author.public_key_hex}))
    pruned = select_for_prune(posts, policy, now=NOW)
    assert all(p.author == bob.public_key_hex for p in pruned)
    assert len(pruned) == 2


# ---------------------------------------------------------------------------
# Count and byte caps
# ---------------------------------------------------------------------------

def test_max_posts_keeps_newest(author):
    posts = _posts(author, 5)
    pruned = select_for_prune(posts, PrunePolicy(max_posts=3), now=NOW)
    assert [p.title for p in pruned] == ["Post 0", "Post 1"]
    kept = [p for p in posts if p not in pruned]
    assert [p.title for p in kept] == ["Post 2", "Post 3", "Post 4"]


def test_max_posts_with_pins_keeps_pins(author):
    posts = _posts(author, 4)
    policy = PrunePolicy(max_posts=2, pinned_cids=frozenset({posts[0].cid}))
    pruned = select_for_prune(posts, policy, now=NOW)
    assert posts[0] not in pruned
    assert len(pruned) == 2  # the two oldest unpinned posts go


def test_max_bytes_drops_oldest_until_under_budget(author):
    posts = _posts(author, 4)
    sizes = [len(p.to_json().encode("utf-8")) for p in posts]
    budget = sizes[2] + sizes[3]  # only the two newest fit
    pruned = select_for_prune(posts, PrunePolicy(max_bytes=budget), now=NOW)
    assert [p.title for p in pruned] == ["Post 0", "Post 1"]


def test_combined_limits_prune_the_union(author):
    posts = _posts(author, 5, start=1000, step=1000)
    # Age rule takes the oldest two; count cap then takes one more.
    policy = PrunePolicy(max_age_seconds=NOW - 2000, max_posts=2)
    pruned = select_for_prune(posts, policy, now=NOW)
    assert [p.title for p in pruned] == ["Post 0", "Post 1", "Post 2"]


def test_prune_order_is_oldest_first(author):
    posts = _posts(author, 5)
    pruned = select_for_prune(posts, PrunePolicy(max_posts=1), now=NOW)
    assert [p.created_at for p in pruned] == sorted(p.created_at for p in pruned)


# ---------------------------------------------------------------------------
# Store integration: delete from disk, archive first
# ---------------------------------------------------------------------------

def test_store_prune_deletes_files_and_survives_reload(author):
    posts = _posts(author, 4)
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(tmp)
        for post in posts:
            store.put(post)
        pruned = store.prune(PrunePolicy(max_posts=2))
        assert len(pruned) == 2
        assert len(store) == 2
        assert not list(Path(tmp).glob(f"{pruned[0]}.json"))
        # A reload sees the same two posts — the pruned files are gone.
        assert len(ContentStore(tmp)) == 2


def test_store_prune_with_empty_policy_is_a_noop(author):
    posts = _posts(author, 3)
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(tmp)
        for post in posts:
            store.put(post)
        assert store.prune(PrunePolicy()) == []
        assert len(store) == 3


def test_store_disk_usage(author):
    posts = _posts(author, 2)
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(tmp)
        assert store.disk_usage_bytes() == 0
        for post in posts:
            store.put(post)
        expected = sum(len(p.to_json().encode("utf-8")) for p in posts)
        assert store.disk_usage_bytes() == expected


# ---------------------------------------------------------------------------
# Community archives: write, read, restore
# ---------------------------------------------------------------------------

def test_archive_roundtrip_and_restore(author):
    posts = _posts(author, 3)
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "archive.jsonl"
        assert write_archive(posts, archive, now=NOW) == 3
        restored = read_archive(archive)
        assert {p.cid for p in restored} == {p.cid for p in posts}
        assert all(p.verify() for p in restored)
        # Restore into a fresh store, twice: the second is a no-op.
        store = ContentStore(Path(tmp) / "store")
        assert restore_archive(store, archive) == 3
        assert restore_archive(store, archive) == 0
        assert len(store) == 3


def test_archive_skips_unverified_and_garbage_lines(author):
    good = _posts(author, 1)[0]
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "archive.jsonl"
        lines = [
            json.dumps({"archive": "cypherstack-archive/1"}),
            good.to_json(),
            json.dumps({**good.to_dict(), "body": "forged"}),  # bad signature
            "not json at all",
            json.dumps({"no": "cid here"}),
        ]
        archive.write_text("\n".join(lines) + "\n", encoding="utf-8")
        restored = read_archive(archive)
        assert [p.cid for p in restored] == [good.cid]


def test_prune_archives_before_deleting(author):
    posts = _posts(author, 3)
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(tmp)
        for post in posts:
            store.put(post)
        archive = Path(tmp) / "archive.jsonl"
        pruned = store.prune(PrunePolicy(max_posts=1), archive_path=archive)
        assert len(pruned) == 2
        archived = read_archive(archive)
        assert {p.cid for p in archived} == set(pruned)
        # The archive holds the only remaining copies — restore works.
        assert restore_archive(store, archive) == 2
        assert len(store) == 3


# ---------------------------------------------------------------------------
# Node integration
# ---------------------------------------------------------------------------

def test_node_prune_uses_configured_policy(author):
    posts = _posts(author, 4)
    with tempfile.TemporaryDirectory() as tmp:
        node = VolunteerNode("n", Path(tmp) / "n", port=18800,
                             prune_policy=PrunePolicy(max_posts=2))
        for post in posts:
            node.publish(post)
        pruned = node.prune()
        assert len(pruned) == 2
        assert node.post_count() == 2
        # Peers still hold their copies: pruning is local, not network-wide.
        peer = VolunteerNode("p", Path(tmp) / "p", port=18801)
        for post in posts:
            peer.publish(post)
        assert peer.post_count() == 4


def test_node_without_policy_prunes_nothing(author):
    posts = _posts(author, 2)
    with tempfile.TemporaryDirectory() as tmp:
        node = VolunteerNode("n", Path(tmp) / "n", port=18802)
        for post in posts:
            node.publish(post)
        assert node.prune() == []
        assert node.post_count() == 2
