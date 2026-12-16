"""Tests for reliable time, local half (open question 4).

``created_at`` is author-asserted, yet it controlled ordering and
pruning age: future-dating pinned a post above earlier arrivals,
backdating got it age-pruned the day it arrived, and future-dating
evaded age pruning. The local half of the answer: the store
persists a node-observed ``first_seen`` receipt time per CID,
ordering uses ``min(created_at, first_seen)``, and pruning age is
measured from ``first_seen``. This is local policy, not consensus —
different nodes order differently, and protocol-wide trustworthy
time remains an undecided maintainer decision.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import socket
from urllib.request import urlopen

import pytest

from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.pruning import PrunePolicy, select_for_prune
from cypherstack.store import ContentStore
from cypherstack.timekeeping import age_reference_time, effective_time

DAY = 86_400


@pytest.fixture()
def author():
    return Identity.generate()


def _post(author, title, created_at):
    return Post.create(author, title, f"Body of {title}.",
                       created_at=created_at)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# ---------------------------------------------------------------------------
# Pure policy
# ---------------------------------------------------------------------------

def test_effective_time_caps_the_claim_at_receipt():
    # Future-dated relative to receipt: orders by receipt.
    assert effective_time(100_000, 50_000) == 50_000
    # Honest old post: keeps its claimed date.
    assert effective_time(10_000, 50_000) == 10_000
    # No local record: pre-policy fallback to the claim.
    assert effective_time(100_000, None) == 100_000


def test_age_reference_is_receipt_never_the_claim():
    assert age_reference_time(1_000, 50_000) == 50_000  # backdated
    assert age_reference_time(100_000, 50_000) == 50_000  # future-dated
    assert age_reference_time(1_000, None) == 1_000  # fallback


# ---------------------------------------------------------------------------
# Ordering
# ---------------------------------------------------------------------------

def test_future_dated_post_orders_by_receipt_not_claim(tmp_path, author):
    store = ContentStore(tmp_path)
    future = _post(author, "Future", created_at=100_000)
    honest = _post(author, "Honest", created_at=60_000)
    assert store.put(future, now=50_000)
    assert store.put(honest, now=60_000)
    # The claim (100_000) would pin Future first; receipt does not.
    assert [p.title for p in store.all()] == ["Honest", "Future"]
    assert store.effective_time(future) == 50_000
    assert store.effective_time(honest) == 60_000


def test_honest_old_post_keeps_its_claimed_date(tmp_path, author):
    store = ContentStore(tmp_path)
    old = _post(author, "Old", created_at=10_000)
    newer = _post(author, "Newer", created_at=20_000)
    # Both arrive today (archive import); claimed order survives.
    assert store.put(newer, now=90_000)
    assert store.put(old, now=90_000)
    assert [p.title for p in store.all()] == ["Newer", "Old"]


def test_ordering_tie_break_is_stable_by_cid(tmp_path, author):
    store = ContentStore(tmp_path)
    posts = [_post(author, f"P{i}", created_at=10_000) for i in range(5)]
    for post in posts:
        assert store.put(post, now=50_000)
    expected = sorted((p.cid for p in posts), reverse=True)
    assert [p.cid for p in store.all()] == expected
    # Same total order after a restart (record persisted).
    reopened = ContentStore(tmp_path, now=99_000)
    assert [p.cid for p in reopened.all()] == expected


def test_node_list_posts_uses_effective_time(tmp_path, author):
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    future = _post(author, "Future", created_at=100_000)
    honest = _post(author, "Honest", created_at=60_000)
    assert node.store.put(future, now=50_000)
    assert node.store.put(honest, now=60_000)
    assert [p.title for p in node.list_posts()] == ["Honest", "Future"]


# ---------------------------------------------------------------------------
# Pruning age
# ---------------------------------------------------------------------------

def test_backdated_post_not_age_pruned_on_receipt_day(tmp_path, author):
    store = ContentStore(tmp_path)
    backdated = _post(author, "Backdated", created_at=1_000)
    assert store.put(backdated, now=50_000)
    policy = PrunePolicy(max_age_seconds=DAY)
    # Receipt day, and just before receipt + max_age: kept, even
    # though the claim is far older than the age limit.
    assert store.prune(policy, now=50_000) == []
    assert store.prune(policy, now=50_000 + DAY - 1) == []
    # Once it has actually been held for max_age, it goes.
    assert store.prune(policy, now=50_000 + DAY) == [backdated.cid]


def test_future_dated_post_pruned_at_receipt_plus_max_age(tmp_path,
                                                           author):
    store = ContentStore(tmp_path)
    future = _post(author, "Future", created_at=500_000)
    assert store.put(future, now=50_000)
    policy = PrunePolicy(max_age_seconds=DAY)
    assert store.prune(policy, now=50_000 + DAY - 1) == []
    # The claimed date (500_000) is still in the future here; the
    # claim cannot evade age pruning past receipt + max_age.
    assert store.prune(policy, now=50_000 + DAY) == [future.cid]


def test_select_for_prune_without_record_falls_back_to_claim(author):
    posts = [_post(author, "Old", created_at=1_000),
             _post(author, "New", created_at=90_000)]
    policy = PrunePolicy(max_age_seconds=DAY)
    pruned = select_for_prune(posts, policy, now=100_000)
    assert [p.title for p in pruned] == ["Old"]
    # With a receipt record, the same selection keeps it.
    record = {posts[0].cid: 99_000, posts[1].cid: 99_000}
    assert select_for_prune(posts, policy, now=100_000,
                            first_seen=record) == []


def test_prune_count_cap_sacrifices_by_effective_time(tmp_path, author):
    store = ContentStore(tmp_path)
    future = _post(author, "Future", created_at=100_000)
    honest = _post(author, "Honest", created_at=60_000)
    assert store.put(future, now=50_000)
    assert store.put(honest, now=60_000)
    # Effective times 50_000 vs 60_000: Future is the older post
    # here, whatever its claim says, so the count cap drops it.
    assert store.prune(PrunePolicy(max_posts=1), now=70_000) \
        == [future.cid]


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------

def test_first_seen_persists_and_reput_never_refreshes(tmp_path, author):
    store = ContentStore(tmp_path)
    post = _post(author, "Post", created_at=10_000)
    assert store.put_new(post, now=50_000)
    assert store.first_seen(post.cid) == 50_000
    # Gossip re-delivery / re-put is not a new first sighting.
    assert not store.put_new(post, now=80_000)
    assert store.put(post, now=80_000)
    assert store.first_seen(post.cid) == 50_000
    reopened = ContentStore(tmp_path, now=99_000)
    assert reopened.first_seen(post.cid) == 50_000


def test_preexisting_post_without_record_gets_load_time(tmp_path, author):
    post = _post(author, "Legacy", created_at=1_000)
    # A pre-policy store: post file on disk, no first_seen.json.
    (tmp_path / f"{post.cid}.json").write_text(
        post.to_json(), encoding="utf-8")
    store = ContentStore(tmp_path, now=50_000)
    assert store.first_seen(post.cid) == 50_000
    # Conservative: the ancient claim does not make it prune-eligible
    # on load day, and the stamp does not slide at the next restart.
    assert store.prune(PrunePolicy(max_age_seconds=DAY),
                       now=50_000) == []
    reopened = ContentStore(tmp_path, now=80_000)
    assert reopened.first_seen(post.cid) == 50_000


def test_corrupt_record_resets_conservatively_not_brick(tmp_path, author):
    store = ContentStore(tmp_path)
    post = _post(author, "Post", created_at=1_000)
    assert store.put(post, now=50_000)
    (tmp_path / "first_seen.json").write_text(
        "{not json", encoding="utf-8")
    # Unlike the denylist, a corrupt receipt record must not brick
    # the node: it resets to load time (nothing prunes early).
    reopened = ContentStore(tmp_path, now=60_000)
    assert reopened.has(post.cid)
    assert reopened.first_seen(post.cid) == 60_000
    assert reopened.prune(PrunePolicy(max_age_seconds=DAY),
                          now=60_000) == []


def test_malformed_entries_dropped_others_kept(tmp_path, author):
    store = ContentStore(tmp_path)
    kept = _post(author, "Kept", created_at=10_000)
    reset = _post(author, "Reset", created_at=10_000)
    assert store.put(kept, now=50_000)
    assert store.put(reset, now=50_000)
    record = json.loads(
        (tmp_path / "first_seen.json").read_text(encoding="utf-8"))
    record["first_seen"][reset.cid] = "yesterday"
    record["first_seen"]["cs1-" + "0" * 64] = 1  # not held: dropped
    (tmp_path / "first_seen.json").write_text(
        json.dumps(record), encoding="utf-8")
    reopened = ContentStore(tmp_path, now=60_000)
    assert reopened.first_seen(kept.cid) == 50_000
    assert reopened.first_seen(reset.cid) == 60_000
    assert reopened.first_seen("cs1-" + "0" * 64) is None


def test_denied_and_pruned_records_are_removed(tmp_path, author):
    store = ContentStore(tmp_path)
    denied = _post(author, "Denied", created_at=10_000)
    pruned = _post(author, "Pruned", created_at=10_000)
    assert store.put(denied, now=50_000)
    assert store.put(pruned, now=50_000)
    store.deny(denied.cid)
    assert store.first_seen(denied.cid) is None
    assert store.prune(PrunePolicy(max_age_seconds=1),
                       now=60_000) == [pruned.cid]
    assert store.first_seen(pruned.cid) is None
    on_disk = json.loads(
        (tmp_path / "first_seen.json").read_text(encoding="utf-8"))
    assert on_disk["format"] == "cypherstack-first-seen/1"
    assert on_disk["first_seen"] == {}


# ---------------------------------------------------------------------------
# /info
# ---------------------------------------------------------------------------

def test_info_reports_policy_and_count_not_times(tmp_path, author):
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    post = _post(author, "Post", created_at=10_000)
    assert node.store.put(post, now=50_000)
    node.serve()
    try:
        with urlopen(f"http://127.0.0.1:{node.port}/info") as resp:
            raw = resp.read().decode("utf-8")
        info = json.loads(raw)
        assert info["timekeeping"]["tracked_posts"] == 1
        assert "first_seen" in info["timekeeping"]["policy"]
        assert "not consensus" in info["timekeeping"]["policy"]
        # No per-post receipt time is advertised.
        assert "50000" not in raw
    finally:
        node.stop()


# ---------------------------------------------------------------------------
# Reader side (Feed + TypeScript frontend)
# ---------------------------------------------------------------------------

def test_feed_future_dated_post_orders_by_receipt_not_claim(author):
    from cypherstack.feed import Feed
    feed = Feed()
    future = _post(author, "Future", created_at=100_000)
    honest = _post(author, "Honest", created_at=60_000)
    assert feed.ingest(future, now=50_000)
    assert feed.ingest(honest, now=60_000)
    # The claim (100_000) would pin Future first on the reader's
    # screen; the reader's own receipt record does not.
    assert [p.title for p in feed.entries(followed_only=False)] \
        == ["Honest", "Future"]
    assert feed.first_seen(future.cid) == 50_000
    assert feed.effective_time(future) == 50_000
    assert feed.effective_time(honest) == 60_000


def test_feed_honest_old_post_keeps_claim_and_reingest_never_refreshes(
        author):
    from cypherstack.feed import Feed
    feed = Feed()
    old = _post(author, "Old", created_at=10_000)
    newer = _post(author, "Newer", created_at=20_000)
    assert feed.ingest_many([newer, old], now=90_000) == 2
    assert [p.title for p in feed.entries(followed_only=False)] \
        == ["Newer", "Old"]
    # Re-fetching a held post is not a new first sighting.
    assert feed.ingest(old, now=99_000)
    assert feed.first_seen(old.cid) == 90_000


def test_reader_timekeeping_typescript_check():
    """The frontend mirror: scripts/timekeeping_check.py in Node.

    Skipped where node or the frontend toolchain is unavailable (the
    record is a progressive enhancement — the reader still works
    without it, ordering by the claim as before).
    """
    import shutil
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    if shutil.which("node") is None:
        pytest.skip("node is not on PATH")
    if not (root / "frontend" / "node_modules" / ".bin" / "tsc").exists():
        pytest.skip("frontend dependencies not installed (run `npm ci` in frontend/)")
    result = subprocess.run(
        [sys.executable, str(root / "scripts" / "timekeeping_check.py")],
        capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS: reader reliable time verified" in result.stdout
    assert "[ok] future-dated post does not pin above earlier arrival" \
        in result.stdout
    assert "[ok] first sighting is never refreshed" in result.stdout


# ---------------------------------------------------------------------------
# Encrypted envelopes + publication ordering (2026-12-16: envelopes
# joined the rule, and the publication page/feeds stopped re-sorting
# by the claim)
# ---------------------------------------------------------------------------

def _envelope(author, title, created_at):
    from cypherstack.encrypted import EncryptedPost
    envelope, _key = EncryptedPost.create(
        author, title, f"Body of {title}.", created_at=created_at)
    return envelope


def test_future_dated_envelope_orders_by_receipt_not_claim(
        tmp_path, author):
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    future = _envelope(author, "Future", created_at=100_000)
    honest = _envelope(author, "Honest", created_at=60_000)
    # Receipt stamps are recorded once, at first storage, and never
    # refreshed: pre-seeding pins the receipt the publish door then
    # keeps (the door's own stamp would be wall-clock now).
    assert node.store.record_first_seen(future.cid, now=50_000) \
        == 50_000
    assert node.store.record_first_seen(honest.cid, now=60_000) \
        == 60_000
    assert node.publish_encrypted(future)
    assert node.publish_encrypted(honest)
    assert node.store.first_seen(future.cid) == 50_000
    # The claim (100_000) would pin Future first; receipt does not.
    assert [p.title for p in
            node.encrypted_by_author(author.public_key_hex)] \
        == ["Honest", "Future"]
    assert node.store.effective_time(future) == 50_000
    # The record survives a restart (the store-only reconcile must
    # not drop envelope records before the node loads envelopes).
    node2 = VolunteerNode("n", tmp_path / "n", port=_free_port())
    assert node2.store.first_seen(future.cid) == 50_000
    assert [p.title for p in
            node2.encrypted_by_author(author.public_key_hex)] \
        == ["Honest", "Future"]


def test_envelope_record_removed_on_delete_and_restamped_on_return(
        tmp_path, author):
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    envelope = _envelope(author, "Locked", created_at=10_000)
    assert node.store.record_first_seen(envelope.cid, now=50_000) \
        == 50_000
    assert node.publish_encrypted(envelope)
    assert node.delete_content(envelope.cid)
    # Denied content keeps no receipt record.
    assert node.store.first_seen(envelope.cid) is None
    assert node.undelete_content(envelope.cid)
    assert node.publish_encrypted(envelope)
    # Returning after deletion is a fresh first sighting.
    assert node.store.first_seen(envelope.cid) > 50_000


def test_preexisting_envelope_without_record_gets_load_stamp(
        tmp_path, author):
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    envelope = _envelope(author, "Locked", created_at=10_000)
    assert node.publish_encrypted(envelope)
    # Simulate a store from before envelopes joined the rule.
    (tmp_path / "n" / "first_seen.json").unlink()
    node2 = VolunteerNode("n", tmp_path / "n", port=_free_port())
    stamp = node2.store.first_seen(envelope.cid)
    assert stamp is not None and stamp > 10_000
    # Persisted: the stamp does not slide forward at every restart.
    node3 = VolunteerNode("n", tmp_path / "n", port=_free_port())
    assert node3.store.first_seen(envelope.cid) == stamp


def test_publication_page_and_feeds_order_by_effective_time(author):
    from cypherstack.publication import (render_atom,
                                         render_publication_page,
                                         render_rss)
    future = _post(author, "Future", created_at=100_000)
    honest = _post(author, "Honest", created_at=60_000)
    locked = _envelope(author, "Locked future", created_at=90_000)
    first_seen = {future.cid: 50_000, honest.cid: 60_000,
                  locked.cid: 55_000}
    page = render_publication_page(
        author.public_key_hex, [future, honest], "http://x",
        encrypted=[locked], first_seen=first_seen)
    # Effective order: Honest (60_000), Locked (55_000),
    # Future (50_000) — neither future claim pins its item first.
    assert page.index("Honest") < page.index("Locked future") \
        < page.index("Future")
    for render in (render_rss, render_atom):
        feed = render(author.public_key_hex, [future, honest],
                      "http://x", encrypted=[locked],
                      first_seen=first_seen)
        assert feed.index("Honest") < feed.index("Locked future") \
            < feed.index("Future")
    # Without a receipt record the claim orders (pre-policy
    # fallback for direct callers), and malformed entries are
    # ignored rather than trusted.
    page = render_publication_page(
        author.public_key_hex, [future, honest], "http://x",
        first_seen={future.cid: "soon", honest.cid: True})
    assert page.index("Future") < page.index("Honest")
