"""Tests for deletion that sticks (adversarial review 2026-12-09, C2).

The review's probe: prune/delete a post on one node, run one gossip
round, and the post is back. These tests pin the fix — a persistent
local deletion record (``denylist.json``) that gossip, direct
publication, archive restore, and restarts cannot undo — and the
honest limits: deletion is local only, the denylist is never
advertised, and only an explicit operator action lifts it.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import socket
import tempfile
from pathlib import Path
from urllib.request import urlopen

import pytest

from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.tips import TipProfile
from cypherstack.pruning import PrunePolicy, restore_archive, write_archive
from cypherstack.store import ContentStore
from cypherstack.sync import sync_pair


@pytest.fixture()
def author():
    return Identity.generate()


def _post(author, title="Delete me locally"):
    return Post.create(author, title, "body", created_at=1000)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# ---------------------------------------------------------------------------
# The C2 probe itself: prune, gossip, still gone
# ---------------------------------------------------------------------------

def test_pruned_post_does_not_resurrect_via_gossip(author):
    post = _post(author)
    with tempfile.TemporaryDirectory() as tmp:
        a = VolunteerNode("a", Path(tmp) / "a", port=0)
        b = VolunteerNode("b", Path(tmp) / "b", port=0)
        a.publish(post)
        sync_pair(a, b)
        assert b.store.has(post.cid)
        assert b.prune(PrunePolicy(max_posts=0)) == [post.cid]
        assert not b.store.has(post.cid)
        # The next gossip round must not bring it back — twice, to
        # prove it is memory, not timing.
        sync_pair(a, b)
        sync_pair(a, b)
        assert not b.store.has(post.cid)
        assert b.post_count() == 0
        # The peer's copy is untouched: pruning is local.
        assert a.store.has(post.cid)


def test_deleted_post_does_not_resurrect_via_gossip_or_publish(author):
    post = _post(author)
    with tempfile.TemporaryDirectory() as tmp:
        a = VolunteerNode("a", Path(tmp) / "a", port=0)
        b = VolunteerNode("b", Path(tmp) / "b", port=0)
        a.publish(post)
        sync_pair(a, b)
        assert b.delete_post(post.cid) is True
        assert not b.store.has(post.cid)
        assert not list((Path(tmp) / "b").glob(f"{post.cid}.json"))
        sync_pair(a, b)
        assert not b.store.has(post.cid)
        # Direct re-publication to this node is refused too.
        assert b.publish(post) is False
        assert not b.store.has(post.cid)
        # Other nodes keep serving it: no network-wide delete.
        assert a.store.has(post.cid)


def test_preemptive_delete_blocks_a_post_not_yet_held(author):
    """An operator under a legal order can deny a CID before gossip
    ever brings it here."""
    post = _post(author)
    with tempfile.TemporaryDirectory() as tmp:
        a = VolunteerNode("a", Path(tmp) / "a", port=0)
        b = VolunteerNode("b", Path(tmp) / "b", port=0)
        a.publish(post)
        assert b.delete_post(post.cid) is True
        sync_pair(a, b)
        assert not b.store.has(post.cid)
        assert b.post_count() == 0


# ---------------------------------------------------------------------------
# Persistence: restarts, copied-back files, corrupt record
# ---------------------------------------------------------------------------

def test_deletion_and_pruned_memory_survive_restart(author):
    keep = _post(author, "keep")
    gone = _post(author, "gone")
    pruned = _post(author, "pruned")
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(tmp)
        for post in (keep, gone, pruned):
            assert store.put(post)
        store.deny(gone.cid)
        store.prune(PrunePolicy(max_posts=1, pinned_cids=frozenset({keep.cid})))
        assert store.pruned_cids() == [pruned.cid]
        reloaded = ContentStore(tmp)
        assert reloaded.has(keep.cid)
        assert reloaded.denied_cids() == [gone.cid]
        assert reloaded.pruned_cids() == [pruned.cid]
        assert reloaded.put(gone) is False
        assert reloaded.put(pruned) is False
        assert len(reloaded) == 1


def test_denied_file_copied_back_by_hand_is_not_loaded(author):
    """Crash between recording the deletion and unlinking, or an
    operator restoring a backup of the data dir: the record loads
    first and the file is skipped, never served."""
    post = _post(author)
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(tmp)
        store.put(post)
        store.deny(post.cid)
        (Path(tmp) / f"{post.cid}.json").write_text(
            post.to_json(), encoding="utf-8")
        reloaded = ContentStore(tmp)
        assert not reloaded.has(post.cid)
        assert len(reloaded) == 0
        assert reloaded.search("Delete") == []


def test_refused_file_on_disk_is_unlinked_at_load(author):
    """Skipping a refused file would leave the deleted body readable
    on disk forever (and counted by disk_usage_bytes, unreachable by
    pruning). Load completes the deletion: denied and pruned files
    alike are unlinked, by filename even when unparseable, and by
    content CID under an innocent filename."""
    denied, pruned, kept = (_post(author, f"Post {n}") for n in range(3))
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(tmp)
        for post in (denied, pruned, kept):
            store.put(post)
        store.deny(denied.cid)
        store.prune(PrunePolicy(
            max_posts=1, pinned_cids=frozenset({kept.cid})))
        assert store.pruned_cids() == [pruned.cid]
        # Crash-window / backup-restore leftovers, in three shapes.
        (Path(tmp) / f"{denied.cid}.json").write_text(
            denied.to_json(), encoding="utf-8")
        (Path(tmp) / f"{pruned.cid}.json").write_text(
            "{corrupt", encoding="utf-8")
        innocent = Path(tmp) / f"cs1-{'0' * 64}.json"
        innocent.write_text(denied.to_json(), encoding="utf-8")
        reloaded = ContentStore(tmp)
        assert reloaded.has(kept.cid) and len(reloaded) == 1
        assert not (Path(tmp) / f"{denied.cid}.json").exists()
        assert not (Path(tmp) / f"{pruned.cid}.json").exists()
        assert not innocent.exists()
        assert reloaded.disk_usage_bytes() == (
            Path(tmp) / f"{kept.cid}.json").stat().st_size


def test_corrupt_denylist_fails_closed(author):
    """Silently forgetting a deletion is the C2 failure; a corrupt
    record must stop startup, not be ignored."""
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(tmp)
        store.deny(_post(author).cid)
        (Path(tmp) / "denylist.json").write_text(
            "{not json", encoding="utf-8")
        with pytest.raises(ValueError, match="forgotten deletion"):
            ContentStore(tmp)
        (Path(tmp) / "denylist.json").write_text(
            json.dumps({"format": "cypherstack-denylist/1",
                        "denied": ["cs1-not-hex"], "pruned": []}),
            encoding="utf-8")
        with pytest.raises(ValueError, match="forgotten deletion"):
            ContentStore(tmp)


def test_deny_rejects_malformed_cid(author):
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(tmp)
        for bad in ("", "cs1-", "cs1-" + "z" * 64, "../etc/passwd",
                    # Revocation statements are deliberately not
                    # deletable: hiding one would let a stolen key
                    # look active on this node.
                    "cs1-rev-" + "a" * 64):
            with pytest.raises(ValueError):
                store.deny(bad)
        assert store.denied_cids() == []


def test_deny_is_idempotent_and_undeny_lifts_only_by_operator(author):
    post = _post(author)
    with tempfile.TemporaryDirectory() as tmp:
        a = VolunteerNode("a", Path(tmp) / "a", port=0)
        b = VolunteerNode("b", Path(tmp) / "b", port=0)
        a.publish(post)
        assert b.delete_post(post.cid) is True
        assert b.delete_post(post.cid) is False  # already denied
        sync_pair(a, b)
        assert not b.store.has(post.cid)
        assert b.undelete_post(post.cid) is True
        assert b.undelete_post(post.cid) is False
        sync_pair(a, b)
        assert b.store.has(post.cid)


def test_forget_pruned_lets_gossip_fetch_again(author):
    post = _post(author)
    with tempfile.TemporaryDirectory() as tmp:
        a = VolunteerNode("a", Path(tmp) / "a", port=0)
        b = VolunteerNode("b", Path(tmp) / "b", port=0)
        a.publish(post)
        sync_pair(a, b)
        b.prune(PrunePolicy(max_posts=0))
        sync_pair(a, b)
        assert not b.store.has(post.cid)
        assert b.store.forget_pruned(post.cid) is True
        sync_pair(a, b)
        assert b.store.has(post.cid)


# ---------------------------------------------------------------------------
# Archive restore: lifts pruned memory, never a deletion
# ---------------------------------------------------------------------------

def test_archive_restore_lifts_pruned_but_never_denied(author):
    pruned = _post(author, "pruned then restored")
    denied = _post(author, "denied, archive must not undo")
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "archive.jsonl"
        write_archive([pruned, denied], archive, now=2000)
        store = ContentStore(Path(tmp) / "store")
        store.put(pruned)
        store.prune(PrunePolicy(max_posts=0))
        store.deny(denied.cid)
        assert restore_archive(store, archive) == 1
        assert store.has(pruned.cid)
        assert not store.has(denied.cid)
        assert store.denied_cids() == [denied.cid]


# ---------------------------------------------------------------------------
# Live nodes: HTTP gossip, WebSocket gossip, /info honesty without CIDs
# ---------------------------------------------------------------------------

def test_http_gossip_does_not_resurrect_deleted_post(author):
    post = _post(author)
    with tempfile.TemporaryDirectory() as tmp:
        a = VolunteerNode("a", Path(tmp) / "a", port=_free_port())
        b = VolunteerNode("b", Path(tmp) / "b", port=_free_port())
        a.publish(post)
        a.serve()
        b.serve()
        try:
            assert b.sync_with_peer(a.base_url) == 1
            assert b.store.has(post.cid)
            b.delete_post(post.cid)
            assert b.sync_with_peer(a.base_url) == 0
            assert not b.store.has(post.cid)
            # /info is honest about counts and silent about which CIDs.
            with urlopen(f"{b.base_url}/info", timeout=5) as resp:
                info = json.loads(resp.read().decode("utf-8"))
            assert info["denied_posts"] == 1
            assert info["pruned_posts"] == 0
            assert post.cid not in json.dumps(info)
            # The deleted post is not served by this node any more.
            with pytest.raises(Exception):
                urlopen(f"{b.base_url}/post/{post.cid}", timeout=5)
        finally:
            a.stop()
            b.stop()


def test_websocket_gossip_does_not_resurrect_deleted_post(author):
    post = _post(author)
    with tempfile.TemporaryDirectory() as tmp:
        a = VolunteerNode("a", Path(tmp) / "a", port=_free_port())
        b = VolunteerNode("b", Path(tmp) / "b", port=_free_port())
        a.publish(post)
        a.serve()
        b.serve()
        try:
            assert b.sync_with_peer(f"ws://127.0.0.1:{a.port}") == 1
            assert b.store.has(post.cid)
            b.delete_post(post.cid)
            # The peer still offers it over the socket; the store door
            # refuses it. (The denylist is not advertised, so the peer
            # cannot know — refusal at the door is the mechanism.)
            assert b.sync_with_peer(f"ws://127.0.0.1:{a.port}") == 0
            assert not b.store.has(post.cid)
        finally:
            a.stop()
            b.stop()


def test_search_index_forgets_deleted_post(author):
    post = Post.create(author, "UniqueNeedleTitle", "body",
                       created_at=1000)
    with tempfile.TemporaryDirectory() as tmp:
        store = ContentStore(tmp)
        store.put(post)
        assert [p.cid for p in store.search("UniqueNeedleTitle")] == [post.cid]
        store.deny(post.cid)
        assert store.search("UniqueNeedleTitle") == []


# ---------------------------------------------------------------------------
# Encrypted envelopes and tip profiles (the recorded C2 gap, closed)
# ---------------------------------------------------------------------------

_BTC = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"


def _envelope(author):
    envelope, _key = EncryptedPost.create(
        author, "Sealed", "secret body", created_at=1000)
    return envelope


def _tips(author, updated_at=1000):
    return TipProfile.create(
        author, [{"network": "bitcoin", "address": _BTC}],
        updated_at=updated_at)


def test_deleted_envelope_does_not_resurrect_via_gossip_or_restart(author):
    envelope = _envelope(author)
    with tempfile.TemporaryDirectory() as tmp:
        a = VolunteerNode("a", Path(tmp) / "a", port=0)
        b = VolunteerNode("b", Path(tmp) / "b", port=0)
        a.publish_encrypted(envelope)
        sync_pair(a, b)
        assert b.get_encrypted(envelope.cid) is not None
        assert b.delete_content(envelope.cid) is True
        assert b.get_encrypted(envelope.cid) is None
        assert not (Path(tmp) / "b" / "encrypted"
                    / f"{envelope.cid}.json").exists()
        # Gossip and direct republication are refused; the refusal
        # consumes no anti-spam quota (status is "denied", not stored).
        sync_pair(a, b)
        assert b.get_encrypted(envelope.cid) is None
        assert b.publish_encrypted_status(envelope) == "denied"
        assert b.publish_encrypted(envelope) is False
        # Restart: the record loads first and keeps refusing.
        b2 = VolunteerNode("b", Path(tmp) / "b", port=0)
        assert b2.get_encrypted(envelope.cid) is None
        assert b2.publish_encrypted_status(envelope) == "denied"
        # Only the operator lifts it; then gossip may bring it back.
        assert b2.undelete_content(envelope.cid) is True
        sync_pair(a, b2)
        assert b2.get_encrypted(envelope.cid) is not None


def test_preemptive_envelope_denial_and_copied_back_file_unlinked(author):
    envelope = _envelope(author)
    with tempfile.TemporaryDirectory() as tmp:
        b = VolunteerNode("b", Path(tmp) / "b", port=0)
        # Denying an envelope never held pre-blocks it.
        assert b.delete_content(envelope.cid) is True
        assert b.publish_encrypted_status(envelope) == "denied"
        # A denied envelope file copied back by hand is unlinked at
        # startup, not merely skipped.
        enc_dir = Path(tmp) / "b" / "encrypted"
        enc_dir.mkdir(parents=True, exist_ok=True)
        copied = enc_dir / f"{envelope.cid}.json"
        copied.write_text(envelope.to_json(), encoding="utf-8")
        b2 = VolunteerNode("b", Path(tmp) / "b", port=0)
        assert b2.get_encrypted(envelope.cid) is None
        assert not copied.exists()


def test_deleted_tip_profile_does_not_resurrect_via_gossip_or_restart(author):
    profile = _tips(author)
    with tempfile.TemporaryDirectory() as tmp:
        a = VolunteerNode("a", Path(tmp) / "a", port=0)
        b = VolunteerNode("b", Path(tmp) / "b", port=0)
        a.publish_tips(profile)
        sync_pair(a, b)
        assert b.get_tips(author.public_key_hex).tid == profile.tid
        assert b.delete_content(profile.tid) is True
        assert b.get_tips(author.public_key_hex) is None
        assert not (Path(tmp) / "b" / "tips"
                    / f"{author.public_key_hex}.json").exists()
        sync_pair(a, b)
        assert b.get_tips(author.public_key_hex) is None
        assert b.publish_tips_status(profile) == "denied"
        assert b.publish_tips(profile) is False
        # Restart keeps refusing; a copied-back file is unlinked.
        tips_dir = Path(tmp) / "b" / "tips"
        tips_dir.mkdir(parents=True, exist_ok=True)
        copied = tips_dir / f"{author.public_key_hex}.json"
        copied.write_text(profile.to_json(), encoding="utf-8")
        b2 = VolunteerNode("b", Path(tmp) / "b", port=0)
        assert b2.get_tips(author.public_key_hex) is None
        assert not copied.exists()
        # A different (newer) profile is different content: deleting
        # one TID does not block the author's next profile.
        newer = _tips(author, updated_at=2000)
        assert newer.tid != profile.tid
        assert b2.publish_tips(newer) is True
        assert b2.get_tips(author.public_key_hex).tid == newer.tid


def test_http_doors_do_not_leak_envelope_or_tip_deletion(author):
    envelope = _envelope(author)
    profile = _tips(author)
    with tempfile.TemporaryDirectory() as tmp:
        a = VolunteerNode("a", Path(tmp) / "a", port=_free_port())
        b = VolunteerNode("b", Path(tmp) / "b", port=_free_port())
        a.publish_encrypted(envelope)
        a.publish_tips(profile)
        a.serve()
        b.serve()
        try:
            b.sync_with_peer(a.base_url)
            assert b.get_encrypted(envelope.cid) is not None
            assert b.get_tips(author.public_key_hex) is not None
            b.delete_content(envelope.cid)
            b.delete_content(profile.tid)
            # HTTP gossip does not resurrect either.
            b.sync_with_peer(a.base_url)
            assert b.get_encrypted(envelope.cid) is None
            assert b.get_tips(author.public_key_hex) is None
            # Direct republication answers exactly like stored (no
            # deletion oracle), for both doors.
            from urllib.request import Request
            for path, payload in (
                    ("/encrypted-post", envelope.to_json()),
                    ("/tips", profile.to_json())):
                req = Request(f"{b.base_url}{path}",
                              data=payload.encode("utf-8"),
                              headers={"Content-Type": "application/json"},
                              method="POST")
                with urlopen(req, timeout=5) as resp:
                    assert resp.status == 200
                    assert json.loads(resp.read())["stored"] is True
            assert b.get_encrypted(envelope.cid) is None
            assert b.get_tips(author.public_key_hex) is None
            # /info counts each kind, never the IDs themselves.
            with urlopen(f"{b.base_url}/info", timeout=5) as resp:
                info = json.loads(resp.read().decode("utf-8"))
            assert info["denied_posts"] == 0
            assert info["denied_encrypted"] == 1
            assert info["denied_tips"] == 1
            assert envelope.cid not in json.dumps(info)
            assert profile.tid not in json.dumps(info)
        finally:
            a.stop()
            b.stop()
