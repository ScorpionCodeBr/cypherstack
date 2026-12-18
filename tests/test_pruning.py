"""Tests for the storage pruning policy (v0.2).

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.pruning import (
    PrunePolicy,
    read_archive,
    read_archive_envelopes,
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


# ---------------------------------------------------------------------------
# Unified pruning: plain posts + encrypted envelopes, one budget
# ---------------------------------------------------------------------------

def _envelope(author, created_at, title="Sealed", body="sealed body"):
    envelope, _key = EncryptedPost.create(
        author, title, body, created_at=created_at)
    return envelope


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_node_prune_max_posts_counts_posts_and_envelopes_together(author):
    posts = _posts(author, 3, start=1000, step=2000)  # 1000, 3000, 5000
    envelopes = [_envelope(author, 2000, "Sealed 1"),
                 _envelope(author, 4000, "Sealed 2")]
    with tempfile.TemporaryDirectory() as tmp:
        node = VolunteerNode("n", Path(tmp) / "n", port=18803)
        for post in posts:
            assert node.publish(post)
        for envelope in envelopes:
            assert node.publish_encrypted(envelope)
        archive = Path(tmp) / "archive.jsonl"
        # Five items, keep two: the three oldest go, whatever kind
        # they are, oldest first across both kinds.
        pruned = node.prune(PrunePolicy(max_posts=2),
                            archive_path=archive)
        assert pruned == [posts[0].cid, envelopes[0].cid, posts[1].cid]
        assert node.post_count() == 1
        assert node.encrypted_cids() == [envelopes[1].cid]
        assert not (Path(tmp) / "n" / "encrypted"
                    / f"{envelopes[0].cid}.json").exists()
        assert node.store.first_seen(envelopes[0].cid) is None
        # The community archive holds every pruned item: plain
        # posts and the envelope (ciphertext only, never a key),
        # told apart by CID prefix.
        assert {p.cid for p in read_archive(archive)} == {
            posts[0].cid, posts[1].cid}
        assert {e.cid for e in read_archive_envelopes(archive)} == {
            envelopes[0].cid}


def test_node_prune_max_bytes_counts_envelope_bytes(author):
    envelope = _envelope(author, 1000, body="x" * 5000)
    posts = _posts(author, 2, start=2000, step=1000)
    with tempfile.TemporaryDirectory() as tmp:
        node = VolunteerNode("n", Path(tmp) / "n", port=18804)
        assert node.publish_encrypted(envelope)
        for post in posts:
            assert node.publish(post)
        post_bytes = sum(len(p.to_json().encode("utf-8")) for p in posts)
        envelope_bytes = len(envelope.to_json().encode("utf-8"))
        # /info disk_bytes covers both kinds, not just plain posts.
        assert node.disk_usage_bytes() == post_bytes + envelope_bytes
        # A budget that fits only the posts prunes the envelope:
        # its bytes are part of the same budget.
        pruned = node.prune(PrunePolicy(max_bytes=post_bytes))
        assert pruned == [envelope.cid]
        assert node.post_count() == 2
        assert node.encrypted_count() == 0
        assert node.disk_usage_bytes() == post_bytes


def test_envelope_age_pruning_uses_first_seen_not_backdated_claim(author):
    # Backdated to 1970, but received just now: age runs from
    # receipt, so it is not age-pruned on arrival day.
    envelope = _envelope(author, 1000)
    with tempfile.TemporaryDirectory() as tmp:
        node = VolunteerNode("n", Path(tmp) / "n", port=18805)
        assert node.publish_encrypted(envelope)
        stamp = node.store.first_seen(envelope.cid)
        assert stamp is not None and stamp > 1000
        policy = PrunePolicy(max_age_seconds=3600)
        assert node.prune(policy, now=stamp + 3599) == []
        assert node.encrypted_count() == 1
        assert node.prune(policy, now=stamp + 3600) == [envelope.cid]
        assert node.encrypted_count() == 0


def test_pinned_envelope_and_pinned_author_survive_pruning(author):
    bob = Identity.generate()
    carol = Identity.generate()
    pinned_envelope = _envelope(author, 1000, "Pinned")
    pinned_author_envelope = _envelope(carol, 2000, "Carol sealed")
    post = _posts(bob, 1, start=3000)[0]
    envelope = _envelope(bob, 4000, "Bob sealed")
    with tempfile.TemporaryDirectory() as tmp:
        node = VolunteerNode("n", Path(tmp) / "n", port=18806)
        assert node.publish_encrypted(pinned_envelope)
        assert node.publish_encrypted(pinned_author_envelope)
        assert node.publish(post)
        assert node.publish_encrypted(envelope)
        policy = PrunePolicy(
            max_posts=1,
            pinned_cids=frozenset({pinned_envelope.cid}),
            pinned_authors=frozenset({carol.public_key_hex}))
        pruned = node.prune(policy)
        # Both unpinned items go; the pins stay even though they
        # alone exceed the count cap (the operator's choice).
        assert pruned == [post.cid, envelope.cid]
        assert set(node.encrypted_cids()) == {
            pinned_envelope.cid, pinned_author_envelope.cid}
        assert node.post_count() == 0


def test_pruned_envelope_stays_pruned_across_restart(author):
    envelope = _envelope(author, 1000)
    post = _posts(author, 1, start=2000)[0]
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "n"
        node = VolunteerNode("n", data, port=_free_port())
        assert node.publish_encrypted(envelope)
        assert node.publish(post)
        assert node.prune(PrunePolicy(max_posts=1)) == [envelope.cid]
        assert node.store.pruned_cids() == [envelope.cid]
        assert node.store.pruned_post_cids() == []
        assert node.store.pruned_encrypted_cids() == [envelope.cid]
        # Direct republication is refused as pruned; a forgery
        # carrying the same CID is still just invalid.
        assert node.publish_encrypted_status(envelope) == "pruned"
        forged = EncryptedPost.from_dict(
            {**envelope.to_dict(), "title": "Forged"})
        assert node.publish_encrypted_status(forged) == "invalid"
        # The HTTP door answers a pruned envelope exactly like a
        # stored one (no pruning oracle), a forgery with 400.
        node.serve()
        try:
            req = Request(f"{node.base_url}/encrypted-post",
                          data=envelope.to_json().encode("utf-8"),
                          headers={"Content-Type": "application/json"},
                          method="POST")
            with urlopen(req, timeout=5) as resp:
                assert json.loads(resp.read().decode("utf-8")) == {
                    "stored": True, "cid": envelope.cid}
            assert node.encrypted_count() == 0
            with urlopen(f"{node.base_url}/info", timeout=5) as resp:
                info = json.loads(resp.read().decode("utf-8"))
            assert info["pruned_posts"] == 0
            assert info["pruned_encrypted"] == 1
            assert info["disk_bytes"] == len(
                post.to_json().encode("utf-8"))
            assert envelope.cid not in json.dumps(info)
            req = Request(f"{node.base_url}/encrypted-post",
                          data=forged.to_json().encode("utf-8"),
                          headers={"Content-Type": "application/json"},
                          method="POST")
            with pytest.raises(HTTPError) as excinfo:
                urlopen(req, timeout=5)
            assert excinfo.value.code == 400
        finally:
            node.stop()
        # Restart: the memory persists, the file is gone, and only
        # the operator lifting it lets the envelope back in.
        reopened = VolunteerNode("n", data, port=_free_port())
        assert reopened.encrypted_count() == 0
        assert not (data / "encrypted" / f"{envelope.cid}.json").exists()
        assert reopened.publish_encrypted_status(envelope) == "pruned"
        assert reopened.store.forget_pruned(envelope.cid)
        assert reopened.publish_encrypted_status(envelope) == "new"
        assert (data / "encrypted" / f"{envelope.cid}.json").exists()
        # The pruned record accepts envelope CIDs but fails closed
        # on a tip TID or garbage: tip profiles are never pruned.
        for bad in ("cs1-tip-" + "0" * 64, "garbage"):
            bad_dir = Path(tmp) / "bad"
            bad_dir.mkdir(exist_ok=True)
            (bad_dir / "denylist.json").write_text(json.dumps({
                "format": "cypherstack-denylist/1",
                "denied": [], "pruned": [bad]}), encoding="utf-8")
            with pytest.raises(ValueError):
                ContentStore(bad_dir)


def test_copied_back_pruned_envelope_file_is_unlinked_at_startup(author):
    envelope = _envelope(author, 1000)
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "n"
        node = VolunteerNode("n", data, port=18807)
        assert node.publish_encrypted(envelope)
        saved = (data / "encrypted"
                 / f"{envelope.cid}.json").read_text(encoding="utf-8")
        assert node.prune(PrunePolicy(max_posts=0)) == [envelope.cid]
        # Copy the pruned envelope back by hand, once under its own
        # name and once under an innocent one.
        (data / "encrypted" / f"{envelope.cid}.json").write_text(
            saved, encoding="utf-8")
        (data / "encrypted" / "innocent.json").write_text(
            saved, encoding="utf-8")
        reopened = VolunteerNode("n", data, port=18808)
        assert reopened.encrypted_count() == 0
        assert not list((data / "encrypted").glob("*.json"))


def test_archive_roundtrip_restores_posts_and_envelopes(author):
    post = _posts(author, 1, start=1000)[0]
    envelope = _envelope(author, 2000)
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "archive.jsonl"
        node = VolunteerNode("n", Path(tmp) / "n", port=_free_port())
        assert node.publish(post)
        assert node.publish_encrypted(envelope)
        pruned = node.prune(PrunePolicy(max_posts=0),
                            archive_path=archive)
        assert set(pruned) == {post.cid, envelope.cid}
        assert node.post_count() == 0 and node.encrypted_count() == 0
        # Gossip/direct doors still refuse both as pruned...
        assert node.publish_encrypted_status(envelope) == "pruned"
        # ...but the operator restoring the archive un-prunes both.
        assert node.restore_archive(archive) == 2
        assert node.post_count() == 1
        assert node.encrypted_cids() == [envelope.cid]
        assert (Path(tmp) / "n" / "encrypted"
                / f"{envelope.cid}.json").exists()
        assert node.store.first_seen(envelope.cid) is not None
        # Restoring again is a no-op (content addressing).
        assert node.restore_archive(archive) == 0
        # The archive never carried a decryption key: the envelope
        # line is exactly the published envelope document.
        lines = [json.loads(line) for line in
                 archive.read_text(encoding="utf-8").splitlines()[1:]]
        sealed = [d for d in lines
                  if d["cid"].startswith("cs1-enc-")]
        assert sealed == [envelope.to_dict()]


def test_restore_archive_never_lifts_operator_deletion(author):
    post = _posts(author, 1, start=1000)[0]
    envelope = _envelope(author, 2000)
    forged = EncryptedPost.from_dict(
        {**_envelope(author, 3000).to_dict(), "title": "Forged"})
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "archive.jsonl"
        # write_archive itself refuses the unverified envelope.
        assert write_archive([post, envelope, forged], archive) == 2
        node = VolunteerNode("n", Path(tmp) / "n", port=_free_port())
        node.delete_content(post.cid)
        node.delete_content(envelope.cid)
        # A deletion made on purpose is not undone by a file.
        assert node.restore_archive(archive) == 0
        assert node.post_count() == 0 and node.encrypted_count() == 0
        # A forged envelope line hand-appended to the archive is
        # skipped as untrusted input, like a peer's gossip.
        with archive.open("a", encoding="utf-8") as fh:
            fh.write(forged.to_json() + "\nnot json\n")
        assert read_archive_envelopes(archive) == [envelope] or \
            {e.cid for e in read_archive_envelopes(archive)} == {
                envelope.cid}
        fresh = VolunteerNode("m", Path(tmp) / "m", port=_free_port())
        assert fresh.restore_archive(archive) == 2
        assert fresh.encrypted_cids() == [envelope.cid]


# ---------------------------------------------------------------------------
# Pins are validated before they are believed (post-v1.0 maintenance)
#
# A pin used to be adopted exactly as typed: capitals, stray spaces,
# one character lost in a paste, a tip-profile ID, or plain garbage
# were all counted as pins in /info while matching nothing, so the
# item the operator meant to keep forever was pruned on schedule.
# An uppercase author pin was worse: the node normalized it for the
# anti-spam exemption but not for pruning, so the author was trusted
# and deleted at the same time.

def test_malformed_pins_are_refused_not_counted(author):
    post = _posts(author, 1)[0]
    bad_cids = (
        post.cid[:-1],                # one character lost in a paste
        post.cid + "0",               # one character too many
        "cs1-tip-" + "0" * 64,        # pruning never touches tips
        "cs1-rev-" + "0" * 64,        # ... or revocations
        "cs1-ret-" + "0" * 64,        # ... or tombstones
        author.public_key_hex,        # an author key is not a CID
        "not-a-cid", "", 42, None,
    )
    for cid in bad_cids:
        with pytest.raises(ValueError):
            PrunePolicy(max_posts=0, pinned_cids=frozenset({cid}))
    bad_authors = (
        author.public_key_hex[:-1], "alice", "g" * 64,
        post.cid, "", 42, None,
    )
    for key in bad_authors:
        with pytest.raises(ValueError):
            PrunePolicy(max_posts=0, pinned_authors=frozenset({key}))
    # Refused even with no limit set, so a limit added later cannot
    # turn a silent typo into a deletion; and one bare string is
    # not a collection of one-character pins.
    with pytest.raises(ValueError):
        PrunePolicy(pinned_cids=frozenset({"not-a-cid"}))
    with pytest.raises(ValueError):
        PrunePolicy(pinned_cids=post.cid)
    # A well-formed pin for content not held yet stays legal:
    # pinning ahead of arrival is the point of a pin.
    ahead = PrunePolicy(max_posts=0,
                        pinned_cids=frozenset({"cs1-" + "0" * 64,
                                               "cs1-enc-" + "1" * 64}),
                        pinned_authors=frozenset({"2" * 64}))
    assert ahead.to_dict()["pinned_posts"] == 2
    assert ahead.to_dict()["pinned_authors"] == 1


def test_pin_spellings_normalize_and_actually_protect(author):
    bob = Identity.generate()
    post = _posts(author, 1, start=1000)[0]
    envelope = _envelope(author, 2000)
    other = _posts(bob, 1, start=3000)[0]
    policy = PrunePolicy(
        max_posts=0,
        pinned_cids=frozenset({post.cid.upper(),
                               f"  {envelope.cid}  ",
                               post.cid}),  # same pin, two spellings
        pinned_authors=frozenset({author.public_key_hex.upper()}))
    assert policy.pinned_cids == frozenset({post.cid, envelope.cid})
    assert policy.pinned_authors == frozenset({author.public_key_hex})
    assert policy.to_dict()["pinned_posts"] == 2
    # The pins protect, not merely count: only the unpinned post goes.
    pruned = select_for_prune([post, envelope, other], policy, now=NOW)
    assert pruned == [other]


def test_uppercase_pinned_author_is_exempt_and_not_pruned(author):
    post = _posts(author, 1, start=1000)[0]
    with tempfile.TemporaryDirectory() as tmp:
        node = VolunteerNode(
            "n", Path(tmp) / "n", port=_free_port(),
            prune_policy=PrunePolicy(
                max_posts=0,
                pinned_authors=frozenset(
                    {author.public_key_hex.upper()})))
        # One spelling, one meaning: trusted by anti-spam AND kept
        # by pruning, never one without the other.
        assert author.public_key_hex in \
            node.admission_policy.exempt_authors
        assert node.publish(post)
        assert node.prune() == []
        assert node.post_count() == 1


def test_cli_refuses_a_malformed_pin_cleanly(tmp_path):
    root = Path(__file__).resolve().parent.parent
    for flag, value in (("--pin-cid", "cs1-" + "0" * 63),
                        ("--pin-cid", "cs1-tip-" + "0" * 64),
                        ("--pin-author", "alice")):
        result = subprocess.run(
            [sys.executable, str(root / "scripts" / "run_node.py"),
             "--data", str(tmp_path / "n"), "--port", str(_free_port()),
             "--max-posts", "0", flag, value],
            capture_output=True, text=True, timeout=30, cwd=root)
        assert result.returncode != 0, (flag, value)
        assert "Traceback" not in result.stderr
        assert "--pin" in result.stderr
        # Refused before serving or pruning anything.
        assert "is up" not in result.stdout
