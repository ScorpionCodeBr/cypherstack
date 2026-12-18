"""Hostile store load and quadratic receipt record (speed round
2026-12-18, D1/D3/D4, store half).

Before this round one deeply nested ``cs1-*.json`` bricked startup
with RecursionError ("a damaged file is skipped" was false), a post
file was read and parsed with no byte cap, and every put rewrote the
whole sorted ``first_seen.json`` under the lock — marginal put
measured 0.96 ms at an empty record, 18 ms at 5,000 entries, 132 ms
at 20,000 (loaded VM; the growth is the evidence). Receipt changes
now append one journal line and compact by doubling; these tests pin
the semantics, not wall-clock numbers a loaded machine cannot keep.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json

import pytest

from cypherstack.identity import Identity
from cypherstack.post import (MAX_BODY_BYTES, MAX_TAG_CHARS, MAX_TAGS,
                              MAX_TITLE_CHARS, Post)
from cypherstack.store import (FIRST_SEEN_FILE, FIRST_SEEN_FORMAT,
                               FIRST_SEEN_JOURNAL_FILE,
                               MAX_STORE_POST_FILE_BYTES, ContentStore)


@pytest.fixture()
def author():
    return Identity.generate()


def _post(author, title, created_at=10_000):
    return Post.create(author, title, f"Body of {title}.",
                       created_at=created_at)


def _enc(i):
    return f"cs1-enc-{i:064x}"


def _write_record(path, record):
    (path / FIRST_SEEN_FILE).write_text(json.dumps(
        {"format": FIRST_SEEN_FORMAT, "first_seen": record}) + "\n",
        encoding="utf-8")


# ---------------------------------------------------------------------------
# D1/D4: hostile files at startup
# ---------------------------------------------------------------------------

def test_hostile_post_files_are_skipped_not_a_brick(tmp_path, author):
    store = ContentStore(tmp_path)
    good = _post(author, "Good")
    assert store.put(good, now=50_000)
    # Deeply nested JSON: the parser raises RecursionError, which no
    # caller caught — one such file bricked the constructor.
    (tmp_path / ("cs1-" + "a" * 64 + ".json")).write_text(
        "[" * 100_000 + "]" * 100_000, encoding="utf-8")
    # Undecodable bytes, and plain garbage.
    (tmp_path / ("cs1-" + "b" * 64 + ".json")).write_bytes(b"\xff\xfe{")
    (tmp_path / ("cs1-" + "c" * 64 + ".json")).write_text(
        "{not json", encoding="utf-8")
    reopened = ContentStore(tmp_path, now=60_000)
    assert reopened.cids() == {good.cid}
    assert reopened.first_seen(good.cid) == 50_000


def test_oversized_post_file_refused_by_size_before_parse(
        tmp_path, author):
    # A real post padded with JSON whitespace past the cap: it would
    # parse and verify, so only the byte cap can refuse it.
    post = _post(author, "Padded")
    raw = post.to_json()
    raw += " " * (MAX_STORE_POST_FILE_BYTES + 1 - len(raw))
    (tmp_path / f"{post.cid}.json").write_text(raw, encoding="utf-8")
    assert ContentStore(tmp_path, now=60_000).cids() == set()


def test_cap_never_refuses_the_largest_post_the_program_writes(
        tmp_path, author):
    # Worst case by constants: every free-text byte a control
    # character JSON escapes as six bytes.
    bound = (6 * MAX_BODY_BYTES + 6 * MAX_TITLE_CHARS
             + MAX_TAGS * (6 * MAX_TAG_CHARS + 4) + 1024)
    assert bound < MAX_STORE_POST_FILE_BYTES
    post = Post.create(
        author, "\x01" * (MAX_TITLE_CHARS - 1) + "a",
        "\x01" * (MAX_BODY_BYTES - 1) + "a",
        tags=["\x01" * (MAX_TAG_CHARS - 2) + f"{i:02d}"
              for i in range(MAX_TAGS)],
        created_at=10_000)
    store = ContentStore(tmp_path)
    assert store.put(post, now=50_000)
    written = (tmp_path / f"{post.cid}.json").stat().st_size
    assert written <= MAX_STORE_POST_FILE_BYTES
    reopened = ContentStore(tmp_path, now=60_000)
    assert reopened.has(post.cid)
    assert reopened.first_seen(post.cid) == 50_000


def test_nested_denylist_fails_closed_not_a_crash(tmp_path):
    (tmp_path / "denylist.json").write_text(
        "[" * 100_000 + "]" * 100_000, encoding="utf-8")
    # The documented refusal (never a forgotten deletion), as the
    # ValueError the operator is told to act on — not RecursionError.
    with pytest.raises(ValueError, match="refusing to start"):
        ContentStore(tmp_path)


def test_nested_first_seen_resets_conservatively(tmp_path, author):
    post = _post(author, "Post")
    (tmp_path / f"{post.cid}.json").write_text(
        post.to_json(), encoding="utf-8")
    (tmp_path / FIRST_SEEN_FILE).write_text(
        "[" * 100_000 + "]" * 100_000, encoding="utf-8")
    # A journal against a record that no longer parses is discarded
    # with it, not replayed onto the reset.
    (tmp_path / FIRST_SEEN_JOURNAL_FILE).write_text(
        f"+ {post.cid} 1000\n", encoding="ascii")
    store = ContentStore(tmp_path, now=60_000)
    assert store.has(post.cid)
    assert store.first_seen(post.cid) == 60_000


# ---------------------------------------------------------------------------
# D3: journal + doubling compaction, same receipt semantics
# ---------------------------------------------------------------------------

def test_old_format_record_migrates_and_journals(tmp_path, author):
    old, new = _post(author, "Old"), _post(author, "New", 11_000)
    (tmp_path / f"{old.cid}.json").write_text(
        old.to_json(), encoding="utf-8")
    _write_record(tmp_path, {old.cid: 50_000, _enc(1): 51_000})
    store = ContentStore(tmp_path, now=60_000)
    assert store.first_seen(old.cid) == 50_000
    assert store.first_seen(_enc(1)) == 51_000
    assert store.put(new, now=61_000)
    reopened = ContentStore(tmp_path, now=99_000)
    assert reopened.first_seen_map() == {
        old.cid: 50_000, _enc(1): 51_000, new.cid: 61_000}


def test_put_appends_instead_of_rewriting_the_record(tmp_path, author):
    _write_record(tmp_path, {_enc(i): 50_000 for i in range(2_000)})
    store = ContentStore(tmp_path, now=60_000)
    before = (tmp_path / FIRST_SEEN_FILE).read_bytes()
    posts = [_post(author, f"P{i}", 10_000 + i) for i in range(20)]
    for post in posts:
        assert store.put_new(post, now=60_000)
    # Twenty puts into a 2,000-entry record: the record file is
    # byte-identical, twenty journal lines carry the stamps. This is
    # the flat marginal put, stated without a clock.
    assert (tmp_path / FIRST_SEEN_FILE).read_bytes() == before
    lines = (tmp_path / FIRST_SEEN_JOURNAL_FILE).read_text(
        encoding="ascii").splitlines()
    assert len(lines) == 20
    reopened = ContentStore(tmp_path, now=99_000)
    assert all(reopened.first_seen(p.cid) == 60_000 for p in posts)
    assert reopened.first_seen_count() == 2_020


def test_journal_compacts_at_the_record_size(tmp_path, author):
    _write_record(tmp_path, {_enc(i): 50_000 for i in range(4)})
    store = ContentStore(tmp_path, now=60_000)
    posts = [_post(author, f"P{i}", 10_000 + i) for i in range(4)]
    for post in posts:
        assert store.put_new(post, now=60_000)
    assert not (tmp_path / FIRST_SEEN_JOURNAL_FILE).exists()
    on_disk = json.loads((tmp_path / FIRST_SEEN_FILE).read_text(
        encoding="utf-8"))
    assert on_disk["format"] == FIRST_SEEN_FORMAT
    assert len(on_disk["first_seen"]) == 8
    assert ContentStore(tmp_path, now=99_000).first_seen_count() == 8


def test_journal_replay_first_wins_torn_and_hostile_lines(
        tmp_path, author):
    posts = [_post(author, f"P{i}", 10_000 + i) for i in range(4)]
    for post in posts:
        (tmp_path / f"{post.cid}.json").write_text(
            post.to_json(), encoding="utf-8")
    _write_record(tmp_path, {posts[0].cid: 1_000})
    journal = (
        f"+ {posts[0].cid} 2000\n"      # base stamp wins
        f"+ {posts[1].cid} 3000\n"
        f"+ {posts[1].cid} 4000\n"      # duplicate: first wins
        f"- {posts[1].cid}\n"
        f"+ {posts[1].cid} 5000\n"      # after removal: fresh
        + "x" * 5_000 + "\n"            # oversized line, skipped
        + "+ not-a-cid 1\n- \n+ cs1-" + "0" * 64 + " soon\n"
        + f"+ {posts[2].cid} 6000\n"    # still read after damage
        + f"+ {posts[3].cid} 700")      # torn append: no newline
    (tmp_path / FIRST_SEEN_JOURNAL_FILE).write_text(
        journal, encoding="ascii")
    store = ContentStore(tmp_path, now=9_000)
    assert store.first_seen(posts[0].cid) == 1_000
    assert store.first_seen(posts[1].cid) == 5_000
    assert store.first_seen(posts[2].cid) == 6_000
    # The torn stamp is not a truncated receipt: conservative reset.
    assert store.first_seen(posts[3].cid) == 9_000


def test_crash_between_compaction_and_journal_unlink(tmp_path, author):
    # The record already contains the journal (replace landed, unlink
    # did not): replaying it must change nothing.
    posts = [_post(author, f"P{i}", 10_000 + i) for i in range(2)]
    for post in posts:
        (tmp_path / f"{post.cid}.json").write_text(
            post.to_json(), encoding="utf-8")
    _write_record(tmp_path, {posts[0].cid: 5_000, posts[1].cid: 3_000})
    (tmp_path / FIRST_SEEN_JOURNAL_FILE).write_text(
        f"+ {posts[0].cid} 1000\n- {posts[0].cid}\n"
        f"+ {posts[0].cid} 5000\n+ {posts[1].cid} 3000\n",
        encoding="ascii")
    store = ContentStore(tmp_path, now=9_000)
    assert store.first_seen_map() == {
        posts[0].cid: 5_000, posts[1].cid: 3_000}


def test_removals_and_envelope_stamps_persist_via_journal(
        tmp_path, author):
    _write_record(tmp_path, {_enc(i): 50_000 for i in range(100)})
    store = ContentStore(tmp_path, now=60_000)
    post = _post(author, "Gone")
    assert store.put(post, now=60_000)
    assert store.record_first_seen(_enc(500), now=61_000) == 61_000
    assert store.record_first_seen(_enc(500), now=62_000) == 61_000
    store.deny(post.cid)
    assert store.forget_first_seen(_enc(3))
    reopened = ContentStore(tmp_path, now=99_000)
    assert not reopened.has(post.cid)
    assert reopened.first_seen(post.cid) is None
    assert reopened.first_seen(_enc(500)) == 61_000
    assert reopened.first_seen(_enc(3)) is None


def test_unreadable_journal_keeps_the_record(tmp_path, author):
    post = _post(author, "Post")
    (tmp_path / f"{post.cid}.json").write_text(
        post.to_json(), encoding="utf-8")
    _write_record(tmp_path, {post.cid: 50_000})
    (tmp_path / FIRST_SEEN_JOURNAL_FILE).mkdir()  # open() raises OSError
    assert ContentStore(tmp_path, now=60_000).first_seen(
        post.cid) == 50_000
