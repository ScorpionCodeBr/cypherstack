"""Hostile JSON and uncapped file inputs (speed round 2026-12-18).

``json.loads`` recurses, so a ~200 KB document nested 100,000 deep
— far under every ingress byte cap — raised ``RecursionError``,
which no caller caught: a request thread died without answering,
one hostile peer listing aborted a whole sync round, one planted
line aborted an archive restore, and a planted settings/state file
crashed startup. Archive reading also held the whole file in
memory, parsed a 50 MB line whole, and re-verified the same pasted
post as many times as it was pasted; an exact-fields refusal echoed
every unknown key (500,000 keys, a 5.4 MB message).

These tests pin the refusals clean and the honest paths identical:
everything that parsed and verified before still does, including
the largest documents this program itself exports.
"""

import contextlib
import json
import socket
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from cypherstack.antispam import AdmissionLedger, AdmissionPolicy
from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode, _json_object
from cypherstack.post import (
    POST_FIELDS,
    Post,
    check_exact_fields,
    loads_strict_json,
)
from cypherstack.pruning import (
    MAX_ARCHIVE_LINE_BYTES,
    read_archive,
    read_archive_envelopes,
    write_archive,
)

#: ~200 KB, under every byte cap in the program, deep enough that
#: the JSON parser itself runs out of stack.
DEEP = "[" * 100_000 + "]" * 100_000
DEEP_OBJECT = '{"cid": ' + DEEP + "}"


@pytest.fixture()
def author():
    return Identity.generate()


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# -- the central refusal ----------------------------------------------------

def test_deeply_nested_json_is_a_value_error_not_a_crash():
    with pytest.raises(ValueError, match="nested too deeply"):
        loads_strict_json(DEEP)
    with pytest.raises(ValueError, match="nested too deeply"):
        Post.from_json(DEEP_OBJECT)
    # The refusal does not echo the attack back.
    try:
        loads_strict_json(DEEP)
    except ValueError as exc:
        assert len(str(exc)) < 200


def test_honest_json_parses_identically(author):
    post = Post.create(author, "Still flat", "Ordinary words.",
                       tags=["a", "b"])
    assert Post.from_json(post.to_json()).verify()
    assert loads_strict_json('{"a": [1, {"b": "c"}], "d": null}') == \
        {"a": [1, {"b": "c"}], "d": None}
    # Moderately nested JSON the parser can hold still parses.
    assert loads_strict_json("[" * 100 + "]" * 100) is not None


def test_hostile_peer_listing_is_skipped_not_fatal():
    # node._json_object is what sync/gossip read peer listings
    # through; None means "skip this peer", RecursionError meant
    # "abort the whole round".
    assert _json_object(DEEP) is None
    assert _json_object(DEEP_OBJECT) is None
    assert _json_object('{"cids": []}') == {"cids": []}


def test_node_answers_400_to_a_deep_post_and_keeps_serving(tmp_path):
    node = VolunteerNode("n", tmp_path / "n", port=_free_port())
    try:
        node.serve()
        request = Request(f"{node.base_url}/post",
                          data=DEEP_OBJECT.encode("utf-8"),
                          headers={"Content-Type": "application/json"},
                          method="POST")
        with pytest.raises(HTTPError) as refused:
            urlopen(request, timeout=30)
        assert refused.value.code == 400
        # The thread answered instead of dying, and the node lives.
        with urlopen(f"{node.base_url}/info", timeout=30) as resp:
            assert resp.status == 200
    finally:
        node.stop()


# -- exact-fields message is bounded -----------------------------------------

def test_unknown_field_message_is_bounded():
    data = {f"unknown-{i:06d}": 1 for i in range(200_000)}
    with pytest.raises(ValueError) as refused:
        check_exact_fields(data, POST_FIELDS, "post")
    message = str(refused.value)
    assert len(message) < 1_000
    assert "199992 more" in message
    assert "missing" in message  # the real fields are still named


def test_one_giant_unknown_key_is_truncated():
    with pytest.raises(ValueError) as refused:
        check_exact_fields({"x" * 100_000: 1}, POST_FIELDS, "post")
    assert len(str(refused.value)) < 500


def test_ordinary_field_message_is_unchanged():
    with pytest.raises(ValueError) as refused:
        check_exact_fields({"version": 1, "bogus": 2},
                           frozenset({"version", "cid"}), "post")
    assert str(refused.value) == (
        "post must have exactly the fields ['cid', 'version']; "
        "missing ['cid']; unknown ['bogus']")


# -- archive: hostile lines skipped, valid lines kept ------------------------

def test_archive_hostile_lines_do_not_abort_the_restore(author, tmp_path):
    first = Post.create(author, "First", "before the junk")
    second = Post.create(author, "Second", "after the junk")
    archive = tmp_path / "archive.jsonl"
    archive.write_bytes(b"\n".join([
        first.to_json().encode("utf-8"),
        DEEP_OBJECT.encode("utf-8"),          # parser-deep
        b"\xff\xfe not utf-8 at all",         # undecodable
        b"x" * (MAX_ARCHIVE_LINE_BYTES + 100_000),  # oversized line
        b'{"cid": ["unhashable"]}',           # cid of the wrong type
        second.to_json().encode("utf-8"),
    ]) + b"\n")
    assert [p.cid for p in read_archive(archive)] == \
        [first.cid, second.cid]


def test_archive_oversized_last_line_without_newline(author, tmp_path):
    post = Post.create(author, "Kept", "the giant tail is junk")
    archive = tmp_path / "archive.jsonl"
    archive.write_bytes(post.to_json().encode("utf-8") + b"\n"
                        + b"y" * (MAX_ARCHIVE_LINE_BYTES + 50_000))
    assert [p.cid for p in read_archive(archive)] == [post.cid]


def test_archive_duplicate_key_line_gets_no_second_reading(
        author, tmp_path):
    post = Post.create(author, "One reading", "signed once")
    line = post.to_json()
    doubled = line[:-1] + ', "title": "One reading"}'
    archive = tmp_path / "archive.jsonl"
    archive.write_text(doubled + "\n", encoding="utf-8")
    assert read_archive(archive) == []


def test_archive_repeats_are_returned_once(author, tmp_path):
    post = Post.create(author, "Pasted", "the same post, many times")
    # Identical lines (skipped by hash before parsing) and the same
    # document respelled (skipped by verified CID before verifying).
    respelled = json.dumps(
        dict(reversed(list(post.to_dict().items()))),
        separators=(", ", " : "), ensure_ascii=False)
    archive = tmp_path / "archive.jsonl"
    archive.write_text((post.to_json() + "\n") * 200
                       + (respelled + "\n") * 5, encoding="utf-8")
    assert [p.cid for p in read_archive(archive)] == [post.cid]


def test_forged_line_cannot_squat_on_a_genuine_cid(author, tmp_path):
    post = Post.create(author, "Genuine", "the real words")
    forged = {**post.to_dict(), "signature": "0" * 128}
    archive = tmp_path / "archive.jsonl"
    archive.write_text(json.dumps(forged) + "\n" + post.to_json() + "\n",
                       encoding="utf-8")
    assert [p.cid for p in read_archive(archive)] == [post.cid]


def test_largest_exported_documents_round_trip(author, tmp_path):
    # The line cap must never refuse a legitimate archive this
    # program exports. Worst plain post: a 256 KiB body whose every
    # byte JSON-escapes to six (~1.58 MB on the line). Worst
    # envelope: 1 MiB of ciphertext, base64 (~1.40 MB).
    post = Post.create(author, "Biggest post", "\x01" * (256 * 1024))
    envelope, _key = EncryptedPost.create(
        author, "Biggest envelope", "a" * (1024 * 1024 - 40))
    assert len(post.to_json().encode("utf-8")) \
        <= MAX_ARCHIVE_LINE_BYTES
    assert len(envelope.to_json().encode("utf-8")) \
        <= MAX_ARCHIVE_LINE_BYTES
    archive = tmp_path / "archive.jsonl"
    assert write_archive([post, envelope], archive) == 2
    assert [p.cid for p in read_archive(archive)] == [post.cid]
    assert [e.cid for e in read_archive_envelopes(archive)] == \
        [envelope.cid]


# -- local state files ---------------------------------------------------------

def test_antispam_deep_state_file_resets_instead_of_crashing(tmp_path):
    state = tmp_path / "admission.json"
    state.write_text(DEEP, encoding="utf-8")
    ledger = AdmissionLedger(AdmissionPolicy(), state_path=state,
                             now=1_700_000_000.0)
    assert ledger is not None  # constructed empty, never bricked


def test_desktop_deep_settings_and_origin_are_refused_cleanly(tmp_path):
    from cypherstack.desktop import (
        ORIGIN_FILENAME,
        SETTINGS_FILENAME,
        DesktopApp,
        OriginPortError,
    )

    web = tmp_path / "web"
    web.mkdir()
    (web / "index.html").write_text("<h1>reader</h1>\n")
    data = tmp_path / "app"
    data.mkdir()
    # 200 KB fits the 256 KiB settings cap; depth is the attack.
    (data / SETTINGS_FILENAME).write_text(DEEP, encoding="utf-8")
    app = DesktopApp(data, web_dir=web)
    assert not app.enabled  # corrupt settings: off, preserved
    assert (data / (SETTINGS_FILENAME + ".corrupt")).exists()

    (data / ORIGIN_FILENAME).write_text(DEEP, encoding="utf-8")
    with pytest.raises(OriginPortError):
        app._read_origin()

    # A hostile peer listing through the app's own fetch: a
    # ValueError the per-peer handlers catch, not a dead round.
    class _Response:
        def read(self, _limit):
            return DEEP_OBJECT.encode("utf-8")

    @contextlib.contextmanager
    def fake_open(_url, **_kwargs):
        yield _Response()

    app.node._open = fake_open
    with pytest.raises(ValueError, match="nested too deeply"):
        app._peer_json("https://peer.example/posts")
