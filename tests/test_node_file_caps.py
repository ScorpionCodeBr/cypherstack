"""Startup file-load caps for the node's own directories.

Speed round 2026-12-18 residual: the post store learned to refuse
an oversized post file by a bounded read, but the node's four
sibling loaders (tip profiles, revocation statements, retract
tombstones, encrypted envelopes) still used ``read_text`` with no
bound — one planted or hostile-backup file, say 500 MB of JSON
whitespace around a valid profile, was read and parsed whole at
startup. Each directory holds exactly one bare signed document per
file (the same ``to_json()`` the wire carries, no wrapper or
growing collection), so each file now gets its document's wire
bound, provably above anything this program writes (the derivation
sits with ``MAX_*_JSON_BYTES`` in node.py). Existing semantics are
preserved exactly: a damaged file is skipped, never trusted and
never a bricked startup — none of these four loaders was
fail-closed, and the filename-based unlink of a refused envelope
still runs before any read. The desktop origin file and the
anti-spam state file get the same bounded-read treatment (the
latter already had a cap, but measured it after reading whole).

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json

import pytest

from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.node import (
    MAX_ENVELOPE_JSON_BYTES,
    MAX_RETRACT_JSON_BYTES,
    MAX_REVOCATION_JSON_BYTES,
    MAX_TIPS_JSON_BYTES,
    VolunteerNode,
    _read_file_limited,
)
from cypherstack.retract import create_retract_statement
from cypherstack.revocation import create_commit_statement
from cypherstack.tips import TipProfile

NOW = 1_700_000_000
AUTHOR = Identity.from_seed(b"\x01" * 32)
OTHER = Identity.from_seed(b"\x02" * 32)
SUCCESSOR = Identity.from_seed(b"\x03" * 32)
ADDRESSES = [{"network": "bitcoin",
              "address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
              "label": "tips"}]
DIRS = ("tips", "revocations", "retracts", "encrypted")


def _documents(author, cid_hex):
    """One valid document of each kind, keyed by its directory."""
    envelope, _key = EncryptedPost.create(
        author, "Sealed", "body", created_at=NOW)
    return {
        "tips": TipProfile.create(author, ADDRESSES, updated_at=NOW),
        "revocations": create_commit_statement(
            author, SUCCESSOR, seq=1, created_at=NOW),
        "retracts": create_retract_statement(
            author, "cs1-" + cid_hex * 64, created_at=NOW),
        "encrypted": envelope,
    }


CAPS = {
    "tips": MAX_TIPS_JSON_BYTES,
    "revocations": MAX_REVOCATION_JSON_BYTES,
    "retracts": MAX_RETRACT_JSON_BYTES,
    "encrypted": MAX_ENVELOPE_JSON_BYTES,
}


def _place(data_dir, directory, name, text):
    folder = data_dir / directory
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(text, encoding="utf-8")


def _padded_to(text, size):
    """The same valid JSON, whitespace-padded to exactly ``size``."""
    raw = text.encode("utf-8")
    assert len(raw) <= size
    return text + " " * (size - len(raw))


def _assert_held(node, docs, author, held=True):
    assert (node.get_tips(author.public_key_hex) is not None) is held
    assert (author.public_key_hex in node.revocation_authors()) is held
    assert (node.get_retract(docs["retracts"].cid) is not None) is held
    assert (node.get_encrypted(docs["encrypted"].cid)
            is not None) is held


def test_read_file_limited_boundary(tmp_path):
    path = tmp_path / "doc.json"
    path.write_text("x" * 100)
    assert _read_file_limited(path, 100) == "x" * 100
    with pytest.raises(ValueError, match="exceeds 99 bytes"):
        _read_file_limited(path, 99)
    # A huge sparse file is refused by the same bound, never held.
    with path.open("wb") as fh:
        fh.truncate(64 * 1024 * 1024)
    with pytest.raises(ValueError, match="exceeds"):
        _read_file_limited(path, 100)
    # Undecodable bytes are a ValueError; a missing file an OSError.
    path.write_bytes(b"\xff\xfe")
    with pytest.raises(ValueError):
        _read_file_limited(path, 100)
    with pytest.raises(OSError):
        _read_file_limited(tmp_path / "gone.json", 100)


def test_oversized_but_valid_files_skipped_honest_siblings_load(tmp_path):
    honest = _documents(AUTHOR, "a")
    padded = _documents(OTHER, "b")
    for directory in DIRS:
        _place(tmp_path, directory, "honest.json",
               honest[directory].to_json())
        # Valid JSON and a valid signature — only the size is wrong,
        # one byte past what the wire (and now the disk) allows.
        _place(tmp_path, directory, "padded.json",
               _padded_to(padded[directory].to_json(),
                          CAPS[directory] + 1))
    node = VolunteerNode("caps", tmp_path)
    _assert_held(node, honest, AUTHOR, held=True)
    _assert_held(node, padded, OTHER, held=False)
    # Skipped, not unlinked: never parsed, so nothing here can know
    # what an oversized file claims to be (the damaged-file rule).
    for directory in DIRS:
        assert (tmp_path / directory / "padded.json").exists()


def test_file_exactly_at_the_cap_still_loads(tmp_path):
    profile = _documents(AUTHOR, "a")["tips"]
    _place(tmp_path, "tips", "exact.json",
           _padded_to(profile.to_json(), MAX_TIPS_JSON_BYTES))
    node = VolunteerNode("caps", tmp_path)
    assert node.get_tips(AUTHOR.public_key_hex) is not None


def test_hostile_files_do_not_brick_startup(tmp_path):
    honest = _documents(AUTHOR, "a")
    for directory in DIRS:
        _place(tmp_path, directory, "honest.json",
               honest[directory].to_json())
        # Deep nesting that fits the byte cap (depth is the attack),
        # undecodable bytes, and a directory wearing a .json name
        # (an OSError at read, which used to escape these loaders).
        depth = CAPS[directory] // 4
        _place(tmp_path, directory, "deep.json",
               "[" * depth + "]" * depth)
        (tmp_path / directory / "bytes.json").write_bytes(b"\xff" * 64)
        (tmp_path / directory / "folder.json").mkdir()
    node = VolunteerNode("caps", tmp_path)  # starts, never bricked
    _assert_held(node, honest, AUTHOR, held=True)


def test_honest_round_trip_through_publish_and_restart(tmp_path):
    docs = _documents(AUTHOR, "a")
    node = VolunteerNode("caps", tmp_path)
    assert node.publish_tips(docs["tips"])
    assert node.publish_revocation(docs["revocations"])
    assert node.publish_retract(docs["retracts"])
    assert node.publish_encrypted(docs["encrypted"])
    # Everything the program itself wrote sits far under its cap.
    for directory in DIRS:
        for file in (tmp_path / directory).glob("*.json"):
            assert file.stat().st_size <= CAPS[directory]
    _assert_held(VolunteerNode("caps", tmp_path), docs, AUTHOR)


def test_largest_possible_envelope_loads(tmp_path):
    # 1 MiB of ciphertext (the cap), a 300-character title and
    # 20 x 64-character tags, every character JSON-escaping to six
    # bytes: the biggest envelope verification can ever accept.
    envelope, _key = EncryptedPost.create(
        AUTHOR, "\x01" * 300, "a" * (1024 * 1024 - 40),
        tags=["\x01" * 63 + chr(i + 1) for i in range(20)],
        created_at=NOW)
    text = envelope.to_json()
    assert len(text.encode("utf-8")) <= MAX_ENVELOPE_JSON_BYTES
    _place(tmp_path, "encrypted", f"{envelope.cid}.json", text)
    node = VolunteerNode("caps", tmp_path)
    assert node.get_encrypted(envelope.cid) is not None


def test_refused_envelope_unlinked_by_filename_before_any_read(tmp_path):
    # The pre-existing rule survives the cap: a refused CID's file
    # is unlinked on its filename alone, however hostile (here:
    # oversized) its contents.
    envelope = _documents(AUTHOR, "a")["encrypted"]
    node = VolunteerNode("caps", tmp_path)
    assert node.publish_encrypted(envelope)
    node.store.deny(envelope.cid)
    _place(tmp_path, "encrypted", f"{envelope.cid}.json",
           _padded_to(envelope.to_json(), MAX_ENVELOPE_JSON_BYTES + 1))
    restarted = VolunteerNode("caps", tmp_path)
    assert restarted.get_encrypted(envelope.cid) is None
    assert not (tmp_path / "encrypted"
                / f"{envelope.cid}.json").exists()


# -- the two sibling bounded reads --------------------------------------------


def test_antispam_oversized_state_resets_unread(tmp_path):
    from cypherstack.antispam import (
        ADMISSION_STATE_FORMAT,
        AdmissionLedger,
        AdmissionPolicy,
    )

    key = AUTHOR.public_key_hex
    state = tmp_path / "admission.json"
    text = json.dumps({
        "format": ADMISSION_STATE_FORMAT,
        "events": {key: [float(NOW)]},
        "new_author_events": [],
        "known": {key: float(NOW)},
    })
    state.write_text(text)
    ledger = AdmissionLedger(AdmissionPolicy(), state_path=state,
                             now=float(NOW + 60))
    assert ledger.is_known(key, now=float(NOW + 60))  # honest: loaded
    # The same valid state padded past the 16 MiB cap: corrupt by
    # size, so the ledger starts empty instead of bricking — and the
    # cap is now checked while reading, not after holding it whole.
    state.write_text(_padded_to(text, 16 * 1024 * 1024 + 1))
    ledger = AdmissionLedger(AdmissionPolicy(), state_path=state,
                             now=float(NOW + 60))
    assert not ledger.is_known(key, now=float(NOW + 60))


def test_desktop_origin_oversized_is_damaged_not_a_fresh_draw(tmp_path):
    from cypherstack.desktop import (
        MAX_ORIGIN_BYTES,
        ORIGIN_FILENAME,
        DesktopApp,
        OriginPortError,
    )

    web = tmp_path / "web"
    web.mkdir()
    (web / "index.html").write_text("<h1>reader</h1>\n")
    data = tmp_path / "app"
    data.mkdir()
    app = DesktopApp(data, web_dir=web)
    text = json.dumps({"format": "cypherstack-origin/1", "port": 23456,
                       "instance": "ab" * 16})
    (data / ORIGIN_FILENAME).write_text(text)
    assert app._read_origin() == (23456, "ab" * 16)  # honest: loads
    # Valid JSON padded past the cap is damaged — the fail-closed
    # refusal in words, never a silently redrawn address.
    (data / ORIGIN_FILENAME).write_text(
        _padded_to(text, MAX_ORIGIN_BYTES + 1))
    with pytest.raises(OriginPortError):
        app._read_origin()
