"""Tests for optional encrypted posts (v0.4, ROADMAP.md).

An author publishes a signed envelope whose body only key-holders can
read. The title and tags stay plaintext (a teaser); the key is sold
or shared through the author's own channel, never through the
protocol. The envelope mirrors the post's trust model (signed,
content-addressed, verified at the node's door), and the tests below
pin both the guarantees and the honest limits: the signature proves
the author key published the ciphertext, not that the body is worth
paying for; a wrong key or a flipped bit fails decryption outright;
lose the key and the body is unreadable forever.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import base64
import json
import socket
import subprocess
import sys
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import pytest

from cypherstack.encrypted import (
    ALGORITHM,
    CID_PREFIX,
    EncryptedPost,
    decrypt_body,
    encrypt_body,
    generate_key,
    key_to_hex,
    parse_key,
)
from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.publication import (
    render_atom,
    render_encrypted_post_page,
    render_publication_page,
    render_rss,
)

ROOT = Path(__file__).resolve().parent.parent

# A fixed author, key, body, and timestamp, so the TypeScript check
# can rebuild the exact same envelope and compare content IDs,
# signatures, and ciphertext byte for byte.
FIXED_SEED = bytes.fromhex("22" * 32)
FIXED_KEY = bytes.fromhex("33" * 32)
FIXED_TITLE = "The sealed chapter"
FIXED_BODY = "This body is for key-holders only.\n\nCafé, naïve façade — üñïçødé."
FIXED_TAGS = ["sealed", "essay"]
FIXED_CREATED_AT = 1700000000


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def author():
    return Identity.generate()


@pytest.fixture()
def fixed_author():
    return Identity.from_seed(FIXED_SEED)


def _envelope(author, title=FIXED_TITLE, body=FIXED_BODY,
              key=FIXED_KEY, tags=None, created_at=FIXED_CREATED_AT):
    post, used_key = EncryptedPost.create(
        author, title, body, key=key,
        tags=list(FIXED_TAGS) if tags is None else tags,
        created_at=created_at)
    return post, used_key


@pytest.fixture()
def live_node(tmp_path):
    """One live node serving on localhost. Yields the node; stops it."""
    node = VolunteerNode("encrypted", tmp_path / "enc", port=_free_port())
    node.serve()
    yield node
    node.stop()


def _get(node, path):
    """GET a path from the live node; returns (status, body)."""
    with urlopen(f"http://127.0.0.1:{node.port}{path}") as resp:
        return resp.status, resp.read().decode("utf-8")


def _get_status(node, path):
    try:
        with urlopen(f"http://127.0.0.1:{node.port}{path}") as resp:
            return resp.status
    except HTTPError as exc:
        return exc.code


def _post_json(node, path, payload):
    """POST JSON to the live node; returns (status, parsed body)."""
    req = Request(f"http://127.0.0.1:{node.port}{path}",
                  data=json.dumps(payload).encode("utf-8"),
                  headers={"Content-Type": "application/json"},
                  method="POST")
    try:
        with urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# Keys: generation, parsing, sharing form
# ---------------------------------------------------------------------------

def test_generate_key_returns_32_random_bytes():
    key = generate_key()
    assert len(key) == 32
    assert generate_key() != key  # random per call, never reused


def test_parse_key_accepts_hex_and_base64():
    assert parse_key(FIXED_KEY.hex()) == FIXED_KEY
    assert parse_key(base64.b64encode(FIXED_KEY).decode("ascii")) == FIXED_KEY
    assert parse_key(f"  {FIXED_KEY.hex()}  ") == FIXED_KEY  # whitespace tolerated


def test_parse_key_rejects_short_wrong_and_garbled_keys():
    with pytest.raises(ValueError):
        parse_key("ab" * 16)  # 16 bytes, not 32
    with pytest.raises(ValueError):
        parse_key("zz" * 32)  # not hex, not base64
    with pytest.raises(ValueError):
        parse_key("")
    with pytest.raises(ValueError):
        parse_key(base64.b64encode(b"short").decode("ascii"))


def test_key_to_hex_is_the_canonical_sharing_form():
    assert key_to_hex(FIXED_KEY) == "33" * 32
    with pytest.raises(ValueError):
        key_to_hex(b"too short")


# ---------------------------------------------------------------------------
# Encryption primitives: round-trip, authentication, randomness
# ---------------------------------------------------------------------------

def test_encrypt_decrypt_round_trips_non_ascii_body():
    sealed = encrypt_body(FIXED_BODY, FIXED_KEY)
    assert decrypt_body(sealed, FIXED_KEY) == FIXED_BODY


def test_same_body_encrypts_differently_every_time():
    # A random nonce per call: the same plaintext never produces the
    # same ciphertext, so two identical posts are still unlinkable
    # by their envelopes.
    assert encrypt_body("hello", FIXED_KEY) != encrypt_body("hello", FIXED_KEY)


def test_wrong_key_and_flipped_bit_fail_decryption():
    sealed = encrypt_body(FIXED_BODY, FIXED_KEY)
    with pytest.raises(ValueError):
        decrypt_body(sealed, bytes.fromhex("44" * 32))
    raw = bytearray(base64.b64decode(sealed))
    raw[-1] ^= 1  # flip one bit in the ciphertext
    with pytest.raises(ValueError):
        decrypt_body(base64.b64encode(bytes(raw)).decode("ascii"), FIXED_KEY)


def test_encrypt_rejects_empty_body_and_bad_keys():
    with pytest.raises(ValueError):
        encrypt_body("   ", FIXED_KEY)
    with pytest.raises(ValueError):
        encrypt_body("body", b"short")
    with pytest.raises(ValueError):
        decrypt_body("not-base64!!!", FIXED_KEY)


# ---------------------------------------------------------------------------
# Envelope: creation, signing, verification
# ---------------------------------------------------------------------------

def test_envelope_create_signs_and_verifies(fixed_author):
    post, key = _envelope(fixed_author)
    assert key == FIXED_KEY
    assert post.cid.startswith(CID_PREFIX)
    assert post.algorithm == ALGORITHM
    assert post.verify()
    assert post.decrypt(FIXED_KEY) == FIXED_BODY


def test_envelope_create_generates_a_key_when_none_given(author):
    post, key = EncryptedPost.create(author, "Sealed", "secret body")
    assert len(key) == 32
    assert post.verify()
    assert post.decrypt(key) == "secret body"


def test_envelope_is_deterministic_for_fixed_key_and_timestamp(fixed_author):
    first, _ = _envelope(fixed_author)
    second, _ = _envelope(fixed_author)
    # Same key, same body, same timestamp — but a random nonce per
    # call, so the ciphertext (and therefore the CID) differs.
    assert first.ciphertext != second.ciphertext
    assert first.cid != second.cid
    assert first.decrypt(FIXED_KEY) == second.decrypt(FIXED_KEY) == FIXED_BODY


def test_key_never_appears_in_the_envelope(fixed_author):
    post, _ = _envelope(fixed_author)
    raw = post.to_json()
    assert key_to_hex(FIXED_KEY) not in raw
    assert base64.b64encode(FIXED_KEY).decode("ascii") not in raw
    assert FIXED_BODY not in raw  # the plaintext is nowhere in it


def test_envelope_round_trips_through_json(author):
    post, key = _envelope(author)
    rebuilt = EncryptedPost.from_json(post.to_json())
    assert rebuilt.verify()
    assert rebuilt.decrypt(key) == FIXED_BODY
    assert rebuilt.cid == post.cid


def test_envelope_tampering_breaks_verification(author):
    post, _ = _envelope(author)
    data = post.to_dict()
    assert not EncryptedPost.from_dict(
        {**data, "ciphertext": encrypt_body("forged", FIXED_KEY)}).verify()
    assert not EncryptedPost.from_dict(
        {**data, "title": "A different teaser"}).verify()
    assert not EncryptedPost.from_dict(
        {**data, "created_at": 2000}).verify()
    assert not EncryptedPost.from_dict(
        {**data, "signature": "00" * 64}).verify()
    assert not EncryptedPost.from_dict(
        {**data, "algorithm": "rot13"}).verify()
    assert not EncryptedPost.from_dict(
        {**data, "author": "22" * 32}).verify()


def test_envelope_verify_rejects_malformed_envelopes(author):
    post, _ = _envelope(author)
    data = post.to_dict()
    assert not EncryptedPost.from_dict({**data, "ciphertext": "!!!"}).verify()
    oversized = base64.b64encode(b"x" * (1024 * 1024 + 1)).decode("ascii")
    assert not EncryptedPost.from_dict(
        {**data, "ciphertext": oversized}).verify()
    assert not EncryptedPost.from_dict({**data, "cid": "cs1-deadbeef"}).verify()


def test_envelope_create_rejects_bad_input(author):
    with pytest.raises(ValueError):
        EncryptedPost.create(author, "   ", "body")
    with pytest.raises(ValueError):
        EncryptedPost.create(author, "Title", "   ")
    with pytest.raises(ValueError):
        EncryptedPost.create(author, "Title", "body", key=b"short")


# ---------------------------------------------------------------------------
# Node: storage, reload, replication, HTTP API
# ---------------------------------------------------------------------------

def test_node_stores_and_serves_an_envelope(tmp_path, author):
    node = VolunteerNode("enc", tmp_path / "n1", port=_free_port())
    post, key = _envelope(author)
    assert node.publish_encrypted(post)
    assert node.encrypted_count() == 1
    assert node.get_encrypted(post.cid) is not None
    assert node.get_encrypted(post.cid).decrypt(key) == FIXED_BODY
    assert node.encrypted_by_author(author.public_key_hex)[0].cid == post.cid


def test_node_rejects_unverified_envelopes(tmp_path, author):
    node = VolunteerNode("enc", tmp_path / "n1", port=_free_port())
    post, _ = _envelope(author)
    forged = EncryptedPost.from_dict(
        {**post.to_dict(), "ciphertext": encrypt_body("forged", FIXED_KEY)})
    assert not node.publish_encrypted(forged)
    assert node.encrypted_count() == 0


def test_node_reloads_envelopes_after_restart(tmp_path, author):
    data_dir = tmp_path / "n1"
    node = VolunteerNode("enc", data_dir, port=_free_port())
    post, key = _envelope(author)
    assert node.publish_encrypted(post)
    restarted = VolunteerNode("enc", data_dir, port=_free_port())
    served = restarted.get_encrypted(post.cid)
    assert served is not None and served.verify()
    assert served.decrypt(key) == FIXED_BODY


def test_node_push_to_replicates_envelopes(tmp_path, author):
    a = VolunteerNode("a", tmp_path / "a", port=_free_port())
    b = VolunteerNode("b", tmp_path / "b", port=_free_port())
    post, _ = _envelope(author)
    assert a.publish_encrypted(post)
    assert a.push_to(b) >= 1
    assert b.get_encrypted(post.cid) is not None


def test_node_http_publish_and_fetch_envelope(live_node, author):
    post, key = _envelope(author)
    status, body = _post_json(live_node, "/encrypted-post", post.to_dict())
    assert status == 200
    assert body == {"stored": True, "cid": post.cid}
    status, raw = _get(live_node, f"/encrypted/{post.cid}")
    assert status == 200
    served = EncryptedPost.from_json(raw)
    assert served.verify()
    assert served.decrypt(key) == FIXED_BODY
    status, raw = _get(live_node, "/encrypted")
    assert status == 200
    assert json.loads(raw) == {"cids": [post.cid]}


def test_node_http_rejects_bad_envelopes_and_unknown_cids(live_node, author):
    post, _ = _envelope(author)
    forged = {**post.to_dict(), "title": "tampered teaser"}
    status, _ = _post_json(live_node, "/encrypted-post", forged)
    assert status == 400
    status, _ = _post_json(live_node, "/encrypted-post", {"nonsense": True})
    assert status == 400
    assert _get_status(live_node, "/encrypted/cs1-enc-deadbeef") == 404


def test_node_http_gossip_replicates_envelopes(tmp_path, author):
    a = VolunteerNode("a", tmp_path / "a", port=_free_port())
    b = VolunteerNode("b", tmp_path / "b", port=_free_port())
    a.serve()
    b.serve()
    try:
        post, key = _envelope(author)
        assert a.publish_encrypted(post)
        b.add_peer(f"http://127.0.0.1:{a.port}")
        assert b.sync_with_peer(f"http://127.0.0.1:{a.port}") == 0
        served = b.get_encrypted(post.cid)
        assert served is not None and served.verify()
        assert served.decrypt(key) == FIXED_BODY
    finally:
        a.stop()
        b.stop()


def test_node_info_advertises_encrypted_posts(live_node):
    _, raw = _get(live_node, "/info")
    assert json.loads(raw)["encrypted_posts"] is True


# ---------------------------------------------------------------------------
# Publication pages and feeds: locked entries, never the ciphertext
# ---------------------------------------------------------------------------

def test_publication_page_lists_locked_entries_without_ciphertext(author):
    post, _ = _envelope(author)
    page = render_publication_page(
        author.public_key_hex, [], "http://127.0.0.1:8777",
        encrypted=[post])
    assert FIXED_TITLE in page
    assert post.cid in page
    assert "encrypted" in page.lower()
    assert post.ciphertext not in page
    assert FIXED_BODY not in page


def test_encrypted_post_page_is_a_locked_notice_without_ciphertext(author):
    post, _ = _envelope(author)
    page = render_encrypted_post_page(post, "http://127.0.0.1:8777")
    assert FIXED_TITLE in page
    assert post.cid in page
    assert "encrypted" in page.lower()
    assert post.ciphertext not in page
    assert FIXED_BODY not in page


def test_feeds_include_locked_items_without_ciphertext(author):
    post, _ = _envelope(author)
    rss = render_rss(author.public_key_hex, [], "http://127.0.0.1:8777",
                     encrypted=[post])
    assert FIXED_TITLE in rss
    assert post.cid in rss
    assert post.ciphertext not in rss
    assert FIXED_BODY not in rss
    atom = render_atom(author.public_key_hex, [], "http://127.0.0.1:8777",
                       encrypted=[post])
    assert FIXED_TITLE in atom
    assert post.cid in atom
    assert post.ciphertext not in atom
    assert FIXED_BODY not in atom


def test_live_node_serves_locked_page_and_mixed_publication(live_node, author):
    from cypherstack.post import Post
    plain = Post.create(author, "Open essay", "Anyone can read this.")
    assert live_node.publish(plain)
    post, _ = _envelope(author)
    assert live_node.publish_encrypted(post)
    status, page = _get(live_node, f"/author/{author.public_key_hex}")
    assert status == 200
    assert "Open essay" in page and FIXED_TITLE in page
    assert post.ciphertext not in page
    status, page = _get(live_node, f"/page/{post.cid}")
    assert status == 200
    assert FIXED_TITLE in page
    assert post.ciphertext not in page
    assert FIXED_BODY not in page


def test_live_node_publication_404_for_author_with_nothing(live_node, author):
    assert _get_status(live_node, f"/author/{author.public_key_hex}") == 404


def test_encrypted_typescript_check_script():
    """scripts/encrypted_check.py: the TS mirror agrees with Python."""
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "encrypted_check.py")],
        capture_output=True, text=True, cwd=ROOT)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS" in result.stdout
