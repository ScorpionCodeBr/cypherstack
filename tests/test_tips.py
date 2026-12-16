"""Tests for voluntary author tips (v0.4, ROADMAP.md).

An author publishes a signed tip profile — a short list of their own
payment addresses — so readers can tip them directly, with no central
payment processor and no platform cut. The profile mirrors the post's
trust model (signed, content-addressed, verified at the node's door),
and the tests below pin both the guarantees and the honest limits:
syntactic address checks only, no proof the author controls the
payment address, newer-wins replacement, and retraction by a newer
empty profile.

Run with:  .venv/bin/python -m pytest tests/ -v
"""

import json
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import pytest

from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.publication import render_publication_page
from cypherstack.tips import (
    MAX_ADDRESSES,
    TipProfile,
    compute_tid,
    validate_address,
    validate_tip_addresses,
)

ROOT = Path(__file__).resolve().parent.parent

# A fixed author, so the TypeScript check can rebuild the exact same
# profile and compare content IDs and signatures byte for byte.
FIXED_SEED = bytes.fromhex("11" * 32)
FIXED_ADDRESSES = [
    {"network": "bitcoin",
     "address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
     "label": "tips"},
    {"network": "ethereum",
     "address": "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"},
]
FIXED_UPDATED_AT = 1700000000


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


def _profile(author, addresses=None, updated_at=1000):
    return TipProfile.create(
        author,
        addresses if addresses is not None else FIXED_ADDRESSES,
        updated_at=updated_at)


@pytest.fixture()
def live_node(tmp_path):
    """One live node serving on localhost. Yields the node; stops it."""
    node = VolunteerNode("tips", tmp_path / "tips", port=_free_port())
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
# Address validation (syntactic only)
# ---------------------------------------------------------------------------

def test_validate_address_accepts_each_supported_network():
    assert validate_address(
        "bitcoin", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
    assert validate_address(
        "bitcoin", "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297")
    assert validate_address("bitcoin", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    assert validate_address("bitcoin", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")
    assert validate_address(
        "ethereum", "0x742d35Cc6634C0532925a3b844Bc454e4438f44e")
    assert validate_address(
        "ethereum", "0x0000000000000000000000000000000000000000")
    assert validate_address(
        "litecoin", "ltc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
    assert validate_address("litecoin", "LVg2kJoFNg45Nbpy53h7Fe1wKyeXVRhZq")
    assert validate_address(
        "monero",
        "4AdUndXHHZ6cfufTMvPPY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge")


def test_validate_address_rejects_wrong_prefix_charset_and_length():
    # Wrong network prefix.
    assert not validate_address(
        "bitcoin", "ltc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
    assert not validate_address(
        "ethereum", "742d35Cc6634C0532925a3b844Bc454e4438f44e")
    # Base58 excludes 0, O, I, l — the confusable characters.
    assert not validate_address("bitcoin", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfN0")
    assert not validate_address("bitcoin", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfIO")
    # Too short / too long.
    assert not validate_address("bitcoin", "1A1zP1")
    assert not validate_address("bitcoin", "bc1q" + "q" * 100)
    assert not validate_address(
        "ethereum", "0x742d35Cc6634C0532925a3b844Bc454e4438f44")
    assert not validate_address(
        "ethereum", "0x742d35Cc6634C0532925a3b844Bc454e4438f44e00")
    assert not validate_address(
        "ethereum", "0x742d35Cc6634C0532925a3b844Bc454e4438f44g")
    # Monero addresses are 95 (standard) or 106 (integrated) chars.
    assert not validate_address("monero", "4AdUndXHHZ6cfufTMvPPY6JwXNouMBz")
    assert not validate_address(
        "monero",
        "4AdUndXHHZ6cfufTMvPPY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684RgeXX")
    # Bech32 is lowercase only; whitespace is never part of an address.
    assert not validate_address(
        "bitcoin", "BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ")
    assert not validate_address(
        "bitcoin", " bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
    assert not validate_address("bitcoin", "")
    assert not validate_address("dogecoin", "DH5yaieqoZN36fDVciNyRueRG4G6y3oEyaa")
    assert not validate_address("bitcoin", "not an address")


def test_validate_tip_addresses_enforces_caps_and_labels():
    validate_tip_addresses(FIXED_ADDRESSES)
    # Empty is the explicit retraction profile, not an error; over
    # the cap still is. A non-list is an error either way.
    validate_tip_addresses([])
    with pytest.raises(ValueError):
        validate_tip_addresses("bc1q")
    with pytest.raises(ValueError):
        validate_tip_addresses([
            {"network": "bitcoin",
             "address": f"bc1q{'q' * 38}",
             "label": f"n{i}"} for i in range(MAX_ADDRESSES + 1)])
    # At most 2 per network.
    with pytest.raises(ValueError):
        validate_tip_addresses([
            {"network": "bitcoin", "address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"},
            {"network": "bitcoin", "address": "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"},
            {"network": "bitcoin",
             "address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"},
        ])
    # No duplicate address strings, even under another network.
    with pytest.raises(ValueError):
        validate_tip_addresses([
            {"network": "bitcoin", "address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"},
            {"network": "bitcoin", "address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"},
        ])
    # A label is plain text: no links, no 65-char essays.
    with pytest.raises(ValueError):
        validate_tip_addresses([
            {"network": "bitcoin",
             "address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
             "label": "tip me at https://example.invalid"}])
    with pytest.raises(ValueError):
        validate_tip_addresses([
            {"network": "bitcoin",
             "address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
             "label": "x" * 65}])
    # Unknown network, bad address, unknown field.
    with pytest.raises(ValueError):
        validate_tip_addresses([{"network": "dogecoin", "address": "DH5yaieqoZN36fDVciNyRueRG4G6y3oEyaa"}])
    with pytest.raises(ValueError):
        validate_tip_addresses([{"network": "bitcoin", "address": "nope"}])
    with pytest.raises(ValueError):
        validate_tip_addresses([
            {"network": "bitcoin",
             "address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
             "memo": "extra"}])


# ---------------------------------------------------------------------------
# Profile creation and verification
# ---------------------------------------------------------------------------

def test_profile_create_signs_and_verifies(fixed_author):
    profile = TipProfile.create(fixed_author, FIXED_ADDRESSES,
                                updated_at=FIXED_UPDATED_AT)
    assert profile.tid.startswith("cs1-tip-")
    assert len(profile.tid) == len("cs1-tip-") + 64
    assert profile.verify()
    assert profile.pseudonym == fixed_author.pseudonym


def test_profile_is_deterministic_for_a_fixed_seed(fixed_author):
    first = TipProfile.create(fixed_author, FIXED_ADDRESSES,
                              updated_at=FIXED_UPDATED_AT)
    second = TipProfile.create(fixed_author, FIXED_ADDRESSES,
                               updated_at=FIXED_UPDATED_AT)
    assert first.tid == second.tid
    assert first.signature == second.signature
    # The same unsigned payload hashes to the same content ID.
    assert compute_tid(first._unsigned_payload()) == first.tid


def test_profile_round_trips_through_json(author):
    profile = _profile(author)
    rebuilt = TipProfile.from_json(profile.to_json())
    assert rebuilt.verify()
    assert rebuilt.to_dict() == profile.to_dict()


def test_profile_create_strips_whitespace_and_drops_empty_label(author):
    profile = TipProfile.create(author, [
        {"network": "bitcoin",
         "address": "  bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq  ",
         "label": "  "},
    ], updated_at=1000)
    assert profile.addresses[0].address == \
        "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
    assert profile.addresses[0].label is None
    assert "label" not in profile.to_dict()["addresses"][0]
    assert profile.verify()


def test_profile_tampering_breaks_verification(author):
    profile = _profile(author)
    tampered_address = TipProfile.from_dict({
        **profile.to_dict(),
        "addresses": [{"network": "bitcoin",
                       "address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"}],
    })
    assert not tampered_address.verify()
    tampered_time = TipProfile.from_dict({
        **profile.to_dict(), "updated_at": 2000})
    assert not tampered_time.verify()
    tampered_sig = TipProfile.from_dict({
        **profile.to_dict(), "signature": "00" * 64})
    assert not tampered_sig.verify()
    wrong_author = TipProfile.from_dict({
        **profile.to_dict(),
        "author": Identity.generate().public_key_hex})
    assert not wrong_author.verify()
    # A profile rebuilt from the network is verified verbatim:
    # whitespace smuggled into an address fails, it is not cleaned.
    tampered_space = TipProfile.from_dict({
        **profile.to_dict(),
        "addresses": [{"network": "bitcoin",
                       "address": " bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
                       "label": "tips"},
                      {"network": "ethereum",
                       "address": "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"}],
    })
    assert not tampered_space.verify()


def test_profile_create_rejects_bad_input(author):
    with pytest.raises(ValueError):
        TipProfile.create(author, [{"network": "bitcoin",
                                    "address": "not-an-address"}])
    with pytest.raises(ValueError):
        TipProfile.create(author, FIXED_ADDRESSES, updated_at=-1)


def test_profile_verify_rejects_malformed_profiles(author):
    profile = _profile(author)
    no_tid = TipProfile.from_dict({**profile.to_dict(), "tid": ""})
    assert not no_tid.verify()
    no_sig = TipProfile.from_dict({**profile.to_dict(), "signature": ""})
    assert not no_sig.verify()
    bad_author = TipProfile.from_dict({**profile.to_dict(), "author": "zz"})
    assert not bad_author.verify()
    # Stripping the addresses off a signed non-empty profile is
    # tampering, not a retraction: the TID no longer matches.
    stripped = TipProfile.from_dict({**profile.to_dict(), "addresses": []})
    assert not stripped.verify()


def test_empty_profile_is_a_signed_retraction(author):
    retraction = TipProfile.create(author, [], updated_at=2000)
    assert retraction.is_retraction
    assert retraction.addresses == []
    assert retraction.verify()
    rebuilt = TipProfile.from_json(retraction.to_json())
    assert rebuilt.verify() and rebuilt.is_retraction
    assert not _profile(author).is_retraction


# ---------------------------------------------------------------------------
# Node storage: newer wins, stale never replaces, restart reloads
# ---------------------------------------------------------------------------

def test_node_stores_and_serves_a_profile(tmp_path, author):
    node = VolunteerNode("tips", tmp_path / "n1", port=_free_port())
    profile = _profile(author, updated_at=1000)
    assert node.publish_tips(profile)
    assert node.get_tips(author.public_key_hex) is profile
    assert node.tip_authors() == [author.public_key_hex]
    # Publishing the same profile again is a no-op (equal timestamp).
    assert not node.publish_tips(profile)


def test_node_newer_profile_replaces_older(tmp_path, author):
    node = VolunteerNode("tips", tmp_path / "n1", port=_free_port())
    old = _profile(author, updated_at=1000)
    new = TipProfile.create(author, [
        {"network": "monero",
         "address": "4AdUndXHHZ6cfufTMvPPY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge"},
    ], updated_at=2000)
    assert node.publish_tips(old)
    assert node.publish_tips(new)
    stored = node.get_tips(author.public_key_hex)
    assert stored.tid == new.tid
    assert stored.addresses[0].network == "monero"
    # The old profile replayed later must not overwrite the newer one.
    assert not node.publish_tips(old)
    assert node.get_tips(author.public_key_hex).tid == new.tid


def test_node_newer_empty_profile_retracts_and_old_cannot_resurrect(
        tmp_path, author):
    data_dir = tmp_path / "n1"
    node = VolunteerNode("tips", data_dir, port=_free_port())
    old = _profile(author, updated_at=1000)
    assert node.publish_tips(old)
    retraction = TipProfile.create(author, [], updated_at=2000)
    assert node.publish_tips(retraction)
    stored = node.get_tips(author.public_key_hex)
    assert stored.tid == retraction.tid and stored.is_retraction
    # Replaying the pre-retraction profile must not bring the
    # addresses back, and neither must a restart.
    assert not node.publish_tips(old)
    restarted = VolunteerNode("tips", data_dir, port=_free_port())
    loaded = restarted.get_tips(author.public_key_hex)
    assert loaded is not None and loaded.verify()
    assert loaded.tid == retraction.tid and loaded.addresses == []
    assert not restarted.publish_tips(old)
    # A still-newer non-empty profile publishes addresses again:
    # retraction is a statement, not a permanent ban.
    assert restarted.publish_tips(_profile(author, updated_at=3000))
    assert restarted.get_tips(author.public_key_hex).addresses


def test_node_rejects_unverified_profiles(tmp_path, author):
    node = VolunteerNode("tips", tmp_path / "n1", port=_free_port())
    profile = _profile(author)
    forged = TipProfile.from_dict({
        **profile.to_dict(),
        "addresses": [{"network": "bitcoin",
                       "address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"}],
    })
    assert not forged.verify()
    assert not node.publish_tips(forged)
    assert node.get_tips(author.public_key_hex) is None
    assert node.tip_authors() == []


def test_node_reloads_profiles_after_restart(tmp_path, author):
    data_dir = tmp_path / "n1"
    node = VolunteerNode("tips", data_dir, port=_free_port())
    profile = _profile(author, updated_at=1000)
    assert node.publish_tips(profile)
    assert (data_dir / "tips" / f"{author.public_key_hex}.json").exists()
    restarted = VolunteerNode("tips", data_dir, port=_free_port())
    loaded = restarted.get_tips(author.public_key_hex)
    assert loaded is not None and loaded.verify()
    assert loaded.tid == profile.tid


def test_node_push_to_replicates_tips(tmp_path, author):
    a = VolunteerNode("a", tmp_path / "a", port=_free_port())
    b = VolunteerNode("b", tmp_path / "b", port=_free_port())
    a.publish_tips(_profile(author, updated_at=1000))
    assert a.push_to(b) == 0  # no posts moved; tips are not counted here
    stored = b.get_tips(author.public_key_hex)
    assert stored is not None and stored.verify()


# ---------------------------------------------------------------------------
# Live node HTTP endpoints
# ---------------------------------------------------------------------------

def test_node_http_publish_and_fetch_tips(live_node, author):
    profile = _profile(author, updated_at=1000)
    status, body = _post_json(live_node, "/tips", profile.to_dict())
    assert status == 200 and body["stored"] is True
    assert body["tid"] == profile.tid
    status, body = _get(live_node, f"/author/{author.public_key_hex}/tips")
    assert status == 200
    fetched = TipProfile.from_json(body)
    assert fetched.verify() and fetched.tid == profile.tid
    status, body = _get(live_node, "/tips")
    assert status == 200
    # "authors" (what HTTP gossip syncs from) plus the public
    # per-profile summaries (never an address, label, or signature).
    assert json.loads(body) == {
        "authors": [author.public_key_hex],
        "profiles": [{"author": author.public_key_hex,
                      "updated_at": 1000, "tid": profile.tid}]}


def test_node_http_rejects_bad_profiles_and_unknown_authors(live_node, author):
    profile = _profile(author)
    forged = TipProfile.from_dict({
        **profile.to_dict(),
        "addresses": [{"network": "bitcoin",
                       "address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"}],
    })
    status, _ = _post_json(live_node, "/tips", forged.to_dict())
    assert status == 400
    status, _ = _post_json(live_node, "/tips", {"nonsense": True})
    assert status == 400
    assert _get_status(live_node, f"/author/{author.public_key_hex}/tips") == 404
    assert _get_status(live_node, "/author/not-a-key/tips") == 404
    assert _get_status(live_node, f"/author/{'00' * 32}/tips") == 404
    status, body = _get(live_node, "/tips")
    assert json.loads(body) == {"authors": [], "profiles": []}


def test_node_http_gossip_replicates_tips(tmp_path, author):
    a = VolunteerNode("a", tmp_path / "a", port=_free_port())
    b = VolunteerNode("b", tmp_path / "b", port=_free_port())
    a.serve()
    b.serve()
    try:
        a.publish_tips(_profile(author, updated_at=1000))
        b.add_peer(a.base_url)
        assert b.sync_with_peer(a.base_url) == 0  # no posts; tips sync anyway
        stored = b.get_tips(author.public_key_hex)
        assert stored is not None and stored.verify()
    finally:
        a.stop()
        b.stop()


def test_node_info_advertises_tips(live_node):
    status, body = _get(live_node, "/info")
    assert status == 200
    assert json.loads(body)["tips"] is True


# ---------------------------------------------------------------------------
# Publication page
# ---------------------------------------------------------------------------

def test_publication_page_shows_tips_when_present(author):
    post = Post.create(author, "Hello", "World.", created_at=1000)
    profile = _profile(author, updated_at=1000)
    page = render_publication_page(author.public_key_hex, [post],
                                   "http://127.0.0.1:8777", tips=profile)
    assert "Support this author" in page
    assert "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq" in page
    assert "0x742d35Cc6634C0532925a3b844Bc454e4438f44e" in page
    assert "tips" in page  # the label
    assert "cannot be reversed" in page
    assert "<script" not in page.lower()


def test_publication_page_hides_tips_when_absent_or_unverified(author):
    post = Post.create(author, "Hello", "World.", created_at=1000)
    page = render_publication_page(author.public_key_hex, [post],
                                   "http://127.0.0.1:8777")
    assert "Support this author" not in page
    forged = TipProfile.from_dict({
        **_profile(author).to_dict(),
        "addresses": [{"network": "bitcoin",
                       "address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"}],
    })
    page = render_publication_page(author.public_key_hex, [post],
                                   "http://127.0.0.1:8777", tips=forged)
    assert "Support this author" not in page
    assert "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa" not in page


def test_publication_page_shows_retraction_not_old_addresses(author):
    post = Post.create(author, "Hello", "World.", created_at=1000)
    retraction = TipProfile.create(author, [], updated_at=2000)
    page = render_publication_page(author.public_key_hex, [post],
                                   "http://127.0.0.1:8777",
                                   tips=retraction)
    assert "Tip addresses retracted" in page
    assert "Do not send" in page
    assert "Support this author" not in page
    assert "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq" not in page


def test_publication_page_escapes_tip_labels(author):
    post = Post.create(author, "Hello", "World.", created_at=1000)
    profile = TipProfile.create(author, [
        {"network": "bitcoin",
         "address": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
         "label": "<b>not bold</b> & co"},
    ], updated_at=1000)
    page = render_publication_page(author.public_key_hex, [post],
                                   "http://127.0.0.1:8777", tips=profile)
    assert "<b>not bold</b>" not in page
    assert "&lt;b&gt;not bold&lt;/b&gt;" in page


def test_live_node_publication_page_includes_tips(live_node, author):
    live_node.publish(Post.create(author, "Hello", "World.",
                                  created_at=1000))
    live_node.publish_tips(_profile(author, updated_at=1000))
    status, body = _get(live_node, f"/author/{author.public_key_hex}")
    assert status == 200
    assert "Support this author" in body
    assert "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq" in body


# ---------------------------------------------------------------------------
# TypeScript mirror check
# ---------------------------------------------------------------------------

def test_tips_typescript_check_script():
    """End-to-end check of frontend/src/lib/tips.ts against Python.

    The check compiles the real module with the project's own ``tsc``
    and runs it in Node: same content IDs and signatures as Python for
    a fixed identity, same validation verdicts, tampered profiles
    rejected. Skipped where node or the frontend toolchain is
    unavailable.
    """
    if shutil.which("node") is None:
        pytest.skip("node is not on PATH")
    if not (ROOT / "frontend" / "node_modules" / ".bin" / "tsc").exists():
        pytest.skip("frontend dependencies not installed (run `npm ci` in frontend/)")
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "tips_check.py")],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS: tips verified" in result.stdout
    assert "[ok] content ID and signature match Python" in result.stdout
    assert "[ok] tampered profile rejected" in result.stdout
    assert "[ok] validation agrees with Python" in result.stdout
    assert "[ok] empty retraction profile matches Python" in result.stdout
