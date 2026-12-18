"""Regressions: lone surrogates must be refused, never crash verify().

``json.loads`` accepts ``"\\ud800"`` — an unpaired surrogate, not a
Unicode character and not encodable as UTF-8. Before the fix such
text reached the body size check / canonical hashing inside
``Post.verify()``, ``EncryptedPost.verify()`` and
``TipProfile.verify()`` and raised UnicodeEncodeError instead of
returning False, *before* any signature check: one unauthenticated
poison document could abort a whole sync/gossip loop whose callers
trust verify() not to raise.

Pinned here: the wire parser (``loads_strict_json``) refuses a
surrogate anywhere with a clean ValueError; documents built some
other way (``from_dict``, direct construction) get False from
verify(), never an exception; author-side creation refuses cleanly;
and real non-ASCII text (accents, emoji, a proper surrogate *pair*
on the wire) still works.
"""

import copy
import json

import pytest

from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.post import Post, is_utf8_text, loads_strict_json
from cypherstack.tips import TipProfile

HIGH = "\ud800"   # lone high surrogate
LOW = "\udfff"    # lone low surrogate
AUTHOR = Identity.from_seed(b"\x01" * 32)
ETH = "0x" + "1" * 40


def assert_clean_refusal(call):
    """ValueError, and specifically not UnicodeEncodeError (its subclass)."""
    with pytest.raises(ValueError) as caught:
        call()
    assert not isinstance(caught.value, UnicodeEncodeError)


def wire(data: dict) -> str:
    """JSON exactly as a hostile peer serves it: \\ud800 escaped."""
    return json.dumps(data)


def post_dict() -> dict:
    return Post.create(AUTHOR, "Title", "Body text", tags=["ok"]).to_dict()


def encrypted_dict() -> dict:
    envelope, _key = EncryptedPost.create(
        AUTHOR, "Title", "Secret body", tags=["ok"])
    return envelope.to_dict()


def tip_dict() -> dict:
    return TipProfile.create(AUTHOR, [
        {"network": "ethereum", "address": ETH, "label": "tips"},
    ]).to_dict()


# -- the shared helper and the wire parser ----------------------------------

def test_is_utf8_text():
    assert is_utf8_text("Ação 😀")
    assert not is_utf8_text(f"x{HIGH}y")
    assert not is_utf8_text(f"x{LOW}y")
    assert not is_utf8_text(None)
    assert not is_utf8_text(b"bytes")


@pytest.mark.parametrize("raw", [
    '"x\\ud800y"',                       # top-level string
    '{"a": ["ok", {"b": "x\\udfff"}]}',  # nested value
    '{"x\\ud800": 1}',                   # object key
])
def test_loads_strict_json_refuses_surrogates_anywhere(raw):
    assert_clean_refusal(lambda: loads_strict_json(raw))


def test_loads_strict_json_keeps_real_text():
    # A proper surrogate pair is one emoji, not malformed text.
    assert loads_strict_json('"\\ud83d\\ude00"') == "😀"
    assert loads_strict_json('{"t": "Ação"}') == {"t": "Ação"}


# -- posts --------------------------------------------------------------------

@pytest.mark.parametrize("field,value", [
    ("body", f"x{HIGH}y"),
    ("title", f"T{HIGH}"),
    ("tags", [f"ok{LOW}"]),
])
def test_post_from_dict_surrogate_verify_is_false(field, value):
    data = post_dict()
    data[field] = value
    assert Post.from_dict(data).verify() is False


@pytest.mark.parametrize("field,value", [
    ("body", f"x{HIGH}y"),
    ("title", f"T{HIGH}"),
    ("tags", [f"ok{LOW}"]),
])
def test_post_from_json_surrogate_refused_cleanly(field, value):
    data = post_dict()
    data[field] = value
    assert_clean_refusal(lambda: Post.from_json(wire(data)))


def test_post_direct_construction_surrogate_verify_is_false():
    data = post_dict()
    post = Post.from_dict(data)
    post.body = f"poison {HIGH}"
    assert post.verify() is False


def test_unauthenticated_poison_post_never_reaches_hashing():
    # No valid CID/signature needed for the old crash: verify()
    # encoded the body first. Now the parser refuses it outright.
    data = post_dict()
    data.update(body=f"x{HIGH}y", cid="cs1-" + "c" * 64,
                signature="b" * 128, author="a" * 64)
    assert_clean_refusal(lambda: Post.from_json(wire(data)))
    assert Post.from_dict(data).verify() is False


def test_post_create_refuses_surrogates_cleanly():
    assert_clean_refusal(lambda: Post.create(AUTHOR, f"T{HIGH}", "Body"))
    assert_clean_refusal(lambda: Post.create(AUTHOR, "T", f"B{HIGH}"))
    assert_clean_refusal(
        lambda: Post.create(AUTHOR, "T", "Body", tags=[f"t{LOW}"]))


def test_valid_non_ascii_post_still_verifies():
    post = Post.create(AUTHOR, "Ação e reação 😀", "Corpo — çãé 😀",
                       tags=["português"])
    assert post.verify() is True
    assert Post.from_json(post.to_json()).verify() is True


# -- encrypted envelopes --------------------------------------------------------

@pytest.mark.parametrize("field,value", [
    ("title", f"T{HIGH}"),
    ("tags", [f"ok{LOW}"]),
    ("ciphertext", f"AAAA{HIGH}"),
])
def test_encrypted_from_dict_surrogate_verify_is_false(field, value):
    data = encrypted_dict()
    data[field] = value
    assert EncryptedPost.from_dict(data).verify() is False


@pytest.mark.parametrize("field,value", [
    ("title", f"T{HIGH}"),
    ("tags", [f"ok{LOW}"]),
])
def test_encrypted_from_json_surrogate_refused_cleanly(field, value):
    data = encrypted_dict()
    data[field] = value
    assert_clean_refusal(lambda: EncryptedPost.from_json(wire(data)))


def test_encrypted_create_refuses_surrogates_cleanly():
    assert_clean_refusal(
        lambda: EncryptedPost.create(AUTHOR, f"T{HIGH}", "Body"))
    assert_clean_refusal(
        lambda: EncryptedPost.create(AUTHOR, "T", f"B{LOW}"))
    assert_clean_refusal(lambda: EncryptedPost.create(
        AUTHOR, "T", "Body", tags=[f"t{HIGH}"]))


def test_valid_encrypted_post_still_verifies():
    envelope, key = EncryptedPost.create(AUTHOR, "Título 😀", "Segredo ç")
    assert envelope.verify() is True
    assert envelope.decrypt(key) == "Segredo ç"


# -- tip profiles -----------------------------------------------------------------

@pytest.mark.parametrize("field,value", [
    ("label", f"x{HIGH}"),
    ("address", f"0x{'1' * 39}{HIGH}"),
    ("network", f"ethereum{HIGH}"),
])
def test_tip_from_dict_surrogate_verify_is_false(field, value):
    data = copy.deepcopy(tip_dict())
    data["addresses"][0][field] = value
    assert TipProfile.from_dict(data).verify() is False


def test_tip_from_json_surrogate_label_refused_cleanly():
    data = copy.deepcopy(tip_dict())
    data["addresses"][0]["label"] = f"x{HIGH}"
    assert_clean_refusal(lambda: TipProfile.from_json(wire(data)))


def test_tip_create_refuses_surrogate_label_cleanly():
    assert_clean_refusal(lambda: TipProfile.create(AUTHOR, [
        {"network": "ethereum", "address": ETH, "label": f"x{LOW}"},
    ]))


def test_valid_tip_profile_still_verifies():
    profile = TipProfile.create(AUTHOR, [
        {"network": "ethereum", "address": ETH, "label": "gorjeta 😀"},
    ])
    assert profile.verify() is True
    assert TipProfile.from_json(profile.to_json()).verify() is True
