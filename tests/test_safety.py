"""Tests for CypherStack local content filter and portable CID blocklist exchange."""

import pytest

from cypherstack.identity import Identity
from cypherstack.node import VolunteerNode
from cypherstack.post import Post
from cypherstack.safety import (
    CONTENT_FILTER_FILE,
    ContentFilter,
    SafetyError,
    export_denylist_bundle,
    import_denylist_bundle,
)


def test_content_filter_blocks_tags_and_accent_folded_terms(tmp_path):
    node = VolunteerNode("node", tmp_path / "node", port=0)
    author = Identity.generate()
    node.set_content_filter(ContentFilter(
        blocked_tags=frozenset({"spam-tag"}),
        blocked_terms=frozenset({"casino promo"}),
    ))

    good = Post.create(author, "Essay", "Clean text.", tags=["literature"])
    bad_tag = Post.create(author, "Ad", "Buy now.", tags=["spam-tag"])
    bad_term = Post.create(author, "Casinó Prômo", "Click here.", tags=["news"])

    assert node.publish_status(good) == "new"
    assert node.publish_status(bad_tag) == "refused"
    assert node.publish_status(bad_term) == "refused"
    assert not node.store.has(bad_tag.cid)
    assert not node.store.has(bad_term.cid)

    # Persists across node restart and fails closed on corruption.
    reopened = VolunteerNode("node", tmp_path / "node", port=0)
    assert reopened.publish_status(bad_term) == "refused"

    (tmp_path / "node" / CONTENT_FILTER_FILE).write_text("{corrupt", encoding="utf-8")
    with pytest.raises(SafetyError):
        VolunteerNode("node", tmp_path / "node", port=0)


def test_portable_denylist_bundle_exchange_blocks_illegal_cids(tmp_path):
    src = VolunteerNode("src", tmp_path / "src", port=0)
    dst = VolunteerNode("dst", tmp_path / "dst", port=0)
    author = Identity.generate()

    illegal_post = Post.create(author, "Illegal", "Banned payload.", tags=["x"])
    assert src.publish_status(illegal_post) == "new"
    src.store.deny(illegal_post.cid)
    assert not src.store.has(illegal_post.cid)

    bundle = src.export_denylist_bundle(reason="illegal")
    assert dst.import_denylist_bundle(bundle) == 1
    assert dst.import_denylist_bundle(bundle) == 0

    # Destination node refuses to accept the banned CID.
    assert dst.publish_status(illegal_post) == "refused"
    assert not dst.store.has(illegal_post.cid)

    # Invalid bundles are rejected fail-closed.
    with pytest.raises(SafetyError):
        export_denylist_bundle(["not-a-cid"])
    with pytest.raises(SafetyError):
        import_denylist_bundle(dst.store, {"format": "wrong", "cids": []})
