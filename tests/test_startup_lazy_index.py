"""Startup must not index an archive nothing searches (2026-12-18).

Measured on synthetic accented essay-length archives (median file
about 4.4 KB): building the search index at load — folding and
tokenizing every held body — was roughly two thirds of store-load
CPU at 210, 1,000, and 5,000 posts, ahead of signature verification
and parsing combined, and neither the node nor the desktop app ever
searches through the store (no search route; the reader searches
its own fetched copies). The index is derived state, so the store
now builds it on the first ``search()`` and keeps it current from
then on.

What must not move, and what these tests pin: verification is not
deferred — a tampered, forged, corrupt, or denied file on disk is
refused at load exactly as before, and never becomes searchable;
search results are identical to an index built eagerly over the
posts held at that moment, across puts and removals both before and
after the first search. Semantics, not wall-clock
numbers a loaded machine cannot keep.
"""

import json
import cypherstack.store as store_module
from cypherstack.identity import Identity
from cypherstack.post import Post
from cypherstack.search import SearchIndex
from cypherstack.store import ContentStore

QUERIES = [
    "memoria", "memória", "liberdade rede", "memo*", '"memória e liberdade"',
    "café", "inexistente", "", "publicacao", "rede",
]


def _corpus(store, count=12):
    authors = [Identity.generate() for _ in range(3)]
    posts = []
    for i in range(count):
        post = Post.create(
            authors[i % 3],
            f"Publicação número {i}: memória e liberdade",
            ("Memória e liberdade na rede. " * (i % 4 + 1)
             + f"Café da manhã, atenção ao texto {i}. "
             + "A comunidade guarda o arquivo. " * 3),
            tags=["memória", "rede", f"tema{i % 5}"],
            created_at=1_700_000_000 + i * 3600)
        assert store.put(post, now=1_700_100_000 + i)
        posts.append(post)
    return posts


def _assert_same_as_eager(store):
    """Every query answers exactly as an index built eagerly over
    the posts held right now — the oracle the lazy build replaces."""
    oracle = SearchIndex(store.all())
    seen = store.first_seen_map()
    for query in QUERIES:
        for limit in (None, 3):
            assert [p.cid for p in store.search(query, limit)] == [
                p.cid for p in oracle.search(query, limit,
                                             first_seen=seen)], query


def test_startup_put_and_remove_never_build_the_index(
        tmp_path, monkeypatch):
    store = ContentStore(tmp_path)
    posts = _corpus(store)

    def forbidden(*args, **kwargs):
        raise AssertionError("index built before the first search")

    monkeypatch.setattr(store_module, "SearchIndex", forbidden)
    reopened = ContentStore(tmp_path)          # load: verify, not index
    assert reopened.cids() == {p.cid for p in posts}
    extra = Post.create(Identity.generate(), "Novo texto",
                        "Memória nova na rede.",
                        created_at=1_700_200_000)
    assert reopened.put(extra, now=1_700_200_100)
    assert reopened.deny(posts[0].cid)         # removal, still no index
    assert reopened._index is None
    monkeypatch.undo()
    # The first search builds it from what is held now: the denied
    # post is not resurrected and the new one is found.
    found = {p.cid for p in reopened.search("memoria")}
    assert posts[0].cid not in found
    assert extra.cid in found
    _assert_same_as_eager(reopened)


def test_lazy_index_matches_eager_across_mutations(tmp_path):
    store = ContentStore(tmp_path)
    posts = _corpus(store)
    reopened = ContentStore(tmp_path)
    # Mutations before the first search.
    assert reopened.deny(posts[1].cid)
    late = Post.create(Identity.generate(), "Café tardio",
                       "Um café e memória, sem rede.",
                       tags=["café"], created_at=1_700_300_000)
    assert reopened.put(late, now=1_700_300_100)
    _assert_same_as_eager(reopened)            # first search happens here
    # Mutations after the build keep the built index current.
    assert reopened.deny(late.cid)
    assert reopened.deny(posts[2].cid)
    newer = Post.create(Identity.generate(), "Rede nova",
                        "Liberdade e memória outra vez.",
                        tags=["rede"], created_at=1_700_400_000)
    assert reopened.put(newer, now=1_700_400_100)
    _assert_same_as_eager(reopened)
    assert newer.cid in {p.cid for p in reopened.search("liberdade")}
    assert late.cid not in {p.cid for p in reopened.search("cafe")}


def test_tampered_forged_and_corrupt_files_still_refused(tmp_path):
    store = ContentStore(tmp_path)
    posts = _corpus(store, count=6)
    # Tampered body under its own CID filename (hash no longer matches).
    victim = tmp_path / f"{posts[0].cid}.json"
    data = json.loads(victim.read_text(encoding="utf-8"))
    data["body"] = "Memória adulterada que nunca foi assinada."
    victim.write_text(json.dumps(data, ensure_ascii=False),
                      encoding="utf-8")
    # Forged signature over an otherwise well-formed post.
    forged = Post.create(Identity.generate(), "Falso",
                         "Memória falsa.", created_at=1_700_000_500)
    forged.signature = "0" * 128
    (tmp_path / f"{forged.cid}.json").write_text(
        forged.to_json(), encoding="utf-8")
    # Corrupt bytes, and a denied post copied back by hand.
    (tmp_path / ("cs1-" + "d" * 64 + ".json")).write_bytes(b"\xff{")
    assert store.deny(posts[1].cid)
    (tmp_path / f"{posts[1].cid}.json").write_text(
        posts[1].to_json(), encoding="utf-8")

    reopened = ContentStore(tmp_path)
    assert reopened.cids() == {p.cid for p in posts[2:]}
    # Nothing refused at load becomes searchable later.
    found = {p.cid for p in reopened.search("memoria")}
    assert found == {p.cid for p in posts[2:]}
    assert reopened.search("adulterada") == []
    assert reopened.search("falsa") == []
    _assert_same_as_eager(reopened)


