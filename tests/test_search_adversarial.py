"""Adversarial tests for search and timekeeping (2026-12-18).

Each test is an attack that was executed against the real code
before the fix, not a hypothetical:

- **Prefix stuffing.** Ranking scored a prefix clause once per
  distinct term matched, so one valid post inside the size limit
  carrying 20,000 invented ``meshNNNNN`` body tokens scored 20,000
  on ``mesh*`` against an honest guide's 8 — pinned first for that
  prefix forever, and the body-repetition cap never applied because
  no term ever repeated. docs/SEARCH.md promises one fixed weight
  per field hit. The encrypted teaser had the same hole (170 vs 7).
  In the reader the same post was also quadratic: the body token
  list was re-scanned once per distinct matched term, freezing an
  honest ``mesh*`` for 21 s (78 s over twenty posts) on this
  machine; the TypeScript mirror is fixed the same way and was
  re-measured in Node (0.016 s / 0.28 s), but is not driven from
  pytest — ``scripts/search_check.py`` owns cross-implementation
  agreement.
- **Phrase re-folding.** Every clause was evaluated over the whole
  corpus even when the AND was already empty, re-folding every held
  body per quoted phrase: an impossible term plus 200 phrases took
  13 s over two posts, under the store lock.
- **Quadratic removal.** ``remove`` scanned every term in the index,
  so pruning a hostile corpus (or retracting one post from a large
  index) cost the index, not the post.
- **Phrase across tags.** Tags were joined with a space before
  phrase matching, so ``"mesh network"`` matched two separate tags
  the author never wrote as a phrase.

Attacks that did NOT reproduce, recorded here so they are not
re-litigated: user input never becomes a regex (catastrophic
patterns and 200,000 quotes parse in milliseconds); forged posts
are refused at the store door and never indexed; a denied/retracted
post leaves the index and cannot be re-put; ``created_at`` type
confusion (bool/float/string/negative/huge) is refused by
``from_dict``/``verify`` on posts and time receipts alike, and a
string ``first_seen`` stamp on disk is dropped and re-stamped, not
trusted; future-dating is bounded by the sanity skew and capped by
receipt time in ordering (tests/test_reliable_time.py).

Honest limits, not bugs: a single signed time receipt from a lying
witness claiming epoch 0 does bury a post's effective time to 0,
and one honest plus one liar median to halfway — but receipts have
no production caller, the single-receipt tightening is the frozen
spec's tested behaviour, and docs/RELIABLE_TIME.md states a witness
can lie. Requiring a witness quorum is a maintainer decision, not
a silent fix. A lone phrase or prefix over a large hostile corpus
still costs a linear scan/fold of what the node holds; search is
local-only (no HTTP route), so the query itself is the reader's own.
"""

import time

import pytest

from cypherstack.encrypted import EncryptedPost
from cypherstack.identity import Identity
from cypherstack.post import Post
from cypherstack.search import (
    SearchIndex,
    search_encrypted_posts_scored,
)


@pytest.fixture()
def author():
    return Identity.generate()


def _stuffed(author, prefix="mesh", terms=20_000, created_at=1000):
    body = " ".join(f"{prefix}{i:05d}" for i in range(terms))
    post = Post.create(author, "Unrelated spam", body,
                       created_at=created_at)
    assert post.verify(now=created_at + 10)  # a post any node accepts
    return post


def _honest(author):
    return Post.create(author, "Mesh network guide",
                       "the mesh network explained", tags=["mesh"],
                       created_at=2000)


def test_prefix_stuffing_cannot_pin_a_post_first(author):
    honest, evil = _honest(author), _stuffed(Identity.generate())
    results = SearchIndex([honest, evil]).search_scored("mesh*")
    # Before: spam 20,000, guide 8. One fixed weight per field hit:
    # the spam's body is worth 1 + the capped +2 bonus, no more.
    assert [(r.post.cid, r.score) for r in results] == [
        (honest.cid, 8), (evil.cid, 3)]


def test_prefix_stuffing_in_title_and_tags_scores_once_per_field(author):
    evil = Post.create(
        author, " ".join(f"mesh{i}" for i in range(30))[:300],
        "other", tags=[f"mesh{i}" for i in range(20)], created_at=1000)
    (result,) = SearchIndex([evil]).search_scored("mesh*")
    assert result.score == 4 + 3  # tag weight + title weight, once


def test_encrypted_teaser_stuffing_scores_once_per_field(author):
    honest = EncryptedPost.create(author, "Mesh guide", "x",
                                  tags=["mesh"], created_at=2000)[0]
    evil = EncryptedPost.create(
        Identity.generate(),
        " ".join(f"mesh{i}" for i in range(30))[:300], "x",
        tags=[f"mesh{i}" for i in range(20)], created_at=1000)[0]
    results = search_encrypted_posts_scored([honest, evil], "mesh*")
    # Before: stuffed teaser 170, honest 7. Now equal teasers, and
    # the newer honest post wins the tie.
    assert [r.score for r in results] == [7, 7]
    assert results[0].post.cid == honest.cid


def test_impossible_and_never_folds_phrase_text(author):
    index = SearchIndex([_honest(author), _stuffed(Identity.generate())])
    query = "zzzznope " + " ".join(
        f'"mesh{i:05d} x"' for i in range(200))
    started = time.perf_counter()
    assert index.search(query) == []
    # Before: 13 s re-folding every body per phrase. The exact term
    # answers [] first; generous bound for a throttled machine.
    assert time.perf_counter() - started < 2.0


def test_repeated_phrase_clause_is_evaluated_once_but_scores_each_time(
        author):
    index = SearchIndex([_honest(author), _stuffed(Identity.generate())])
    started = time.perf_counter()
    results = index.search_scored('"mesh network" ' * 200)
    assert time.perf_counter() - started < 2.0
    # Title phrase (6) + body phrase (3), per repetition.
    assert [(r.post.title, r.score) for r in results] == [
        ("Mesh network guide", 9 * 200)]


def test_phrase_never_matches_across_two_tags(author):
    split = Post.create(author, "T", "body text",
                        tags=["mesh", "network"], created_at=1000)
    joined = Post.create(author, "U", "body text",
                         tags=["mesh network"], created_at=1000)
    assert SearchIndex([split, joined]).search('"mesh network"') == [joined]


def test_removal_costs_the_post_not_the_index(author):
    posts = [_stuffed(author, prefix=f"w{j}x", terms=8_000,
                      created_at=1000 + j) for j in range(30)]
    index = SearchIndex(posts)
    started = time.perf_counter()
    for post in posts:
        index.remove(post.cid)
    elapsed = time.perf_counter() - started
    assert len(index) == 0
    assert index.search("w1x*") == []
    # Before: every removal scanned all ~240,000 index terms.
    # Re-deriving each post's own terms is the only cost now.
    assert elapsed < 5.0


def test_exact_term_and_and_semantics_unchanged(author):
    honest, evil = _honest(author), _stuffed(Identity.generate())
    index = SearchIndex([honest, evil])
    assert index.search("mesh") == [honest]
    assert index.search("mesh* network") == [honest]
    assert index.search("mesh* zzzznope") == []
    # A repeated exact term still scores per repetition.
    (result,) = index.search_scored("mesh mesh")
    assert result.score == 16
