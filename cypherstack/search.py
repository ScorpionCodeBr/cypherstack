"""Full-text search over the local store.

Search in CypherStack is an index, not a service. Every reader builds it
locally, over the posts their own node already holds — there is no central
search server to ask, to trust, or to censor. A node operator who prunes
old posts prunes them from their own index too; a reader who never
fetched a post cannot find it, and that is by design.

The index is an inverted index over three fields:

- **tags** — an exact tag token is the strongest single signal;
- **title** — a title hit outranks a body hit;
- **body** — the Markdown text of the post.

Matching is case-insensitive and accent-insensitive, so ``cafe`` finds
``café``: readers type what they remember, not what the author typed.
Terms are combined with AND — every term must match — and a query may
also carry quoted phrases (``"exact phrase"``) and prefix terms
(``mesh*`` matches ``mesh``, ``meshes``, ``meshing``).

Ranking is deliberately simple and explainable: each clause contributes
a fixed weight per field it hits in, so a reader can tell why a post
ranked first. Ties break newest first by *effective* time —
``min(created_at, first_seen)`` when the caller passes its local
receipt record (reliable time, ``docs/RELIABLE_TIME.md``) — so a
future-dated post cannot win a search tie over posts received
earlier, exactly as it cannot pin the feed. Without a record the
author-asserted claim breaks ties, the pre-policy behaviour.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .post import Post

if TYPE_CHECKING:  # envelope search is duck-typed; keep nacl out of search
    from .encrypted import EncryptedPost

# Field weights: what one clause is worth when it hits in a field.
TAG_WEIGHT = 4
TITLE_WEIGHT = 3
BODY_WEIGHT = 1
# A quoted phrase is a stronger statement than a lone word.
PHRASE_TITLE_WEIGHT = 6
PHRASE_BODY_WEIGHT = 3
PHRASE_TAG_WEIGHT = 4
# Extra body occurrences add a little, capped so a long post cannot
# outrank a short on-topic one by sheer repetition.
MAX_BODY_BONUS = 2

_TOKEN_RE = re.compile(r"[^\w]+", re.UNICODE)
_PHRASE_RE = re.compile(r'"([^"]+)"')


def fold(text: str) -> str:
    """Lowercase and strip accents, so ``café`` and ``cafe`` compare equal."""
    decomposed = unicodedata.normalize("NFKD", text)
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return stripped.lower()


def tokenize(text: str) -> list[str]:
    """Split text into search terms.

    Accents are folded, case is dropped, punctuation splits terms, and
    one-letter tokens are dropped — they are almost never a search term
    (``a``, ``I``) and would match everywhere.
    """
    return [tok for tok in _TOKEN_RE.split(fold(text)) if len(tok) > 1]


@dataclass(frozen=True)
class TermClause:
    """One bare word, optionally a prefix (``mesh*``)."""

    term: str
    prefix: bool = False


@dataclass(frozen=True)
class PhraseClause:
    """One quoted phrase, matched verbatim (after folding)."""

    phrase: str  # already folded


Clause = TermClause | PhraseClause


def parse_query(query: str) -> list[Clause]:
    """Split a query into clauses: quoted phrases plus bare terms.

    A bare term ending in ``*`` is a prefix term. An empty query parses
    to no clauses, and no clauses means no results — searching for
    nothing finds nothing.
    """
    clauses: list[Clause] = []
    phrases = _PHRASE_RE.findall(query)
    query = _PHRASE_RE.sub(" ", query)
    for phrase in phrases:
        folded = fold(phrase).strip()
        if folded:
            clauses.append(PhraseClause(folded))
    # Prefix terms are detected on the raw words, before tokenizing:
    # tokenize() strips the "*", so "mesh*" would otherwise lose it.
    for raw in query.split():
        if raw.endswith("*"):
            stems = tokenize(raw[:-1])
            if len(stems) == 1:
                clauses.append(TermClause(stems[0], prefix=True))
            continue
        clauses.extend(TermClause(tok) for tok in tokenize(raw))
    return clauses


@dataclass
class SearchResult:
    """A matching post and why it ranked where it did."""

    post: Post
    score: int


def _tie_break_time(post, first_seen: Mapping[str, int] | None) -> int:
    """Effective time for breaking score ties: ``min(created_at,
    first_seen)`` when the caller passes its local receipt record,
    so a future-dated post or envelope cannot win a tie over items
    received earlier (reliable time, docs/RELIABLE_TIME.md — the
    same rule feed and publication ordering use). No record, a CID
    missing from it, or a malformed entry (non-integer, boolean,
    negative) falls back to the author-asserted claim, the
    pre-policy behaviour; malformed entries are ignored rather
    than trusted, mirroring ``publication._order_time``. Kept local
    instead of importing ``timekeeping.effective_time`` so this
    module stays free of the identity/NaCl import chain.
    """
    if isinstance(first_seen, Mapping):
        stamp = first_seen.get(post.cid)
        if isinstance(stamp, int) and not isinstance(stamp, bool) \
                and stamp >= 0:
            return min(post.created_at, stamp)
    return post.created_at


class SearchIndex:
    """An inverted index over locally held posts. In-memory only.

    The index holds no post text of its own beyond token sets: it maps
    each term to the CIDs that carry it, per field, and keeps the post
    objects so a search can return them ranked. Adding a post indexes
    it; removing one (pruning) un-indexes it. The store owns the
    ground truth on disk; this index is rebuilt from it at load.
    """

    def __init__(self, posts: list[Post] | None = None) -> None:
        self._posts: dict[str, Post] = {}
        # term -> {cid: occurrences} per field
        self._tags: dict[str, dict[str, int]] = {}
        self._titles: dict[str, dict[str, int]] = {}
        self._bodies: dict[str, dict[str, int]] = {}
        for post in posts or []:
            self.add(post)

    # -- maintenance --------------------------------------------------------
    def add(self, post: Post) -> None:
        """Index a post. Re-adding the same CID replaces its entry."""
        self.remove(post.cid)
        self._posts[post.cid] = post
        for tag in post.tags:
            for token in tokenize(tag):
                self._tags.setdefault(token, {}).setdefault(post.cid, 0)
                self._tags[token][post.cid] += 1
        for token in tokenize(post.title):
            self._titles.setdefault(token, {}).setdefault(post.cid, 0)
            self._titles[token][post.cid] += 1
        for token in tokenize(post.body):
            self._bodies.setdefault(token, {}).setdefault(post.cid, 0)
            self._bodies[token][post.cid] += 1

    def remove(self, cid: str) -> None:
        """Drop a post from the index. Unknown CIDs are a no-op."""
        if cid not in self._posts:
            return
        del self._posts[cid]
        for field in (self._tags, self._titles, self._bodies):
            for term in [t for t, cids in field.items() if cid in cids]:
                del field[term][cid]
                if not field[term]:
                    del field[term]

    def __len__(self) -> int:
        return len(self._posts)

    # -- searching ------------------------------------------------------------
    def _term_matches(self, clause: TermClause) -> dict[str, int]:
        """CIDs matching one term clause, with their per-field scores."""
        if clause.prefix:
            terms = [t for t in self._tags if t.startswith(clause.term)]
            terms += [t for t in self._titles if t.startswith(clause.term)]
            terms += [t for t in self._bodies if t.startswith(clause.term)]
            terms = sorted(set(terms))
        else:
            terms = [clause.term]
        scores: dict[str, int] = {}
        for term in terms:
            for cid in self._tags.get(term, {}):
                scores[cid] = scores.get(cid, 0) + TAG_WEIGHT
            for cid in self._titles.get(term, {}):
                scores[cid] = scores.get(cid, 0) + TITLE_WEIGHT
            for cid, count in self._bodies.get(term, {}).items():
                bonus = min(count - 1, MAX_BODY_BONUS)
                scores[cid] = scores.get(cid, 0) + BODY_WEIGHT + bonus
        return scores

    def _phrase_matches(self, clause: PhraseClause) -> dict[str, int]:
        """CIDs containing the phrase verbatim, with their scores.

        Phrases are checked against the folded text rather than the
        token index, so word order and adjacency are honoured.
        """
        scores: dict[str, int] = {}
        for cid, post in self._posts.items():
            if clause.phrase in fold(post.title):
                scores[cid] = scores.get(cid, 0) + PHRASE_TITLE_WEIGHT
            if clause.phrase in " ".join(fold(tag) for tag in post.tags):
                scores[cid] = scores.get(cid, 0) + PHRASE_TAG_WEIGHT
            if clause.phrase in fold(post.body):
                scores[cid] = scores.get(cid, 0) + PHRASE_BODY_WEIGHT
        return scores

    def _clause_matches(self, clause: Clause) -> dict[str, int]:
        if isinstance(clause, PhraseClause):
            return self._phrase_matches(clause)
        return self._term_matches(clause)

    def search_scored(self, query: str, limit: int | None = None,
                      first_seen: Mapping[str, int] | None = None,
                      ) -> list[SearchResult]:
        """Search, with scores. All clauses must match (AND).

        Results are ranked by score (highest first), then newest
        first by effective time (see ``_tie_break_time``), then CID.
        ``first_seen`` is the caller's local receipt record
        (CID -> Unix seconds); omit it and ties break on the
        author-asserted ``created_at``. An empty query, or a query
        that parses to nothing, returns []. ``limit`` caps the
        number of results; None returns all matches.
        """
        clauses = parse_query(query)
        if not clauses:
            return []
        per_clause = [self._clause_matches(c) for c in clauses]
        common = set(per_clause[0])
        for matches in per_clause[1:]:
            common &= set(matches)
        results = [
            SearchResult(self._posts[cid],
                         sum(m[cid] for m in per_clause))
            for cid in common
        ]
        results.sort(key=lambda r: (-r.score,
                                    -_tie_break_time(r.post, first_seen),
                                    r.post.cid))
        if limit is not None:
            results = results[:limit]
        return results

    def search(self, query: str, limit: int | None = None,
               first_seen: Mapping[str, int] | None = None) -> list[Post]:
        """Search, returning posts ranked best first."""
        return [r.post for r in self.search_scored(query, limit, first_seen)]


def search_posts(posts: list[Post], query: str,
                 limit: int | None = None,
                 first_seen: Mapping[str, int] | None = None) -> list[Post]:
    """One-shot search over a list of posts, without keeping an index."""
    return SearchIndex(posts).search(query, limit, first_seen)


# ---------------------------------------------------------------------------
# Encrypted envelopes: title and tags only, never the ciphertext
# ---------------------------------------------------------------------------

@dataclass
class EncryptedSearchResult:
    """A matching encrypted envelope and why it ranked where it did."""

    post: "EncryptedPost"
    score: int


def _envelope_clause_score(post: "EncryptedPost", clause: Clause) -> int:
    """Score one clause against an envelope's plaintext teaser fields.

    Only the title and tags are read — the ciphertext is never
    searched, folded, or tokenized, so search can neither leak nor
    pretend to know anything about the locked body. Weights are the
    same title/tag weights plain posts get, so a locked post ranks
    exactly as an open one with the same title and tags would.
    """
    if isinstance(clause, PhraseClause):
        score = 0
        if clause.phrase in fold(post.title):
            score += PHRASE_TITLE_WEIGHT
        if clause.phrase in " ".join(fold(tag) for tag in post.tags):
            score += PHRASE_TAG_WEIGHT
        return score
    score = 0
    # Score per distinct term matched, as the plain index does: a
    # prefix matching several words scores once per word.
    for tokens, weight in (
        ([tok for tag in post.tags for tok in tokenize(tag)], TAG_WEIGHT),
        (tokenize(post.title), TITLE_WEIGHT),
    ):
        if clause.prefix:
            matched = {tok for tok in tokens
                       if tok.startswith(clause.term)}
        else:
            matched = {tok for tok in tokens if tok == clause.term}
        score += len(matched) * weight
    return score


def search_encrypted_posts_scored(
        posts: list["EncryptedPost"], query: str,
        limit: int | None = None,
        first_seen: Mapping[str, int] | None = None,
        ) -> list[EncryptedSearchResult]:
    """Search encrypted envelopes by plaintext title/tags, with scores.

    Same query language, AND semantics, weights, and tie-breaking
    (score, then newest by effective time, then CID) as plain-post
    search — a query means the same thing for locked and open
    posts. The ciphertext is never searched. An empty query
    returns [].
    """
    clauses = parse_query(query)
    if not clauses:
        return []
    results: list[EncryptedSearchResult] = []
    for post in posts:
        score = 0
        for clause in clauses:
            hit = _envelope_clause_score(post, clause)
            if hit == 0:
                break
            score += hit
        else:
            results.append(EncryptedSearchResult(post, score))
    results.sort(key=lambda r: (-r.score,
                                -_tie_break_time(r.post, first_seen),
                                r.post.cid))
    if limit is not None:
        results = results[:limit]
    return results


def search_encrypted_posts(
        posts: list["EncryptedPost"], query: str,
        limit: int | None = None,
        first_seen: Mapping[str, int] | None = None,
        ) -> list["EncryptedPost"]:
    """Search encrypted envelopes by title/tags, best match first."""
    return [r.post for r in search_encrypted_posts_scored(
        posts, query, limit, first_seen)]
