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
from bisect import bisect_left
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
# A query is something a person types into a search box. These caps
# are far above that (8,192 characters, 256 clauses) and exist so a
# pasted megabyte cannot make parsing — or 250,000 quoted phrases —
# the expensive part of a search, under the store lock. A query over
# either cap finds nothing: refusing whole is honest, where silently
# dropping AND clauses would return posts the query excluded.
# Keep in sync with frontend/src/lib/search.ts.
MAX_QUERY_CHARS = 8192  # Unicode code points
MAX_QUERY_CLAUSES = 256

_TOKEN_RE = re.compile(r"[^\w]+", re.UNICODE)
_PHRASE_RE = re.compile(r'"([^"]+)"')


def fold(text: str) -> str:
    """Lowercase and strip accents, so ``café`` and ``cafe`` compare equal."""
    if text.isascii():
        # Exact, not an approximation: no ASCII character has an NFKD
        # decomposition and none is a combining mark, so the general
        # path below would return precisely text.lower(). It just
        # walked every character in Python to do it — the dominant
        # cost of indexing and phrase-searching ordinary bodies.
        return text.lower()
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
    nothing finds nothing. A query over ``MAX_QUERY_CHARS`` code
    points or ``MAX_QUERY_CLAUSES`` clauses likewise parses to no
    clauses (refused whole, never truncated; see the caps above).
    The length is checked before any regex runs, so the refusal
    itself costs nothing.
    """
    if len(query) > MAX_QUERY_CHARS:
        return []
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
    if len(clauses) > MAX_QUERY_CLAUSES:
        return []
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

    The index maps each term to the CIDs that carry it, per field, and
    keeps the post objects so a search can return them ranked. Two
    lazy caches sit on top, both derived and both dropped with the
    posts they describe: folded title/tags/body for posts a phrase
    search has actually examined (so a corpus never phrase-searched
    pays no memory for it, and one that is pays roughly its own text
    size, once, instead of a re-fold per query per phrase), and the
    sorted term list per field that lets a prefix clause bisect to
    its range instead of scanning every distinct term. Adding a post
    indexes it; removing one (pruning) un-indexes it. The store owns
    the ground truth on disk; the store builds this index from it
    lazily, on its first search, never at startup.
    """

    def __init__(self, posts: list[Post] | None = None) -> None:
        self._posts: dict[str, Post] = {}
        # term -> {cid: occurrences} per field
        self._tags: dict[str, dict[str, int]] = {}
        self._titles: dict[str, dict[str, int]] = {}
        self._bodies: dict[str, dict[str, int]] = {}
        # cid -> (tag, title, body) term sets, so removal costs the
        # post being removed, never a scan of the whole index.
        self._terms_by_cid: dict[str, tuple[set, set, set]] = {}
        # cid -> (folded title, folded tags, folded body), filled
        # lazily by phrase search and dropped on remove/replace.
        self._folded: dict[str, tuple[str, tuple[str, ...], str]] = {}
        # Bumped by every add/remove; the sorted-term cache below is
        # rebuilt lazily on the next prefix search that finds it
        # stale, so ingest never pays a sort it may not need.
        self._version = 0
        self._sorted: tuple[int, tuple[list, list, list]] | None = None
        for post in posts or []:
            self.add(post)

    # -- maintenance --------------------------------------------------------
    def add(self, post: Post) -> None:
        """Index a post. Re-adding the same CID replaces its entry."""
        self.remove(post.cid)
        self._posts[post.cid] = post
        term_sets = []
        for field, tokens in (
            (self._tags,
             [tok for tag in post.tags for tok in tokenize(tag)]),
            (self._titles, tokenize(post.title)),
            (self._bodies, tokenize(post.body)),
        ):
            term_sets.append(set(tokens))
            for token in tokens:
                cids = field.setdefault(token, {})
                cids[post.cid] = cids.get(post.cid, 0) + 1
        self._terms_by_cid[post.cid] = tuple(term_sets)  # type: ignore[assignment]
        self._version += 1

    def remove(self, cid: str) -> None:
        """Drop a post from the index. Unknown CIDs are a no-op.

        Removal walks only the post's own recorded terms — never a
        scan of every term in the index. Scanning made removal
        cost the whole hostile corpus: retracting one small post,
        or pruning a subset, walked every term any held post had
        ever introduced, per removal, under the store lock.
        """
        if self._posts.pop(cid, None) is None:
            return
        # The folded text describes the post just dropped; a later
        # re-add of the same CID must never be served it.
        self._folded.pop(cid, None)
        self._version += 1
        fields = zip((self._tags, self._titles, self._bodies),
                     self._terms_by_cid.pop(cid, (set(), set(), set())))
        for field, terms in fields:
            for term in terms:
                cids = field.get(term)
                if cids is not None and cid in cids:
                    del cids[cid]
                    if not cids:
                        del field[term]

    def __len__(self) -> int:
        return len(self._posts)

    # -- searching ------------------------------------------------------------
    def _sorted_terms(self) -> tuple[list, list, list]:
        """Sorted distinct terms per field (tags, titles, bodies),
        rebuilt only when an add/remove has moved the version."""
        if self._sorted is None or self._sorted[0] != self._version:
            self._sorted = (self._version, (sorted(self._tags),
                                             sorted(self._titles),
                                             sorted(self._bodies)))
        return self._sorted[1]

    @staticmethod
    def _clause_terms(field: dict, sorted_terms: list,
                      clause: TermClause):
        """The terms of one field a clause matches.

        A prefix bisects the sorted list to its range and walks only
        the terms it actually matches — the old version scanned every
        distinct term in all three fields, unioned and re-sorted the
        matches, then probed each field for every matched term, so
        ``mesh*`` over a stuffed corpus (320,000 invented terms) paid
        some six passes over the corpus vocabulary, and even a
        no-match prefix paid the full scan. The matched terms
        themselves are still walked: every one may carry a post no
        other term carries, and silently truncating them would drop
        results, so a prefix that genuinely matches most of a hostile
        vocabulary stays linear in what it matches.
        """
        if not clause.prefix:
            return (clause.term,) if clause.term in field else ()
        start = bisect_left(sorted_terms, clause.term)
        end = start
        while end < len(sorted_terms) \
                and sorted_terms[end].startswith(clause.term):
            end += 1
        return sorted_terms[start:end]

    def _term_matches(self, clause: TermClause) -> dict[str, int]:
        """CIDs matching one term clause, with their per-field scores."""
        sorted_terms = self._sorted_terms() if clause.prefix \
            else ([], [], [])  # an exact term never consults them
        tag_terms, title_terms, body_terms = (
            self._clause_terms(field, terms, clause)
            for field, terms in zip(
                (self._tags, self._titles, self._bodies), sorted_terms))
        # One fixed weight per field hit (docs/SEARCH.md), however
        # many distinct terms a prefix matched there. Scoring per
        # distinct term let one stuffed post — 20,000 invented
        # "meshNNNNN" body tokens inside the size limit — score
        # 20,000 on "mesh*" against an honest guide's 8, pinning
        # itself first for that prefix forever; the body-repetition
        # cap never applied because no term ever repeated. Extra
        # matched occurrences still add the same capped bonus an
        # exact term gets.
        scores: dict[str, int] = {}
        for field, terms, weight in ((self._tags, tag_terms, TAG_WEIGHT),
                                     (self._titles, title_terms,
                                      TITLE_WEIGHT)):
            hit: set[str] = set()
            for term in terms:
                hit.update(field[term])
            for cid in hit:
                scores[cid] = scores.get(cid, 0) + weight
        body_counts: dict[str, int] = {}
        for term in body_terms:
            for cid, count in self._bodies[term].items():
                body_counts[cid] = body_counts.get(cid, 0) + count
        for cid, count in body_counts.items():
            scores[cid] = scores.get(cid, 0) + BODY_WEIGHT \
                + min(count - 1, MAX_BODY_BONUS)
        return scores

    def _phrase_matches(self, clause: PhraseClause,
                        candidates: set[str] | None = None,
                        ) -> dict[str, int]:
        """CIDs containing the phrase verbatim, with their scores.

        Phrases are checked against the folded text rather than the
        token index, so word order and adjacency are honoured —
        per tag, never across two tags joined by a space the author
        never wrote. Deliberately no token-index pre-filter: a phrase
        may span punctuation or token boundaries (``"mesh, network"``,
        ``"a mesh"``), so requiring its tokens in the index would
        change what matches. ``candidates`` restricts the scan to
        posts the cheaper clauses already kept.

        The folded text is memoized per post on first examination.
        Re-folding per query per phrase made one phrase over 100
        near-maximum posts take seconds, and five phrases five times
        that, under the store lock; now the first phrase search over
        a post folds it once and every later phrase is a substring
        scan of text already folded.
        """
        scores: dict[str, int] = {}
        cids = self._posts if candidates is None else candidates
        for cid in cids:
            title, tags, body = self._folded_text(cid)
            if clause.phrase in title:
                scores[cid] = scores.get(cid, 0) + PHRASE_TITLE_WEIGHT
            if any(clause.phrase in tag for tag in tags):
                scores[cid] = scores.get(cid, 0) + PHRASE_TAG_WEIGHT
            if clause.phrase in body:
                scores[cid] = scores.get(cid, 0) + PHRASE_BODY_WEIGHT
        return scores

    def _folded_text(self, cid: str) -> tuple[str, tuple[str, ...], str]:
        folded = self._folded.get(cid)
        if folded is None:
            post = self._posts[cid]
            folded = (fold(post.title),
                      tuple(fold(tag) for tag in post.tags),
                      fold(post.body))
            self._folded[cid] = folded
        return folded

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
        # Evaluate each distinct clause once (a repeated clause
        # still scores per repetition), cheapest first — exact
        # terms, then prefixes, then phrases — and stop as soon as
        # the AND is empty, folding phrase text only for posts
        # still in the running. Evaluating every clause over the
        # whole corpus made an impossible term plus a few quoted
        # phrases re-fold every held body per phrase (measured:
        # 13 s for 200 phrases over two posts, under the store
        # lock), when the first clause already answered [].
        multiplicity: dict[Clause, int] = {}
        for clause in clauses:
            multiplicity[clause] = multiplicity.get(clause, 0) + 1
        ordered = sorted(
            multiplicity,
            key=lambda c: 2 if isinstance(c, PhraseClause)
            else int(c.prefix))
        per_clause: list[tuple[dict[str, int], int]] = []
        common: set[str] | None = None
        for clause in ordered:
            if isinstance(clause, PhraseClause):
                matches = self._phrase_matches(clause, common)
            else:
                matches = self._term_matches(clause)
            per_clause.append((matches, multiplicity[clause]))
            common = set(matches) if common is None \
                else common & set(matches)
            if not common:
                return []
        results = [
            SearchResult(self._posts[cid],
                         sum(m[cid] * n for m, n in per_clause))
            for cid in common or set()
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
        if any(clause.phrase in fold(tag) for tag in post.tags):
            score += PHRASE_TAG_WEIGHT
        return score
    score = 0
    # One fixed weight per field hit, as the plain index does: a
    # teaser stuffed with invented prefix words ("mesh0 mesh1 …"
    # across title and all twenty tags scored 170 against an
    # honest 7) ranks exactly as the same teaser with the word
    # once would.
    for tokens, weight in (
        ([tok for tag in post.tags for tok in tokenize(tag)], TAG_WEIGHT),
        (tokenize(post.title), TITLE_WEIGHT),
    ):
        if any(tok.startswith(clause.term) if clause.prefix
               else tok == clause.term for tok in tokens):
            score += weight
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
