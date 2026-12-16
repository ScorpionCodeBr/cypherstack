"""Multi-node network emulation on one machine.

This is the field test that is possible without a field: several real
``VolunteerNode`` objects gossip through a modelled network that can
drop, delay, reorder, and duplicate deliveries, split into partitions
that later heal, and take nodes offline and bring them back. Plain
posts, encrypted envelopes, and the three signed statement kinds —
tip profiles, key-revocation statements, and author retract
tombstones — gossip alike. Every delivery lands through the node's
real door — ``publish_status`` for a post,
``publish_encrypted_status`` for an envelope, ``publish_tips_status``
for a tip profile, ``publish_revocation_status`` for a revocation
statement, ``publish_retract_status`` for a tombstone — so signature
verification, the operator denylist, pruned-content memory, the
anti-spam quota, newer-wins replacement, the revocation terminal
rules, and duplicate suppression are the production code paths, not
stand-ins. Envelopes travel as envelope objects only: ciphertext,
title, and tags. The decryption key is never part of an envelope and
never enters the emulation.

What this proves: convergence, propagation across hops, behaviour
under partition and healing, and that deleted or forged posts,
envelopes, and statements do not come back through gossip — and,
the safety-critical direction, that a revocation or a tombstone
does cross a healed partition and takes effect on the far side —
under the modelled conditions, with a fixed seed, reproducibly.

What this does NOT prove: anything about real networks, real
hardware, a real adversary, real scale, Tor, TLS, or timing on the
open internet. The transport here is in-process delivery of post,
envelope, and statement objects; the HTTP/WebSocket wire paths have
their own tests. An emulation result is evidence about the gossip
logic, never a claim that the network has been run for real. See
``docs/EMULATION.md``.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from .encrypted import EncryptedPost
from .node import VolunteerNode
from .post import Post
from .retract import RetractStatement
from .revocation import RevocationStatement
from .tips import TipProfile

# Everything that can be in flight: content (posts, envelopes) and
# signed statements (tip profiles, revocations, tombstones).
_Item = Post | EncryptedPost | TipProfile | RevocationStatement \
    | RetractStatement


@dataclass
class EmulationMetrics:
    """Counters for one emulation run, all honestly labelled.

    The counters cover posts, encrypted envelopes, and the three
    statement kinds together: an offer or delivery of any kind
    increments the same counter, so a mixed run reports combined
    totals, not a per-kind breakdown. (In a run with no statements
    the numbers are exactly what they were before statements
    gossiped here, and in a post-only run exactly what they were
    before envelopes did.)

    Classification is by what the door answered, honestly: a
    statement stored as new counts ``delivered_new``; a stale replay
    the door answers "not_newer" (tips, or a different revocation
    statement at an equal or lower ``seq``) or an exact statement
    already known ("present" — a revocation replay or a tombstone)
    counts ``delivered_present`` — it is not invalid, it is simply not
    news; a door refusal — operator-denied tip profile, a
    revocation barred by the terminal/committed-final rules, a
    tombstone whose signer is not the held post's author, a
    denylisted/pruned/tombstoned post or envelope — counts
    ``delivered_refused``; only a verification failure counts
    ``delivered_invalid``. ``delivered_quota`` is the anti-spam
    admission refusing new content (posts and envelopes; statements
    are not quota-charged).
    """

    rounds: int = 0
    offered: int = 0            # offers considered for delivery
    dropped_partition: int = 0  # offers blocked by a partition
    dropped_loss: int = 0       # offers dropped by modelled loss
    dropped_offline: int = 0    # offers to/from an offline node
    delivered_new: int = 0      # deliveries stored as new
    delivered_present: int = 0  # already held / stale replay, not news
    delivered_refused: int = 0  # refused: denylist/pruned/terminal/...
    delivered_quota: int = 0    # refused by the anti-spam quota
    delivered_invalid: int = 0  # deliveries failing verification


@dataclass
class _InFlight:
    deliver_round: int
    target: VolunteerNode
    item: _Item


@dataclass
class EmulatedNetwork:
    """A deterministic modelled network over real volunteer nodes.

    ``edges`` lists undirected neighbour pairs by node index; the
    default is a ring, so propagation must genuinely hop. Loss,
    delay, reordering, and duplication are drawn from ``seed``, so a
    run is exactly reproducible. Gossip is pull-by-offer: each round,
    every online node offers each neighbour the posts and encrypted
    envelopes that neighbour lacks (by CID — ``cs1-…`` for a post,
    ``cs1-enc-…`` for an envelope, so the two kinds never collide),
    then the signed statements that neighbour lacks, under the same
    rules real gossip uses:

    - a tip profile only when the neighbour lacks that author or
      holds a strictly older ``updated_at`` (newer-wins; an equal
      timestamp is never sent), and never when the offering node
      itself has denied that TID;
    - a revocation statement only when the neighbour's
      ``(author, kind)`` slot holds a lower ``seq`` or is empty —
      so a commit older than the neighbour's revoke is still
      offered when its own slot is empty or lower, which is how a
      late pre-commitment upgrades an uncommitted rotation to
      committed;
    - a retract tombstone only when the neighbour lacks a tombstone
      for that CID. The local denylist does not suppress
      tombstones: accepting one for a held post denies that CID
      locally, so suppressing denied CIDs would stop nearly every
      tombstone from propagating. (Denied *content* is still never
      offered.)

    Offers repeat next round, which is what makes loss survivable —
    exactly the property real gossip relies on. Posts and envelopes
    are offered before statements, and a run holding no statements
    draws the seeded RNG exactly as it did before statements
    gossiped here.
    """

    nodes: list[VolunteerNode]
    seed: int = 0
    loss_rate: float = 0.0
    max_delay_rounds: int = 0
    duplicate_rate: float = 0.0
    edges: list[tuple[int, int]] | None = None
    metrics: EmulationMetrics = field(default_factory=EmulationMetrics)
    _rng: random.Random = field(init=False)
    _round: int = field(default=0, init=False)
    _in_flight: list[_InFlight] = field(default_factory=list, init=False)
    _offline: set[int] = field(default_factory=set, init=False)
    _groups: list[set[int]] | None = field(default=None, init=False)

    def __post_init__(self) -> None:
        if not 0.0 <= self.loss_rate < 1.0:
            raise ValueError("loss_rate must be in [0, 1)")
        if not 0.0 <= self.duplicate_rate <= 1.0:
            raise ValueError("duplicate_rate must be in [0, 1]")
        if self.max_delay_rounds < 0:
            raise ValueError("max_delay_rounds must be >= 0")
        self._rng = random.Random(self.seed)
        if self.edges is None:
            n = len(self.nodes)
            self.edges = [(i, (i + 1) % n) for i in range(n)] if n > 1 else []

    # -- topology / faults ---------------------------------------------------

    def partition(self, groups: list[set[int]]) -> None:
        """Split the network: offers crossing groups are dropped."""
        flat = [i for group in groups for i in group]
        if sorted(flat) != list(range(len(self.nodes))):
            raise ValueError("partition groups must cover every node once")
        self._groups = [set(g) for g in groups]

    def heal(self) -> None:
        """Remove any partition; gossip can cross the old boundary."""
        self._groups = None

    def set_offline(self, index: int) -> None:
        self._offline.add(index)

    def set_online(self, index: int) -> None:
        self._offline.discard(index)

    def _same_group(self, a: int, b: int) -> bool:
        if self._groups is None:
            return True
        return any(a in g and b in g for g in self._groups)

    # -- delivery --------------------------------------------------------------

    def inject(self, target_index: int, post: Post,
               delay_rounds: int = 0) -> None:
        """Queue one post delivery directly, modelling in-flight
        tampering.

        The post still lands through the real publish door, so a
        forged or altered post must be refused there. ``delay_rounds``
        of 0 or 1 lands at the end of the next step; 3 lands at the
        end of the third step from now.
        """
        self._inject(target_index, post, delay_rounds)

    def inject_encrypted(self, target_index: int,
                         envelope: EncryptedPost,
                         delay_rounds: int = 0) -> None:
        """Queue one envelope delivery directly, modelling in-flight
        tampering — the envelope twin of :meth:`inject`.

        The envelope still lands through the real
        ``publish_encrypted_status`` door, so a forged or altered
        envelope must be refused there. Only the envelope object
        travels; no key is involved, here or anywhere in the
        emulation. ``delay_rounds`` means the same as in
        :meth:`inject`.
        """
        self._inject(target_index, envelope, delay_rounds)

    def inject_tips(self, target_index: int, profile: TipProfile,
                    delay_rounds: int = 0) -> None:
        """Queue one tip-profile delivery directly, modelling
        in-flight tampering — the tip-profile twin of :meth:`inject`.

        The profile still lands through the real
        ``publish_tips_status`` door, so a forged or altered profile
        must be refused there. ``delay_rounds`` means the same as in
        :meth:`inject`.
        """
        self._inject(target_index, profile, delay_rounds)

    def inject_revocation(self, target_index: int,
                          statement: RevocationStatement,
                          delay_rounds: int = 0) -> None:
        """Queue one revocation delivery directly, modelling
        in-flight tampering — the revocation twin of :meth:`inject`.

        The statement still lands through the real
        ``publish_revocation_status`` door, so a forged or altered
        statement must be refused there. ``delay_rounds`` means the
        same as in :meth:`inject`.
        """
        self._inject(target_index, statement, delay_rounds)

    def inject_retract(self, target_index: int,
                       statement: RetractStatement,
                       delay_rounds: int = 0) -> None:
        """Queue one tombstone delivery directly, modelling
        in-flight tampering — the tombstone twin of :meth:`inject`.

        The statement still lands through the real
        ``publish_retract_status`` door, so a forged or altered
        tombstone must be refused there. ``delay_rounds`` means the
        same as in :meth:`inject`.
        """
        self._inject(target_index, statement, delay_rounds)

    def _inject(self, target_index: int, item: _Item,
                delay_rounds: int) -> None:
        if delay_rounds < 0:
            raise ValueError("delay_rounds must be >= 0")
        self._in_flight.append(_InFlight(
            self._round + max(0, delay_rounds - 1),
            self.nodes[target_index], item))

    def _deliver_due(self) -> None:
        due = [f for f in self._in_flight if f.deliver_round <= self._round]
        self._in_flight = [f for f in self._in_flight
                           if f.deliver_round > self._round]
        # Reordering: due deliveries land in shuffled order.
        self._rng.shuffle(due)
        for flight in due:
            item = flight.item
            if isinstance(item, EncryptedPost):
                status = flight.target.publish_encrypted_status(item)
            elif isinstance(item, TipProfile):
                status = flight.target.publish_tips_status(item)
            elif isinstance(item, RevocationStatement):
                status = flight.target.publish_revocation_status(item)
            elif isinstance(item, RetractStatement):
                status = flight.target.publish_retract_status(item)
            else:
                status = flight.target.publish_status(item)
            # The doors name outcomes differently — content doors
            # answer "new"/"present", statement doors "stored",
            # "present" for an exact revocation/tombstone replay,
            # and (for a stale different statement) "not_newer";
            # refusal is "refused"
            # at most doors, "denied" for an operator-deleted
            # envelope or tip profile, "pruned" for pruning memory —
            # but the meanings line up, and the metrics count the
            # meaning, not the word. A stale replay is present, not
            # invalid; only a verification failure is invalid.
            if status in ("new", "stored"):
                self.metrics.delivered_new += 1
            elif status in ("present", "not_newer"):
                self.metrics.delivered_present += 1
            elif status in ("refused", "denied", "pruned"):
                self.metrics.delivered_refused += 1
            elif status == "quota":
                self.metrics.delivered_quota += 1
            else:
                self.metrics.delivered_invalid += 1

    def _offer(self, src: int, dst: int, item: _Item) -> None:
        """One offer through the modelled network: offline,
        partition, loss, delay, and duplication apply to content and
        statements identically, drawn from the seeded RNG in the
        same order for every kind."""
        self.metrics.offered += 1
        if src in self._offline or dst in self._offline:
            self.metrics.dropped_offline += 1
            return
        if not self._same_group(src, dst):
            self.metrics.dropped_partition += 1
            return
        if self._rng.random() < self.loss_rate:
            self.metrics.dropped_loss += 1
            return
        delay = self._rng.randint(0, self.max_delay_rounds)
        self._in_flight.append(_InFlight(
            self._round + delay, self.nodes[dst], item))
        if self._rng.random() < self.duplicate_rate:
            self._in_flight.append(_InFlight(
                self._round + delay, self.nodes[dst], item))

    def _offer_statements(self, src: int, dst: int) -> None:
        """Offer the signed statements ``dst`` lacks, under the real
        gossip rules (see the class docstring). Only statements the
        source actually holds are considered, so a statement-free
        run makes no offers here and draws no RNG."""
        source, neighbour = self.nodes[src], self.nodes[dst]
        for author in source.tip_authors():
            profile = source.get_tips(author)
            if profile is None:
                continue
            if source.store.is_denied(profile.tid):
                # Deleted here: never advertised or sent, exactly as
                # in real gossip. (Deletion also removes the
                # profile, so this guards the restored-file corner.)
                continue
            held = neighbour.get_tips(author)
            if held is not None \
                    and profile.updated_at <= held.updated_at:
                continue  # newer-wins; equal is never sent
            self._offer(src, dst, profile)
        for author in source.revocation_authors():
            neighbour_slots = {
                st.kind: st.seq
                for st in neighbour.get_revocation_statements(author)}
            statements = sorted(
                source.get_revocation_statements(author),
                key=lambda st: st.kind)
            for statement in statements:
                if statement.seq <= neighbour_slots.get(
                        statement.kind, 0):
                    continue
                # A commit older than the neighbour's revoke still
                # passes this check when its own slot is empty or
                # lower: the committed-upgrade path.
                self._offer(src, dst, statement)
        for cid in source.retract_cids():
            if neighbour.get_retract(cid) is not None:
                continue
            statement = source.get_retract(cid)
            if statement is not None:
                # No denylist check: the tombstone is not the denied
                # content, and accepting it denied the CID here —
                # suppressing it would stop it propagating.
                self._offer(src, dst, statement)

    def step(self) -> None:
        """One gossip round: offer afresh, then land what is due.

        An offer made in round r with delay d lands at the end of
        round r + d, so delay 0 is same-round delivery. For each
        neighbour pair, posts are offered first, then envelopes,
        then statements; a neighbour that already holds an item is
        not offered it again (for statements, "holds" follows each
        kind's newer-wins rule — see the class docstring). A
        neighbour that deleted or pruned an item does not hold it,
        so it is re-offered and refused at its door — the production
        behaviour, counted in ``delivered_refused``. The same goes
        for a tip profile the neighbour operator-deleted: it is
        re-offered (the denylist is never gossiped, so the offerer
        cannot know) and refused at the door.
        """
        neighbours: dict[int, list[int]] = {i: [] for i in range(len(self.nodes))}
        for a, b in self.edges:
            neighbours[a].append(b)
            neighbours[b].append(a)
        for src, dsts in neighbours.items():
            for dst in dsts:
                for post in self.nodes[src].list_posts():
                    if self.nodes[dst].store.has(post.cid):
                        continue
                    self._offer(src, dst, post)
                for cid in self.nodes[src].encrypted_cids():
                    if self.nodes[src].store.refuses(cid):
                        # Deleted/pruned here: never advertised or
                        # sent, exactly as in real gossip. (Deletion
                        # and pruning also remove the envelope, so
                        # this guards the restored-file corner.)
                        continue
                    if self.nodes[dst].get_encrypted(cid) is not None:
                        continue
                    envelope = self.nodes[src].get_encrypted(cid)
                    if envelope is not None:
                        self._offer(src, dst, envelope)
                self._offer_statements(src, dst)
        self._deliver_due()
        self._round += 1
        self.metrics.rounds = self._round

    # -- convergence -----------------------------------------------------------

    def held_cids(self, index: int) -> set[str]:
        """Post CIDs and envelope CIDs this node holds, together.

        The prefixes keep the kinds apart (``cs1-…`` vs
        ``cs1-enc-…``), so one set accounts for both without
        ambiguity. Statements are accounted separately, in
        :meth:`held_statement_ids`: a tombstone is not content, and
        folding it in here would hide the retracted post's
        disappearance behind the tombstone's arrival.
        """
        node = self.nodes[index]
        return ({p.cid for p in node.list_posts()}
                | set(node.encrypted_cids()))

    def held_statement_ids(self, index: int) -> set[str]:
        """Signed-statement IDs this node holds, together.

        Tip-profile TIDs (``cs1-tip-…``), revocation RIDs
        (``cs1-rev-…``), and retract-tombstone RIDs (``cs1-ret-…``);
        the prefixes keep the kinds apart, so one set accounts for
        all three. A tip profile this node has operator-denied is
        not counted as held (it is never advertised either — see
        :meth:`step`); revocations and tombstones have no such
        suppression.
        """
        node = self.nodes[index]
        ids: set[str] = set()
        for author in node.tip_authors():
            profile = node.get_tips(author)
            if profile is not None \
                    and not node.store.is_denied(profile.tid):
                ids.add(profile.tid)
        for author in node.revocation_authors():
            for statement in node.get_revocation_statements(author):
                ids.add(statement.rid)
        for cid in node.retract_cids():
            statement = node.get_retract(cid)
            if statement is not None:
                ids.add(statement.rid)
        return ids

    def converged(self, expected: set[str] | None = None,
                  expected_statements: set[str] | None = None) -> bool:
        """True when every online node holds every expected item.

        ``expected`` defaults to the union of the content (posts and
        envelopes) any node holds; ``expected_statements`` defaults
        to the union of the statement IDs any node holds. Pass
        either explicitly when a node legitimately refuses an item
        (operator denylist): that node will never hold it, by
        design. Pass ``expected_statements=set()`` to check content
        alone.

        Two interactions to know about, both by design. A retracted
        post disappears as its tombstone spreads, so the default
        content union legitimately shrinks: convergence then means
        the post is gone everywhere the tombstone has reached and
        the tombstone itself has converged — assert the
        disappearance directly (``held_cids`` / ``post_count``) and
        pin the tombstone with ``expected_statements`` when that is
        the claim. Likewise a newer tip profile (or revocation
        statement) replaces the older one slot by slot, so the
        default statement union only settles once every node holds
        the same version; pin the target TID/RID explicitly to say
        which version must win.
        """
        if expected is None:
            expected = set()
            for i in range(len(self.nodes)):
                expected |= self.held_cids(i)
        if expected_statements is None:
            expected_statements = set()
            for i in range(len(self.nodes)):
                expected_statements |= self.held_statement_ids(i)
        return all(
            expected <= self.held_cids(i)
            and expected_statements <= self.held_statement_ids(i)
            for i in range(len(self.nodes)) if i not in self._offline)

    def run_until_converged(
            self, max_rounds: int = 100,
            expected: set[str] | None = None,
            expected_statements: set[str] | None = None) -> int | None:
        """Step until converged; return rounds used, or None if not."""
        for used in range(1, max_rounds + 1):
            self.step()
            if self.converged(expected, expected_statements):
                return used
        return None
