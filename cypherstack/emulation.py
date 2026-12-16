"""Multi-node network emulation on one machine.

This is the field test that is possible without a field: several real
``VolunteerNode`` objects gossip through a modelled network that can
drop, delay, reorder, and duplicate deliveries, split into partitions
that later heal, and take nodes offline and bring them back. Plain
posts and encrypted envelopes gossip alike. Every delivery lands
through the node's real door — ``publish_status`` for a post,
``publish_encrypted_status`` for an envelope — so signature
verification, the operator denylist, pruned-content memory, the
anti-spam quota, and duplicate suppression are the production code
paths, not stand-ins. Envelopes travel as envelope objects only:
ciphertext, title, and tags. The decryption key is never part of an
envelope and never enters the emulation.

What this proves: convergence, propagation across hops, behaviour
under partition and healing, and that deleted or forged posts and
envelopes do not come back through gossip — under the modelled
conditions, with a fixed seed, reproducibly.

What this does NOT prove: anything about real networks, real
hardware, a real adversary, real scale, Tor, TLS, or timing on the
open internet. The transport here is in-process delivery of post
and envelope objects; the HTTP/WebSocket wire paths have their own
tests. An emulation result is evidence about the gossip logic,
never a claim that the network has been run for real. See
``docs/EMULATION.md``.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from .encrypted import EncryptedPost
from .node import VolunteerNode
from .post import Post


@dataclass
class EmulationMetrics:
    """Counters for one emulation run, all honestly labelled.

    The counters cover posts and encrypted envelopes together: an
    offer or delivery of either kind increments the same counter, so
    a mixed run reports combined totals, not a per-kind breakdown.
    (In a post-only run the numbers are exactly what they were
    before envelopes gossiped here.) The one counter added with
    envelope gossip is ``delivered_quota``: both doors can answer
    "quota" when the local anti-spam admission refuses new content,
    and that outcome used to fall into ``delivered_invalid`` for
    posts — it is now counted as what it is, for both kinds.
    """

    rounds: int = 0
    offered: int = 0            # offers considered for delivery
    dropped_partition: int = 0  # offers blocked by a partition
    dropped_loss: int = 0       # offers dropped by modelled loss
    dropped_offline: int = 0    # offers to/from an offline node
    delivered_new: int = 0      # deliveries stored as new content
    delivered_present: int = 0  # deliveries already held (duplicates)
    delivered_refused: int = 0  # refused: denylist/pruned/tombstone
    delivered_quota: int = 0    # refused by the anti-spam quota
    delivered_invalid: int = 0  # deliveries failing verification


@dataclass
class _InFlight:
    deliver_round: int
    target: VolunteerNode
    item: Post | EncryptedPost


@dataclass
class EmulatedNetwork:
    """A deterministic modelled network over real volunteer nodes.

    ``edges`` lists undirected neighbour pairs by node index; the
    default is a ring, so propagation must genuinely hop. Loss,
    delay, reordering, and duplication are drawn from ``seed``, so a
    run is exactly reproducible. Gossip is pull-by-offer: each round,
    every online node offers each neighbour the posts and encrypted
    envelopes that neighbour lacks (by CID — ``cs1-…`` for a post,
    ``cs1-enc-…`` for an envelope, so the two kinds never collide);
    offers repeat next round, which is what makes loss survivable —
    exactly the property real gossip relies on.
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

    def _inject(self, target_index: int, item: Post | EncryptedPost,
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
            if isinstance(flight.item, EncryptedPost):
                status = flight.target.publish_encrypted_status(
                    flight.item)
            else:
                status = flight.target.publish_status(flight.item)
            # The two doors name refusal differently — a post door
            # answers "refused", an envelope door "denied" (operator
            # deletion) or "pruned" (pruning memory) — but all three
            # mean this node will not hold the content, by design.
            if status == "new":
                self.metrics.delivered_new += 1
            elif status == "present":
                self.metrics.delivered_present += 1
            elif status in ("refused", "denied", "pruned"):
                self.metrics.delivered_refused += 1
            elif status == "quota":
                self.metrics.delivered_quota += 1
            else:
                self.metrics.delivered_invalid += 1

    def _offer(self, src: int, dst: int,
               item: Post | EncryptedPost) -> None:
        """One offer through the modelled network: offline,
        partition, loss, delay, and duplication apply to posts and
        envelopes identically, drawn from the seeded RNG in the same
        order for both kinds."""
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

    def step(self) -> None:
        """One gossip round: offer afresh, then land what is due.

        An offer made in round r with delay d lands at the end of
        round r + d, so delay 0 is same-round delivery. Posts are
        offered first, then envelopes, for each neighbour pair; a
        neighbour that already holds an item (by CID) is not offered
        it again. A neighbour that deleted or pruned an item does
        not hold it, so it is re-offered and refused at its door —
        the production behaviour, counted in ``delivered_refused``.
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
        self._deliver_due()
        self._round += 1
        self.metrics.rounds = self._round

    # -- convergence -----------------------------------------------------------

    def held_cids(self, index: int) -> set[str]:
        """Post CIDs and envelope CIDs this node holds, together.

        The prefixes keep the kinds apart (``cs1-…`` vs
        ``cs1-enc-…``), so one set accounts for both without
        ambiguity.
        """
        node = self.nodes[index]
        return ({p.cid for p in node.list_posts()}
                | set(node.encrypted_cids()))

    def converged(self, expected: set[str] | None = None) -> bool:
        """True when every online node holds every expected item.

        ``expected`` defaults to the union of what any node holds
        (posts and envelopes). Pass it explicitly when a node
        legitimately refuses an item (operator denylist): that node
        will never hold it, by design.
        """
        if expected is None:
            expected = set()
            for i in range(len(self.nodes)):
                expected |= self.held_cids(i)
        return all(
            expected <= self.held_cids(i)
            for i in range(len(self.nodes)) if i not in self._offline)

    def run_until_converged(self, max_rounds: int = 100,
                            expected: set[str] | None = None) -> int | None:
        """Step until converged; return rounds used, or None if not."""
        for used in range(1, max_rounds + 1):
            self.step()
            if self.converged(expected):
                return used
        return None
