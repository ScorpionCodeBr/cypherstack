"""Multi-node network emulation on one machine.

This is the field test that is possible without a field: several real
``VolunteerNode`` objects gossip through a modelled network that can
drop, delay, reorder, and duplicate deliveries, split into partitions
that later heal, and take nodes offline and bring them back. Every
delivery lands through the node's real ``publish_status`` door, so
signature verification, the operator denylist, and duplicate
suppression are the production code paths, not stand-ins.

What this proves: convergence, propagation across hops, behaviour
under partition and healing, and that deleted or forged posts do not
come back through gossip — under the modelled conditions, with a
fixed seed, reproducibly.

What this does NOT prove: anything about real networks, real
hardware, a real adversary, real scale, Tor, TLS, or timing on the
open internet. The transport here is in-process delivery of post
objects; the HTTP/WebSocket wire paths have their own tests. An
emulation result is evidence about the gossip logic, never a claim
that the network has been run for real. See ``docs/EMULATION.md``.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from .node import VolunteerNode
from .post import Post


@dataclass
class EmulationMetrics:
    """Counters for one emulation run, all honestly labelled."""

    rounds: int = 0
    offered: int = 0            # post offers considered for delivery
    dropped_partition: int = 0  # offers blocked by a partition
    dropped_loss: int = 0       # offers dropped by modelled loss
    dropped_offline: int = 0    # offers to/from an offline node
    delivered_new: int = 0      # deliveries stored as new posts
    delivered_present: int = 0  # deliveries already held (duplicates)
    delivered_refused: int = 0  # deliveries refused (denylist/pruned)
    delivered_invalid: int = 0  # deliveries failing verification


@dataclass
class _InFlight:
    deliver_round: int
    target: VolunteerNode
    post: Post


@dataclass
class EmulatedNetwork:
    """A deterministic modelled network over real volunteer nodes.

    ``edges`` lists undirected neighbour pairs by node index; the
    default is a ring, so propagation must genuinely hop. Loss,
    delay, reordering, and duplication are drawn from ``seed``, so a
    run is exactly reproducible. Gossip is pull-by-offer: each round,
    every online node offers each neighbour the posts that neighbour
    lacks; offers repeat next round, which is what makes loss
    survivable — exactly the property real gossip relies on.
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
        """Queue one delivery directly, modelling in-flight tampering.

        The post still lands through the real publish door, so a
        forged or altered post must be refused there. ``delay_rounds``
        of 0 or 1 lands at the end of the next step; 3 lands at the
        end of the third step from now.
        """
        if delay_rounds < 0:
            raise ValueError("delay_rounds must be >= 0")
        self._in_flight.append(_InFlight(
            self._round + max(0, delay_rounds - 1),
            self.nodes[target_index], post))

    def _deliver_due(self) -> None:
        due = [f for f in self._in_flight if f.deliver_round <= self._round]
        self._in_flight = [f for f in self._in_flight
                           if f.deliver_round > self._round]
        # Reordering: due deliveries land in shuffled order.
        self._rng.shuffle(due)
        for flight in due:
            status = flight.target.publish_status(flight.post)
            if status == "new":
                self.metrics.delivered_new += 1
            elif status == "present":
                self.metrics.delivered_present += 1
            elif status == "refused":
                self.metrics.delivered_refused += 1
            else:
                self.metrics.delivered_invalid += 1

    def step(self) -> None:
        """One gossip round: offer afresh, then land what is due.

        An offer made in round r with delay d lands at the end of
        round r + d, so delay 0 is same-round delivery.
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
                    self.metrics.offered += 1
                    if src in self._offline or dst in self._offline:
                        self.metrics.dropped_offline += 1
                        continue
                    if not self._same_group(src, dst):
                        self.metrics.dropped_partition += 1
                        continue
                    if self._rng.random() < self.loss_rate:
                        self.metrics.dropped_loss += 1
                        continue
                    delay = self._rng.randint(0, self.max_delay_rounds)
                    self._in_flight.append(_InFlight(
                        self._round + delay, self.nodes[dst], post))
                    if self._rng.random() < self.duplicate_rate:
                        self._in_flight.append(_InFlight(
                            self._round + delay, self.nodes[dst], post))
        self._deliver_due()
        self._round += 1
        self.metrics.rounds = self._round

    # -- convergence -----------------------------------------------------------

    def held_cids(self, index: int) -> set[str]:
        return {p.cid for p in self.nodes[index].list_posts()}

    def converged(self, expected: set[str] | None = None) -> bool:
        """True when every online node holds every expected post.

        ``expected`` defaults to the union of what any node holds.
        Pass it explicitly when a node legitimately refuses a post
        (operator denylist): that node will never hold it, by design.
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
