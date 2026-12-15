# Multi-node emulation

CypherStack has no field test and, by the maintainer's decision, will
not get one with real hardware before v1.0. What it has instead is
this: several real `VolunteerNode` objects on one machine, gossiping
through a modelled network (`cypherstack/emulation.py`) that can

- drop deliveries (loss rate, drawn from a fixed seed),
- delay them by whole gossip rounds,
- reorder deliveries that land in the same round,
- duplicate them,
- split the network into partitions that later heal,
- take nodes offline and bring them back,
- inject a tampered post in flight.

Every delivery lands through the node's real `publish_status` door,
so signature verification, the operator denylist, and duplicate
suppression under test are the production code paths. Runs are
deterministic: the same seed reproduces the same run, counter for
counter. Run the scenario yourself:

```sh
python scripts/emulate.py
python -m pytest tests/test_emulation.py -v   # 11 tests
```

## What this proves

Under the modelled conditions, reproducibly:

- a post published to one node converges across a ring topology,
  hop by hop, with no central anything;
- a partition stops propagation at its boundary, each side keeps
  converging internally, and healing the partition converges the
  whole network;
- heavy loss (50% in the test) still converges, because gossip
  re-offers what a neighbour lacks every round;
- delay postpones delivery without losing it; duplicates and
  reordering are absorbed without corruption;
- an offline node misses posts and catches up when it returns;
- if the origin node dies after the first hop, the rest of the
  network still converges from the surviving copies;
- an operator-deleted post does not resurrect when a partition
  heals — the deleting node refuses it forever, by design, while
  every other node keeps its copy;
- a post altered in flight fails verification at the door.

## What this does not prove

- Anything about real networks: NATs, firewalls, ISPs, Tor circuit
  behaviour, TLS handshakes, or internet timing. The transport here
  is in-process delivery of post objects; the HTTP and WebSocket
  wire paths have their own tests, also on one machine.
- Anything about real hardware, real scale (the tests run 2–6
  nodes), or a real adversary adapting to the protocol.
- That anyone runs a node. Emulation is evidence about the gossip
  logic, never a claim of adoption.

The internal adversarial review that accompanies this milestone is
likewise not an independent third-party review: it was done by a
separate agent that did not write the code under review, which
catches a different class of mistake than self-review, but it
shares the builder's organisation and model, and therefore possibly
its blind spots. That limit is recorded here and in
`docs/EXTERNAL_REVIEW.md`; it does not block v1.0, and it is not
hidden either.
