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
- inject a tampered post, encrypted envelope, tip profile,
  revocation statement, or retract tombstone in flight.

Plain posts, encrypted envelopes, and the three signed statement
kinds — tip profiles, key-revocation statements, and author retract
tombstones — gossip alike: each round, a node offers each neighbour
the posts and envelopes (by CID — `cs1-…` for a post, `cs1-enc-…`
for an envelope) that neighbour lacks, then the statements that
neighbour lacks, through the same loss, delay, duplication,
partition, and offline modelling. Statement offers follow the real
gossip rules, not a simplified copy:

- a tip profile only when the neighbour lacks that author or holds
  a strictly older `updated_at` (newer-wins; an equal timestamp is
  never sent), and never when the offering node has itself denied
  that TID;
- a revocation statement only when the neighbour's `(author, kind)`
  slot holds a lower `seq` or is empty — so a pre-commitment older
  than the neighbour's revoke is still offered when its own slot is
  empty or lower, which is how a late commit upgrades an uncommitted
  rotation to committed;
- a retract tombstone only when the neighbour lacks a tombstone for
  that CID. The local denylist does not suppress tombstones:
  accepting one for a held post denies that CID locally, so
  suppressing denied CIDs would stop nearly every tombstone from
  propagating. Denied *content* is still never offered.

Envelopes travel as envelope objects only — ciphertext, title, and
tags; the decryption key is never part of an envelope and never
enters the emulation. Every delivery lands through the node's real
door (`publish_status` for a post, `publish_encrypted_status` for an
envelope, `publish_tips_status` for a tip profile,
`publish_revocation_status` for a revocation statement,
`publish_retract_status` for a tombstone), so signature verification,
the operator denylist, pruned-content memory, the anti-spam quota,
newer-wins replacement, the revocation terminal rules, and duplicate
suppression under test are the production code paths. The run
metrics count every kind together — a mixed run reports combined
totals, not a per-kind breakdown — classified by what the door
answered: stored as new, already known or stale replay (present,
not invalid), refused (denied, terminal, author mismatch), quota,
or verification failure (invalid). Convergence accounting is
likewise split honestly: `held_cids()` covers content,
`held_statement_ids()` covers statement IDs (`cs1-tip-…`,
`cs1-rev-…`, `cs1-ret-…`), and `converged()` checks both — so a
retracted post's disappearance is visible as content shrinking
while its tombstone converges, instead of the two cancelling out.
Runs are deterministic: the same seed reproduces the same run,
counter for counter, and a run holding no statements draws the
seeded RNG exactly as it did before statements gossiped here. Run
the scenario yourself:

```sh
python scripts/emulate.py
python -m pytest tests/test_emulation.py -v   # 25 tests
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
- a post altered in flight fails verification at the door;
- encrypted envelopes converge the same way: hop by hop across a
  ring, blocked by a partition and converging when it heals, and
  through heavy loss by re-offering — with no key involved, since
  only the sealed envelope travels;
- an operator-deleted envelope does not resurrect when a partition
  heals, and an envelope whose ciphertext is altered in flight
  fails verification at the door (the node never decrypts, so it
  needs no key to refuse it);
- posts and envelopes published together converge together, with
  one convergence check accounting for both kinds of CID;
- the signed statements converge the same way, hop by hop across a
  ring and through loss, delay, and duplication — a tip profile, a
  revocation statement, and a tombstone published to one node end
  up held by every node, with duplicated deliveries absorbed as
  already known, never counted invalid;
- a partition blocks a revocation and a tombstone at its boundary
  (the far side keeps serving the post and sees an active key),
  and healing it converges both: the retracted post is gone
  everywhere, re-offering it is refused at the door, and every
  node reports the key rotated;
- a newer tip profile replaces the older one across hops, and a
  stale replay of the older profile is absorbed without rolling
  any node back;
- a pre-commitment that gossips in late, after a partition heals,
  upgrades an uncommitted rotation to committed on every node —
  the commit is older than the revoke, and is offered anyway
  because its own slot was empty;
- a forged or altered statement of each kind, injected in flight,
  fails verification at the door, is never stored, and therefore
  never propagates;
- a tip profile whose TID the offering node has denied is never
  advertised or sent, and a node that operator-deleted a TID
  refuses the profile at its door when gossip offers it.

## What this does not prove

- Anything about real networks: NATs, firewalls, ISPs, Tor circuit
  behaviour, TLS handshakes, or internet timing. The transport here
  is in-process delivery of post, envelope, and statement objects;
  the HTTP and WebSocket wire paths have their own tests, also on
  one machine. In particular, statement gossip here mirrors the
  wire gossip *rules* (who is offered what), but it does not
  exercise the wire encoding, summary parsing, or per-session caps
  — those are covered by the HTTP/WebSocket gossip tests, not by
  this emulation.
- Anything about real hardware, real scale (the tests run 1–6
  nodes), or a real adversary adapting to the protocol. A forged
  statement injected here is one altered object, not an adversary
  choosing statements adaptively (for example racing a thief's
  revocation against the author's — see `docs/REVOCATION.md` for
  that limit, which emulation does not remove).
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
