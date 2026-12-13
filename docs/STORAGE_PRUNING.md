# Storage Pruning Policy

A volunteer node is a librarian, not a data center. Text posts are
tiny — a few MB per thousand — but a node that runs forever still
grows forever, and an operator on a Raspberry Pi should not have to
choose between keeping the commons alive and running out of disk.

This document describes the pruning policy implemented in v0.2
(`cypherstack/pruning.py`, wired into `ContentStore` and
`VolunteerNode`). It is deliberately boring: local, opt-in, and
archival.

## Principles

1. **Nothing is pruned unless the operator asks for it.** The
   default policy keeps everything, as in v0.1. Pruning is configured
   on the command line when the node starts — it is never silent and
   never automatic.
2. **Pruning is local, never network-wide.** It deletes posts from
   *this node's* disk only. Every other node that replicated the post
   keeps its copy; a post survives as long as one copy survives
   anywhere. There is no delete button that works across the network,
   and pruning does not create one.
3. **Archive first, delete second.** Before anything is deleted it
   can be written to a community archive (see below), so a pruned
   post is not lost — it moves from hot storage to cold storage.
4. **Pins are absolute.** A pinned post or a pinned author is never
   pruned, whatever the limits say. An operator who cares about a
   particular author or post can keep them forever.
5. **Honesty.** A node that prunes says so: its `/info` endpoint
   reports the policy (`max_posts`, `max_bytes`, `max_age_seconds`,
   pin counts), so readers and authors know this node is not an
   archive. An operator who sets an expiry should say so publicly.

## The policy

`PrunePolicy` has three optional limits. Any combination may be set;
a policy with no limits prunes nothing.

| Limit | Meaning |
| ----- | ------- |
| `max_age_seconds` | Opt-in expiry: drop posts older than this. Off by default. |
| `max_posts` | Keep at most this many posts. Oldest first out. |
| `max_bytes` | Keep total stored bytes under this budget. Oldest first out. |

When several limits apply, the **union** of their selections is
pruned, oldest first. Within a limit, pinned posts are skipped and
newer posts are kept in preference to older ones. Pinned posts count
toward the count and byte totals but are never dropped — so a store
full of pins can exceed its budget. That is the operator's explicit
choice, not a bug.

## Community archives

An archive is a plain JSON-lines file: a header line
(`{"archive": "cypherstack-archive/1", ...}`), then one verified
post per line. It is untrusted input like any peer's gossip — reading
one verifies every post and skips malformed or forged lines.

- `write_archive(posts, path)` appends verified posts to an archive.
- `read_archive(path)` returns the verified posts in an archive.
- `restore_archive(store, path)` re-imports an archive into a store.
  Posts already held are a no-op (content addressing).

The intended shape is social, not technical: archive volunteers keep
cold copies of the commons — a directory of dated `.jsonl` files,
shared by whatever channel works — so that a small node can prune
freely and the network still never forgets. `scripts/run_node.py
--archive-dir` writes one archive file per day
(`archive-YYYY-MM-DD.jsonl`) and archives every pruned post into it
before deleting it.

## Running a node with pruning

```bash
# Keep at most 10,000 posts, drop anything older than a year,
# never prune posts by this author, archive everything first.
.venv/bin/python scripts/run_node.py --name my-node --port 8777 \
    --max-posts 10000 --max-age-days 365 \
    --pin-author <author public key hex> \
    --archive-dir ./archive
```

Pruning runs once at startup and after every gossip round, so a node
that receives a flood of posts converges back under its budget within
one round. Pruned CIDs are remembered persistently (the `pruned` set
in `denylist.json`, see `docs/DELETION.md`), so the next gossip round
does not simply download them again — without that memory, pruning on
a connected node oscillated instead of bounding disk (adversarial
review 2026-12-09, finding C2). Restoring a community archive, or
`forget_pruned`, lifts the memory; gossip cannot. Other flags: `--max-bytes-mb`, `--pin-cid` (repeatable),
`--pin-author` (repeatable).

## What pruning is not

- **Not moderation.** Pruning removes by age, count, or size — never
  by content, author reputation, or keyword. Readers filter their own
  feeds (see `docs/ARCHITECTURE.md`); operators curate only their
  own disk, and only by the mechanical rules above.
- **Not a takedown.** A pruned post survives on every other node
  that holds it, and in every community archive that recorded it.
- **Not a substitute for archives.** A network where every node sets
  a 30-day expiry and nobody archives is a network with a 30-day
  memory. Run an archive node — or volunteer as one — if you want the
  commons to last.
