# Storage Pruning Policy

A volunteer node is a librarian, not a data center. Text posts are
tiny — a few MB per thousand — but encrypted envelopes are not (up
to ~1 MiB of ciphertext each), and a node that runs forever still
grows forever. An operator on a Raspberry Pi should not have to
choose between keeping the commons alive and running out of disk,
so one policy bounds plain posts and encrypted envelopes together.

This document describes the pruning policy implemented in v0.2
(`cypherstack/pruning.py`, wired into `ContentStore` and
`VolunteerNode`). It is deliberately boring: local, opt-in, and
archival.

## Principles

1. **Nothing is pruned unless the operator asks for it.** The
   default policy keeps everything, as in v0.1. Pruning is configured
   on the command line when the node starts — it is never silent and
   never automatic.
2. **Pruning is local, never network-wide.** It deletes items from
   *this node's* disk only. Every other node that replicated the
   item keeps its copy; an item survives as long as one copy
   survives anywhere. There is no delete button that works across
   the network, and pruning does not create one.
3. **Archive first, delete second.** Before an item — plain post
   or encrypted envelope — is deleted it can be written to a
   community archive (see below), so a pruned item is not lost: it
   moves from hot storage to cold storage. An archived envelope is
   ciphertext only; the archive never contains a decryption key
   (the node never sees one), so cold storage leaks nothing the
   network did not already carry.
4. **Pins are absolute — and validated before they are believed.**
   A pinned item (a post CID or an envelope CID, `--pin-cid`) or a
   pinned author is never pruned, whatever the limits say. An
   operator who cares about a particular author or item can keep
   them forever. A pin that can never match — a character lost in
   a paste, a tip-profile or revocation ID (kinds pruning never
   touches), an author key given as a CID — is a startup error,
   never a pin counted in `/info` while the item it meant to keep
   is deleted; capitals and stray whitespace normalize away, so
   another spelling of a pin is the same pin. Limits: a
   well-formed pin for content this node does not hold yet stays
   legal (pinning ahead of arrival is the point), so a well-formed
   but wrong CID still protects nothing.
5. **Honesty.** A node that prunes says so: its `/info` endpoint
   reports the policy (`max_posts`, `max_bytes`, `max_age_seconds`,
   pin counts), the pruned counts (`pruned_posts`,
   `pruned_encrypted`), and `disk_bytes` across posts and
   envelopes, so readers and authors know this node is not an
   archive. An operator who sets an expiry should say so publicly.

## The policy

`PrunePolicy` has three optional limits. Any combination may be set;
a policy with no limits prunes nothing.

| Limit | Meaning |
| ----- | ------- |
| `max_age_seconds` | Opt-in expiry: drop items older than this. Off by default. |
| `max_posts` | Keep at most this many items in total — plain posts plus encrypted envelopes (the name predates envelopes). Oldest first out. |
| `max_bytes` | Keep total stored JSON bytes, posts plus envelopes, under this budget. Oldest first out. |

The budget is unified: a flood of envelopes cannot grow the disk
past a cap set for posts, and a large envelope is sacrificed
before newer small posts when it is the oldest item. Age is
measured from node-observed `first_seen` receipt time for both
kinds, never the author-asserted `created_at` (see
`docs/RELIABLE_TIME.md`), and oldest-first ordering uses effective
time across both kinds.

When several limits apply, the **union** of their selections is
pruned, oldest first. Within a limit, pinned items are skipped and
newer items are kept in preference to older ones. Pinned items
count toward the count and byte totals but are never dropped — so
a node full of pins can exceed its budget. That is the operator's
explicit choice, not a bug.

## Community archives

An archive is a plain JSON-lines file: a header line
(`{"archive": "cypherstack-archive/1", ...}`), then one verified
document per line — a plain post (`cs1-…`) or an encrypted envelope
(`cs1-enc-…`, ciphertext only), told apart by CID prefix. The format
string is unchanged from the posts-only era: an older reader skips
envelope lines as unverified non-posts. It is untrusted input like
any peer's gossip — reading one verifies every document and skips
malformed or forged lines.

- `write_archive(items, path)` appends verified posts/envelopes.
- `read_archive(path)` returns the verified plain posts;
  `read_archive_envelopes(path)` the verified envelopes.
- `restore_archive(store, path)` re-imports the plain posts into a
  store; `VolunteerNode.restore_archive(path)` re-imports both
  kinds into a node. Items already held are a no-op (content
  addressing), restoring lifts the pruned memory for what it
  brings back, and it never lifts an operator deletion.

The intended shape is social, not technical: archive volunteers keep
cold copies of the commons — a directory of dated `.jsonl` files,
shared by whatever channel works — so that a small node can prune
freely and the network still never forgets. `scripts/run_node.py
--archive-dir` writes one archive file per day
(`archive-YYYY-MM-DD.jsonl`) and archives every pruned item, post
or envelope, into it before deleting it.

## Running a node with pruning

```bash
# Keep at most 10,000 items (posts + envelopes), drop anything
# older than a year,
# never prune posts by this author, archive everything first.
.venv/bin/python scripts/run_node.py --name my-node --port 8777 \
    --max-posts 10000 --max-age-days 365 \
    --pin-author <author public key hex> \
    --archive-dir ./archive
```

Pruning runs once at startup and after every gossip round, so a node
that receives a flood of posts or envelopes converges back under its
budget within one round. Pruned CIDs — post and envelope alike —
are remembered persistently (the `pruned` set in `denylist.json`,
see `docs/DELETION.md`), recorded before any file is unlinked, so
the next gossip round does not simply download them again (HTTP
gossip does not even fetch a pruned envelope) and direct
republication is refused — without that memory, pruning on a
connected node oscillated instead of bounding disk (adversarial
review 2026-12-09, finding C2). Restoring a community archive, or
`forget_pruned` (either kind), lifts the memory; gossip cannot. Other flags: `--max-bytes-mb`, `--pin-cid` (repeatable),
`--pin-author` (repeatable).

## What pruning is not

- **Not moderation.** Pruning removes by age, count, or size — never
  by content, author reputation, or keyword. Readers filter their own
  feeds (see `docs/ARCHITECTURE.md`); operators curate only their
  own disk, and only by the mechanical rules above.
- **Not a takedown.** A pruned item survives on every other node
  that holds it, and in every community archive that recorded it.
- **Not a substitute for archives.** A network where every node sets
  a 30-day expiry and nobody archives is a network with a 30-day
  memory. Run an archive node — or volunteer as one — if you want the
  commons to last.
