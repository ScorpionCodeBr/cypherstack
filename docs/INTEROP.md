# Cross-implementation interop

`docs/SPEC.md` §2.1 requires the Python and TypeScript implementations
to produce byte-identical canonical forms, so a post created in one
verifies in the other. This page documents how that is tested — the
two implementations could otherwise drift apart silently.

## Fixtures

Two committed fixtures, both created from the same fixed test seed
(bytes `0x00`–`0x1f`) at the same fixed `created_at` (`1765171200`):

| File | Created by | CID |
| --- | --- | --- |
| `tests/fixtures/interop-post.json` | Python (`cypherstack/post.py`) | `cs1-d37e34786cf6a4c5ef2f1d7ad01bc04e9187bb1ad30cdd0aaf6c3167ea3221b3` |
| `tests/fixtures/interop-post-typescript.json` | TypeScript (`frontend/src/lib/crypto.ts`) | `cs1-1424448034aeeff4fb5b383f12b832a9dbfaafe7485f924067e61afb6ccdd967` |

Both bodies contain non-ASCII text ("Café, naïve façade — … üñïçødé").
That is deliberate: Python serialises with unescaped UTF-8
(`ensure_ascii=False`) and TypeScript with `JSON.stringify`, and a
difference in escaping would show up here first.

The seed is public test data, not a real identity. Never use it to
publish anything.

## What the check proves

`scripts/interop_check.py` (run it with
`.venv/bin/python scripts/interop_check.py`) proves, in both directions:

1. A post created by Python verifies in TypeScript:
   `verifyPost` returns `true` and `computeCid` returns the same CID.
2. A tampered copy of that post is rejected by TypeScript.
3. A post created by TypeScript verifies in Python:
   `Post.verify()` returns `True` and the recomputed CID matches.
4. Regenerating both fixtures produces byte-identical files, so the
   committed fixtures stay in sync with the code.

The TypeScript side runs against the real frontend module: the script
compiles `frontend/src/lib/crypto.ts` with the project's own `tsc`
into a temporary directory (cleaned up afterwards) and drives it with
`scripts/interop_harness.mjs`. No copy of the crypto code is tested —
the same file the frontend ships.

## Running it

```sh
# Full check (needs node + `npm ci` in frontend/)
.venv/bin/python scripts/interop_check.py

# As part of the test suite (skips the Node step if node is missing)
.venv/bin/python -m pytest tests/test_interop.py -v
```

CI runs the check in a dedicated `interop` job
(`.github/workflows/ci.yml`) with Python and Node both installed.

## If the check fails

A failure means the canonical forms drifted. Look first at:

- `cypherstack/post.py` `canonical_bytes` vs
  `frontend/src/lib/crypto.ts` `canonicalBytes` (key sorting,
  whitespace, non-ASCII escaping);
- the signed bytes: both sides sign the UTF-8 bytes of the CID
  (`SPEC.md` §4), not the post body;
- the fields covered by the hash: all post fields except `cid` and
  `signature` (`SPEC.md` §2.1).

Fix the drift in the implementation, never by editing a fixture to
match — the fixtures are the evidence, not the thing under test.
