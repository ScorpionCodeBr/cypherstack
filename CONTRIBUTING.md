# Contributing to CypherStack

Thank you for helping build a publishing network no one can shut down.
There is no permission process here — that is the point. Pick something
below and start.

**Volunteer project — no bounties.** Contributions are voluntary.
The project does not pay rewards or bounties to developers or to any
other contributors, in any currency, and no payment is promised for
a merged contribution.

## Ways to contribute

- **Run a volunteer node.** The network needs many small nodes more
  than a few big ones. See `docs/DECENTRALIZED_DB.md` §6.
- **Write code.** The Python reference library (`cypherstack/`), the
  React frontend (`frontend/src/`), and the node scripts (`scripts/`).
- **Break the protocol.** Try to forge a post, to censor a reader, to
  de-anonymise an author. If you succeed, report it (see `SECURITY.md`)
  — you just made the network stronger.
- **Write docs.** Clear English is a feature. All project text stays
  in English — code, docs, and UI alike.
- **Test and review.** Run the demo, run the tests, open an issue when
  something is unclear or wrong.

## Getting started

```bash
git clone https://github.com/ScorpionCodeBr/cypherstack.git
cd cypherstack
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest tests/ -v
.venv/bin/python scripts/demo.py
cd frontend && npm install && npm run build
```

## Rules for contributions

1. **Everything in English.** Code, comments, docstrings, docs, UI
   strings, error messages, commit messages. No exceptions.
2. **Tests must pass.** Add a test for every behavior change and run
   the full suite before opening a pull request:
   `.venv/bin/python -m pytest tests/ -v` and `cd frontend && npm run build`.
3. **No centralization by accident.** A change that adds a central
   server, a required account, a global blocklist, or a remote delete
   command contradicts the project and will not be merged. If you think
   one is needed, open an issue and argue for it first.
4. **No tracking, ever.** No analytics, no telemetry, no logging of
   readers or authors. If a feature needs usage data to work, redesign
   the feature.
5. **Verify, don't trust.** Nodes and clients must verify every post
   (hash + signature) before storing or displaying it.
6. **Honest limits.** If your change weakens a protection, say so in
   the pull request and update `docs/ANONYMITY.md`.
7. **Keep it small and reviewable.** One change per pull request,
   a clear description, and a note on how you tested it.
8. **No personal details.** Do not include anyone's real name, email,
   or other personal information in code, docs, or test data.

## Pull request checklist

- [ ] Tests added/updated and passing (`pytest` + frontend `npm run build`)
- [ ] Demo still passes (`scripts/demo.py`)
- [ ] Docs updated if behavior changed
- [ ] No Portuguese or other non-English text introduced
- [ ] No secrets, keys, or personal data committed

## Code of Conduct

Be decent. Disagree with ideas, in public, with better ideas — never
attack people for holding them. See `CODE_OF_CONDUCT.md`.
