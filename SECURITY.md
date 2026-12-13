# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | ✅ Yes    |

CypherStack v0.1 is an early protocol implementation. Treat it as
research-grade: useful, tested, but not yet audited. Do not rely on it
alone for life-or-death anonymity — read `docs/ANONYMITY.md` first.

Independent reviewers: start with `docs/EXTERNAL_REVIEW.md`, the
review package (scope, reading list, code map, run commands, prior
self-review findings to verify, and the open questions blocking
v1.0). No independent security review has been done yet.

## Reporting a vulnerability

**Do not open a public issue for a vulnerability.**

Instead, report it privately so it can be fixed before it is exploited:

1. Open a **private security advisory** on the GitHub repository
   (Security → Report a vulnerability), or
2. If that is unavailable, open an issue titled
   "SECURITY: contact requested" with no details, and a maintainer
   will reach out for a private channel.

Include, if you can:

- What you did, step by step, to reproduce the issue.
- What you expected to happen vs. what happened.
- Which component is affected (`cypherstack/`, `frontend/`, node,
  protocol spec).
- Whether the issue lets someone forge a post, impersonate an author,
  censor a reader, de-anonymise an author, or take down the network.

## What we will do

- Acknowledge your report within 7 days.
- Fix or mitigate it, add a regression test, and publish the fix.
- Credit you in the release notes if you want to be credited
  (or keep you anonymous if you prefer — this project understands).

## Scope

In scope: the Python reference library, the React frontend, the
volunteer node and its HTTP API, the protocol spec, and the threat
model in `docs/ANONYMITY.md` (including claims in that document that
turn out to be wrong — a false promise is a vulnerability too).

Out of scope: vulnerabilities in third-party dependencies (report
those upstream, but tell us so we can upgrade), and social-engineering
or physical attacks on individual operators.

## Ground rules for security research

- Do not attack volunteer nodes you do not operate, and do not publish
  or distribute other people's private keys.
- Do not attempt to de-anonymise real authors. Test against your own
  identities only.
- A forged post against your own test key is a proof of concept, not
  an attack — that is exactly the research we want.
