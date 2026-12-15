# First Signed Release — the `--init-key` Ceremony

This guide walks the maintainer through the one-time ceremony that
creates the CypherStack release key and publishes the first signed
release. It takes about ten minutes. Read it once end to end before
starting, then follow the steps in order.

Background: see `docs/RELEASES.md`. A release is a directory of files
plus a signed manifest (`manifest.json`) listing the SHA-256 and byte
size of every file. The manifest is signed with the maintainer's
Ed25519 release key. A signature proves the manifest was signed by
whoever holds the release key — it does not prove the code is safe,
reviewed, or correct. Until this ceremony is done, no signed release
exists: only the tooling to make one.

## Before you start

You need:

- The CypherStack repo checked out, on the commit you want to release.
- Python 3.10 or newer (developed on 3.12), with the project
  dependencies installed: `pip install -r requirements.txt`. Without
  PyNaCl the release scripts fail at import, before doing anything.
- Node.js 20 or newer, with the frontend dependencies installed:
  `cd frontend && npm ci && cd ..`. Step 4 builds the frontend with
  `npm run build`; on a clean checkout without `npm ci` that build
  fails and no release is cut. (Steps 1–3 do not need Node.js, so an
  air-gapped key machine does not need it either.)
- A machine you control. The private key never leaves this machine
  except into a backup you make yourself. If you have an offline or
  air-gapped machine, use it for steps 1–3 and copy only the public
  key out. If you do not, a machine you trust is acceptable — say so
  honestly in the release notes rather than claiming an air gap you
  did not have.
- Decide in advance where the private key will live, for example
  `~/.cypherstack-release.key`, and where its backup will live (see
  step 3). The key file must never enter the repo, an email, a chat
  message, a screenshot, or a cloud-synced folder.

Do not reuse an author identity key as the release key. The release
key has a different job: it vouches for release bytes, not for posts.
A release key and an author key must never be the same key.

## Step 1 — Create the key

From the repo root:

```sh
python scripts/make_release.py --init-key ~/.cypherstack-release.key
```

What happens:

- A fresh Ed25519 keypair is generated.
- The private half is written to `~/.cypherstack-release.key` with
  mode `0600` (readable only by you) from the first byte. The script
  creates the file exclusively and refuses to overwrite an existing
  file or follow a symlink at that path — if it says "refusing to
  overwrite", something already exists at that path; stop and check
  what it is before doing anything else. It also refuses any path
  inside the repository, including through a symlinked directory:
  a private key in the working tree is one `git add .` away from
  being published, whatever its file name. And it refuses a path
  in a directory another local user can write to (group- or
  world-writable without the sticky bit, or owned by someone
  else): mode `0600` stops others *reading* the key, but whoever
  can write to its directory can unlink it and plant a different
  key in its place. If it refuses for this, `chmod go-w` the
  directory it names or choose a path under your home directory.
- The public half is printed to stdout as the last line, a
  64-character hex string (the lines above it say where the private
  key was written).

Copy the public key exactly as printed. Do not retype it from memory.

Check the file yourself before going on:

```sh
ls -l ~/.cypherstack-release.key
```

It must show `-rw-------` (mode 600) and belong to you. If it shows
any group or world permission, fix it with
`chmod 600 ~/.cypherstack-release.key` and find out why it was created
differently.

## Step 2 — Publish the public key

Create `RELEASE_KEY.pub` at the repo root with the public key on one
line:

```sh
cat > RELEASE_KEY.pub <<'EOF'
<paste the 64-character hex public key here>
EOF
```

Comment lines starting with `#` and blank lines are allowed, but
the file must contain exactly one key line: a second non-comment
line — another key, or anything else — is refused by
`verify_release.py` rather than silently ignored, so the file can
never name two different keys to two different readers. Verify the file:

```sh
cat RELEASE_KEY.pub
```

Commit `RELEASE_KEY.pub` to the repo and push it. This is the public
half — publishing it is the point. Nothing secret is in this file.

From this moment on, anyone can check that a release was signed by
this key. The public key is the anchor for every release that follows,
so the channel you publish it through matters: the repo itself is the
channel, and the key's first appearance should be in a commit you
control, not pasted into a chat or a third-party site.

## Step 3 — Back up the private key

Do this before cutting any release. If the private key is lost, no
old release can be re-signed and no new release can be signed with
the same key — the key is unrecoverable by design.

- Make an encrypted copy (for example, an encrypted USB drive or an
  age/GPG-encrypted file) and store it in a second physical location
  from the machine that holds the original.
- Do not store the only backup in the same place as the original.
- Do not store the private key in the repo, in a password manager
  note that syncs to a cloud you do not control, or in any file that
  another tool uploads automatically.
- Test the backup once: decrypt the copy on a different machine (or
  after moving the original aside temporarily) and confirm the hex in
  it matches the original. A backup you have never restored is a
  hope, not a backup.

## Step 4 — Cut the first signed release

From the repo root:

```sh
python scripts/make_release.py --key-file ~/.cypherstack-release.key
```

What happens:

- The frontend is built (`npm run build`), deterministically.
- `release/<version>/` is assembled from the repo (Python node,
  scripts, built frontend, docs, tests, top-level files — including
  the `RELEASE_KEY.pub` you just committed).
- The manifest is signed with the release key, and signing first
  checks that key against the `RELEASE_KEY.pub` you published in
  step 2: a `--key-file` whose public half differs from the
  published key is refused before anything is built, naming both
  keys — do not just overwrite `RELEASE_KEY.pub` to match a stray
  key; if the key really changed, use the lost/compromised-key
  procedure below. A malformed or symlinked `RELEASE_KEY.pub` is
  refused the same way, and if none exists yet the script warns
  that the signer was not checked against a published key. If you forget
  `--key-file`, the manifest is written unsigned and the script warns
  you — an unsigned release is a draft, not a release. Do not publish
  it as a release. Signing also refuses a key file inside the
  repository under any name, a missing or non-regular key file
  (a directory or FIFO — refused by name, never a crash or a
  hang), a group/world-readable key file, a key file you do not
  own, a key in a directory another local user can write to
  (the same swap risk as step 1 — if the key sat in such a
  directory, check it still signs as the published
  `RELEASE_KEY.pub` before trusting it), a
  hard-linked key file (another path names the same key and could
  sit inside the repository under an innocent name — assembly
  likewise refuses any hard link in a directory it walks, so the
  key's bytes cannot ship under another name), and a key file that
  is not exactly 64 hex chars on one line (the `--init-key`
  format): if it refuses, move the key out / `chmod 600` it /
  remove the other link, and treat a key that sat in the working
  tree as exposed (see "If the key is compromised" if it was ever
  committed or shipped). Before signing, every file the release
  would ship — its name included — is also scanned for the
  private key itself (raw bytes, hex in any case with optional
  separators between bytes or as a `0x`/decimal byte array, base64/base32
  line-wrapped or not, base58/Crockford/Z85, uuencode/xxencode,
  base45, BinHex 4.0, yEnc, ROT13, ROT47, Atbash, UTF-7,
  reversed, keyboard-shifted, UTF-16 hex):
  the hex pasted into an innocent `docs/notes.md` as a backup note refuses the
  cut naming the paths, never the key; a shipped file the scan
  cannot read cannot be cleared and refuses the cut by name too.
  Treat that key as exposed
  too; deleting the note and re-cutting with the same key is not
  enough if it was ever committed or shipped. Recognizable
  private-key/credential material of any other key or account
  (armored PEM/PKCS#8, OpenSSH, EC/RSA/DSA, PGP, PuTTY, or SSH2
  blocks; an age secret key; a BIP32 extended private key; a
  Nostr `nsec`; a WireGuard private/preshared config line; a
  signify/minisign or Tor onion-service secret key; a prefixed
  credential token — GitHub, GitLab, npm, PyPI, Slack, AWS,
  Google, live payment, Tailscale; a payment/commerce secret
  — webhook signing, point-of-sale, shop consumer,
  billing-platform, or gateway; a developer-service token —
  model-hosting, mail-service, database-platform,
  code-analysis, code-search, spreadsheet-service,
  notes-workspace legacy, or analytics personal; a
  communication-service token — telephony, mail-service
  private, mailing-list, chat bot, or chat config; an
  AI/search-service token — answer-engine, web-search,
  web-scraping, embedding, automation, or vector-database;
  a CI/infrastructure-service token — build-service, forge
  repository, package-registry, API-platform, feature-flag,
  or infrastructure-state; a model-platform token —
  chat-model, inference, tracing-platform,
  voice-synthesis, or embedding; a business-service
  token — observability, CRM, mapping, media-service,
  auth-service, form-service, or a media-cloud URL
  secret; an operator/messaging credential — a VPN
  static-key block, an authenticator enrolment URL
  secret, a chat access token, a realtime-messaging
  secret key, a file-sync access token, a
  content-platform personal access token, a social
  access token, a push-notification server key, or a
  team/group chat webhook URL; a payment-access token
  — a test-mode payment secret/restricted key, a wallet
  OAuth access token, a point-of-sale personal access
  token, a gateway secret/encryption key, a profile API
  key or organization access token, a marketplace access
  token, a billing API key, a legacy gateway API key, a
  checkout secret key, or a checkout session secret; a
  workspace/app-service token — task-workspace personal,
  marketing-platform private, board-service,
  scheduling, serverless-database, market-data,
  mail-service, publishing-platform admin, CRM refresh
  or access, streaming OAuth, automation webhook URL,
  cloud session, realtime-collaboration secret, or
  internal-tool; a cloud/ops-access token — cloud OAuth
  or refresh, observability access-policy, GraphQL,
  container-platform OAuth, deployment-server,
  workflow-orchestration, shipping/travel/postage,
  deep-link secret, IoT, cloud access-key ID,
  marketplace seller auth, artifact-registry,
  media-review, docs-platform, fleet-telematics, or
  cloud-cost; an identity/commerce-access token —
  identity-verification, auth secret, geolocation
  secret, shipment-tracking, places, web3 data, banking,
  telephony, voice-synthesis, news, transactional-mail,
  or a long secret key under the shared secret-key
  prefix; a service-platform-access token —
  push-notification, social-media, cloud secret ID,
  voice-platform, payment client secret, flag-service
  server, secrets-service, realtime-messaging, payment
  API, social bearer, support-platform, search, sandbox,
  compute-platform secret, browser-automation,
  content-platform, exchange, cloud access-key ID,
  origin-CA, feature-flag, analytics server secret,
  voice-agent, realtime-video, or auth access; a connection-string password
  — a database, queue, or directory URL password, or the
  labelled segment of a semicolon/JDBC connection string)
  in a shipped
  file, or named into a shipped path itself, refuses the cut the
  same way, signed or not, and fails
  verification, with the matched token redacted in reports —
  rotate that key too. Public counterparts still
  ship. The same material base64/hex-encoded (a container-orchestrator
  secret value, a hex dump of a key file, double-encoded
  included) refuses the same way: candidate encoded runs are
  decoded and searched with the same patterns. The same
  material base32/base85-encoded (base32/base32hex, either
  case, line-wrapped; base85/ascii85, ascii85 framing
  included) refuses the same way, and the signing-side scan
  searches the same encodings of the release key itself. The
  same material base58/Crockford/Z85-encoded (base58;
  Crockford base32, either case, hyphen-grouped; Z85, a label
  glued on with an alphabet character included) refuses the
  same way, and the signing-side scan searches the same
  encodings of the release key itself. The same material escape-encoded (percent-encoding, quoted-printable,
  `\uXXXX` / `\u{...}` / `\xXX`, octal and CSS escapes,
  numeric (semicolon or not) and named HTML entities,
  separator hex) refuses the same way: each
  window is also searched in
  escape-decoded regions around each escape, with the escaped
  run redacted in reports; innocent escapes still ship. The same
  material Unicode-folded (fullwidth, mathematical or circled
  characters, or invisible format characters inserted at its
  structural characters) refuses the same way: regions around
  the characters that fold to ASCII are also searched in
  their NFKC-folded view, with the folded run redacted in
  reports; innocent folded text still ships. The same
  material byte-array-encoded (a list of byte values from a
  debugger, firmware dump or JS/Python REPL:
  `bytes([103, 104, ...])`, `0x67, 0x68, ...`,
  `String.fromCharCode(...)`, space-separated decimals, bare
  comma-separated hex pairs) refuses the same way, and the
  signing-side scan searches the same form of the release key
  itself; innocent lookup tables and test vectors still ship.
  The same material uuencode/xxencode-encoded (the
  mail/news-era form from an old archive, a Usenet post or a
  shell `uuencode` backup: length-prefixed lines of 6-bit
  characters, optionally framed by `begin`/`end`) refuses
  the same way, and the signing-side scan searches the same
  form of the release key itself; innocent uuencoded
  attachments still ship.
  The same material base45-encoded (the RFC 9285 form
  copied out of a QR-code payload, a label glued on with
  an alphabet character and a trailing extension merged
  into the run included) refuses the same way, and the
  signing-side scan searches the same form of the release
  key itself; innocent QR payloads still ship. The same
  material BinHex-encoded (BinHex 4.0, the classic-Mac
  mail/archive form from an old mailbox or a `.hqx`
  backup) refuses the same way, and the signing-side scan
  searches the same form of the release key itself;
  innocent BinHex attachments still ship. The same
  material yEnc-encoded (the Usenet binary form from an
  old news post or a newsreader backup, each byte shifted
  by 42 with the critical shifted values escaped behind
  an ``=``, between ``=ybegin`` and ``=yend`` or as a bare
  body) refuses the same way, and the signing-side scan
  searches the same form of the release key itself;
  innocent yEnc attachments still ship. The same material
  ROT13-encoded (the letter rotation written to slip past
  secret scanners, every letter shifted by 13) refuses
  the same way, and the signing-side scan searches the
  same form of the release key itself; innocent rotated
  prose still ships. The same material ROT47-encoded
  (the rotation of the whole printable ASCII range by
  47) refuses the same way, and the signing-side scan
  searches the same form of the release key itself;
  innocent rotated prose still ships, and ROT47 of an
  already escape-encoded credential is the one stated
  limit (that view of ordinary text is punctuation soup
  in which every escape marker matches everywhere). The
  same material Atbash-encoded (the other canonical
  letter substitution, the alphabet reversed) refuses
  the same way, and the signing-side scan searches the
  same form of the release key itself; innocent Atbash
  prose still ships. The same material UTF-7-encoded
  (the shifted-sequence form an old mail archive carries)
  refuses the same way, and the signing-side scan
  searches the same form of the release key itself;
  innocent shifted prose still ships, and a sequence
  broken by line-wrapping whitespace is not rejoined. The
  same material reversed-encoded (written backwards, one
  ``rev`` from raw) refuses the same way, and the
  signing-side scan searches the same form of the release
  key itself; innocent reversed prose still ships. The
  same material keyboard-shifted-encoded (typed with the
  hands one key to the right or to the left on a QWERTY
  keyboard, every character replaced by its neighbor on
  the same row and shift layer) refuses the same way,
  and the signing-side scan searches the same form of
  the release key itself; innocent keyboard-shifted
  prose still ships, other keyboard layouts are not
  caught, and neither is a credential carrying a
  character at the row end the hands shifted toward.
  The same material saved as UTF-16/UTF-32 text (a
  Windows editor's default) refuses the same way. The content
  scan streams files with a 128 KiB
  overlap, so a long credential crossing a read boundary is
  still caught.
- Assembly refuses an incomplete tree (for example a missing
  `frontend/dist/` or `LICENSE`), a tree with names that would
  collide or be renamed on another filesystem (`docs/Readme.md`
  beside `docs/README.md`, a reserved `CON.txt`, a trailing dot,
  an invisible bidi/zero-width character in a name),
  a tree whose version-bearing
  files disagree (`pyproject.toml`, `cypherstack/__init__.py`,
  `frontend/package.json`, `frontend/package-lock.json` — bump
  them together; a half-finished bump refuses by name), a
  malformed or negative epoch,
  and wiping an existing `--out` directory that is not empty or
  exactly a previous CypherStack release (it must verify against
  its own manifest, nothing extra, nothing edited) — a mistyped
  destination is refused with its contents untouched, and so is
  re-cutting over a release tree you have since edited or added
  files to: move those aside yourself first.
- The assembled tree is verified against the manifest as written
  to disk before the script reports success, and removed on
  mismatch: a source file that changed while the release was
  being assembled must not yield a signed manifest that does not
  describe the assembled bytes. Before anything is wiped, the
  manifest and every source file are preflighted against each
  other, so a cut that cannot succeed refuses with the previous
  release directory untouched. Step 5 is still required — it is
  the independent check, ideally from a clean checkout.

The script prints the release directory and the manifest path. Note
the version and the epoch it reports; both are recorded in the
manifest.

## Step 5 — Verify the release before publishing it

Verify from a clean checkout if you can, or at least from the same
machine with the published public key file:

```sh
python scripts/verify_release.py release/0.1.0 --pubkey-file RELEASE_KEY.pub
```

(Replace `0.1.0` with the version the script printed in step 4.)

The script checks three things and fails loudly on any of them:

1. Every listed file exists with the recorded size and SHA-256.
2. No file is missing, no extra file or directory is present, and
   nothing in the tree (the directory itself included) is
   setuid/setgid or world-writable — the manifest attests bytes,
   not modes, so verified code must not be rewritable by any
   local user after the check. Nothing in the tree may be owned
   by another local user either (its owner can rewrite it
   afterwards), and the tree must not sit under a foreign-owned
   ancestor or in a world-writable directory without the sticky
   bit, where a stranger could rename the verified tree away and
   replace it; assembling into such a destination refuses before
   anything is built or deleted.
3. The manifest signature is valid **and** was made by the public key
   you expected. A signature from any other key fails.

The verifier's inputs are bounded — an oversized manifest or
public-key file is refused before parsing, and a file whose size
alone mismatches is refused without hashing it — so checking an
untrusted download cannot exhaust or hang the tool, and a listed
file or directory it cannot read is a named error, never a crash. Exit code 0
means the directory is exactly what the key holder signed. Verify the pristine directory, before running anything from
it — caches created by running the code count as extra files and
fail the check. Do not publish the release until this passes.

The `--pubkey-file` must be the `RELEASE_KEY.pub` from your clean
checkout, never the copy inside `release/<version>/` — the script
refuses an anchor inside the release directory, because a tree
verified against its own embedded key attests only itself. It also
refuses a world-writable anchor, or one sitting under a
foreign-owned ancestor or in a world-writable directory without
the sticky bit: any local user could have rewritten or swapped
such an anchor to name their key. The
embedded copy is still checked: if it is malformed or names a
different key than the manifest signer, verification fails.

As a second check, reproduce the build from the same source tree and
epoch and compare — see `docs/RELEASES.md` ("Reproducing a build").
A mismatch is a signal, not a failure to hide.

## Step 6 — Publish the release

Publish the `release/<version>/` directory through the channel you
announced (for example, a GitHub release with the directory attached,
or the repo's release branch). Announce the version, the epoch, and
the public key fingerprint alongside it so verifiers know what to
expect before they download anything.

## If the key is lost

There is no recovery. Generate a new key with step 1 (at a new path,
so the old file is never overwritten), publish the new
`RELEASE_KEY.pub`, and re-sign the release with the new key. Old
releases stay verifiable only under the old public key — keep the old
`RELEASE_KEY.pub` content recorded (for example, in the release notes
of the releases it signed) so verifiers can still check them.

## If the key is compromised

1. Publish a revocation notice through the same out-of-band channel
   the public key came from (the repo, in a commit you control).
   State plainly: which key, when you believe it was compromised, and
   that releases signed after that date must not be trusted.
2. Generate a new key (step 1), publish the new `RELEASE_KEY.pub`
   (step 2), and re-sign the current release with the new key
   (step 4).
3. Never sign anything else with the compromised key, including the
   revocation notice itself — sign the notice with the new key, or
   publish it unsigned through a channel you control and say so.

## What not to do

- Never commit the private key, paste it into a chat, email it, or
  store it in a cloud-synced folder.
- Never sign a release you have not verified with step 5.
- Never reuse an author identity key as the release key.
- Never claim a signature proves the code is safe. It proves only
  that the key holder released exactly those bytes.
- Never skip step 3. A release key with no tested backup is a
  single incident away from the project being unable to ship a
  signed release ever again.

## Checklist

- [ ] Key created with `--init-key`; file is mode 600, owned by you.
- [ ] Public key published as `RELEASE_KEY.pub` at the repo root and
      committed.
- [ ] Private key backed up encrypted in a second location; the
      backup was restored and checked once.
- [ ] First release cut with `--key-file`; manifest is signed.
- [ ] `verify_release.py` passes with `--pubkey-file RELEASE_KEY.pub`.
- [ ] Release published with version, epoch, and key fingerprint
      announced.
