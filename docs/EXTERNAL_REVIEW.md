# External Review Package — CypherStack

This document is the package for an independent security reviewer. It
says what CypherStack claims, what to review, how to run everything,
and which open questions the maintainer most wants answered. It is
written for a reviewer who has never seen the project before.

## What CypherStack is

CypherStack is an uncensorable publishing protocol: authors sign posts
with Ed25519 keys, posts are content-addressed by SHA-256, and
volunteer nodes replicate them over HTTP(S) and WebSocket gossip. There
is no central server, no account system, no log, and no global
takedown. Readers moderate their own feeds client-side. The Python
package in `cypherstack/` is the reference implementation; `frontend/`
is a React + TypeScript reader and writer that mirrors the same
cryptography.

Current state: v0.1 through v0.4 are implemented and the v1.0 release
tooling (reproducible builds, signed releases) is done. The test suite
has 758 tests, all passing. **No independent security review has been
done.** A self-review exists (see "Prior self-review" below) — it is
background reading, not a substitute for this review. The network has
no real users, nodes, or adoption yet; review the code and the design,
not any adoption claim. Nothing in this package invents users, nodes,
or deployment numbers.

**Next milestone:** the independent security review described in this
package is the project's next milestone. The code, docs, tests, and
demo are ready for it; what is missing is an independent reviewer,
which by definition the builder cannot supply. Separately, the
release-key ceremony (`--init-key`, `docs/INIT_KEY_CEREMONY.md`)
remains the maintainer's own step, to run whenever he chooses: no
release private key exists yet, nobody should generate one on his
behalf, and no reviewer should ever ask for it. Its absence does not
block this review — review the release tooling with throwaway test
keys of your own, exactly as the test suite does.

## What the project claims — and what it does not

The claims worth testing are in `docs/ANONYMITY.md` (threat model) and
`docs/SPEC.md` (protocol). In short:

- A post is authentic if and only if its Ed25519 signature verifies
  against its author key and its SHA-256 content ID matches its bytes.
- A node never needs to trust another node: every post is verified at
  the door, before storage.
- Malformed peer input never crashes a node or a gossip round: a
  listing or WebSocket message that is not a JSON object, a `cids`
  list holding unhashable items, a non-object post/tip/envelope/
  directory body, a damaged non-object file on disk, and a POST with
  a non-numeric or negative `Content-Length` are all skipped or
  refused with a clean 400 — one hostile peer cannot kill the round
  for every other peer. `verify()` on posts, tip profiles, encrypted
  envelopes, and peer directories returns False for wrong-typed
  fields instead of raising (`tests/test_malformed_peer.py`).
- Authors are pseudonymous by default: the protocol carries no name,
  email, or IP address.
- Readers are not tracked: no accounts, no logs, no analytics.
- A verified release directory contains exactly the files in its
  signed manifest — any unlisted file, anywhere in the tree, fails
  verification (`docs/RELEASES.md`).
- `--init-key` creates the private release key exclusively at mode
  `0600`: it refuses an existing file and a dangling symlink alike,
  refuses any path inside the repository (including through a
  symlinked directory), refuses a directory another local user can
  write to (group/world-writable without the sticky bit, or owned
  by someone else — mode `0600` stops reading, but a writable
  directory lets another user unlink the key and plant their own;
  signing refuses such a key, and one the maintainer does not own,
  the same way), and the key is never briefly world-readable
  (`docs/INIT_KEY_CEREMONY.md`).
- Release assembly refuses to run while a secret-looking file
  (`*.key` — including a backup such as `release.key.bak` —
  `*.pem`, key containers such as `*.p12`, a PuTTY private key
  (`*.ppk`), a dotenv name in any
  position (`.env`, `prod.env`, `config.env.bak`, `.envrc.bak`),
  `id_rsa` and friends, a tool credential file (`.npmrc`,
  `.pypirc`, `.netrc`, `kubeconfig`, backups included), or a
  credential store such as `credentials.json`, `private_key.txt`,
  or `refresh_token.txt`, wallet recovery material such as
  `mnemonic.txt`, `seed-phrase.txt`, or `wallet.dat`, or a key
  container such as `*.p8`, `*.ovpn`, or `service-account.json`, or
  infrastructure state/credential material such as
  `terraform.tfstate`, `prod.tfvars`, `id_ed25519_sk`, `.htpasswd`,
  `.pgpass`, `.vault-token`, or `*.keytab`), plural credential
  names (`private_keys/`, `access_tokens.db`), camelCase or
  concatenated spellings of the same names (`accessToken.json`,
  `signingKey.txt`, `accesstoken.txt`), or a remaining
  single-word store (`passphrase.txt`, `keypair.json`,
  `secring.gpg`, a `.gnupg` directory), a credential directory
  (`.ssh`, `.aws`, `.azure`, `.docker`, `.kube`), an `auth.json`,
  or a `*.jwk`/`*.pkcs12` key container, a variant spelling of
  an exact-name credential file (`prod.kubeconfig`,
  `admin.kubeconfig.yaml`, the Windows `_netrc`, a bare
  `htpasswd`), or a client config that holds passwords or tokens
  by design (MySQL `.my.cnf`/`.mylogin.cnf`, libpq
  `.pg_service.conf`, s3cmd `.s3cfg`, rclone's `rclone.conf`),
  an exact-name credential file embedded in a longer name
  (`backup_id_rsa`, `id_rsa_backup`, `my-wallet.dat`,
  `prod-auth.json`) or its dotless spelling (`pgpass.conf`,
  `vault-token.txt`, `prod.npmrc`), a credential store that is
  not a key file (shell/REPL/database histories such as
  `.bash_history`/`.psql_history`,
  `.Rhistory`/`.gdb_history`/`.viminfo`/`.lesshst`, `.curlrc`/`.wgetrc`/
  `.dockercfg`, browser stores such as `key4.db`, `logins.json`,
  `cookies.sqlite`, Chrome's `Login Data`/`Cookies`/
  `Local State`, the NSS `key3.db`/`cert9.db`, Safari's
  `*.binarycookies`, or a password-manager export such as
  `bitwarden_export` or a
  `.1pux` container), an application config that holds secrets
  by design (`wp-config.php`, `.terraformrc`, `.authinfo`,
  `talosconfig`, `pip.conf`, `.yarnrc.yml`, `.condarc`,
  `nuget.config`), a pattern-named
  `<project>-firebase-adminsdk-<id>.json` service-account key
  or an OAuth `token_cache`, a home-directory CLI
  credential store (`.gemrc`, `.yarnrc`, `clouds.yaml`,
  `.ovh.conf`, `.linode-cli`, `firebase-tools.json`,
  `settings-security.xml`, a `.dbt`/`.fly`/`.railway`/
  `.jfrog`/`.glab-cli`/`.m2` directory, or a GNOME
  `*.keyring`), a binary key/wallet container (`*.pk8`/
  `*.pkcs8`, `*.jceks`/`*.bks`, a KDE `*.kwl` wallet), an
  account rc file that holds passwords or tokens by design
  (the mail clients `.fetchmailrc`, `.msmtprc`, `.mbsyncrc`,
  `.offlineimaprc`, `.esmtprc`, `.muttrc`, Alpine's
  `.pine-passfile`, `.mcabberrc`, `.megarc`, and the token
  rc files `.databrickscfg`, `.sentryclirc`,
  `.coveralls.yml`) or a chat-client directory whose generic
  inner names hold server passwords (`.irssi`, `.weechat`,
  `.hexchat`, `.purple`), a session-cookie or
  password-hash file (git's `.gitcookies`, the X11/ICE
  `.Xauthority`/`.ICEauthority`, Apache's `.htdigest`, a
  copy of the system `shadow` file), a version-control
  metadata directory (a nested checkout's `.git`, whose
  `config` remote URLs routinely embed an access token,
  Mercurial's `.hg`, Subversion's `.svn`/`.subversion`
  password cache, or Bazaar's `.bzr`), a cryptocurrency
  wallet/node data directory (`.bitcoin`, `.electrum`,
  `.ethereum`, `.solana`, `.ipfs`, `.bitmonero` — their keys
  sit under generic inner names such as
  `wallets/default_wallet`, `id.json`, `config`,
  `geth/nodekey`, or `.cookie`) or a Monero `*.keys` wallet
  file, a network credential file beside the `*.ovpn` profile
  (a NetworkManager `*.nmconnection` keyfile, iwd's
  per-network `*.psk` / `*.8021x` files, the access-point
  `hostapd.conf`, or the Wi-Fi client `wpa_supplicant.conf` /
  `wpa_supplicant-wlan0.conf`), any symlink, or
  any hard link sits in a directory the release walks — a hard link
  under an innocent name *is* the file it names, so
  `docs/notes.md` hard-linked to the private release key would
  otherwise ship the key's bytes with no visible link at all. It
  fails loudly instead of silently skipping or, worse, shipping
  the file (`docs/RELEASES.md`). Names must also be portable and
  collision-free under case folding and NFC normalization
  (directories included): `docs/Readme.md` beside
  `docs/README.md` would merge on extraction to a
  case-insensitive filesystem, overwriting one signed file with
  another, and reserved Windows names, trailing dots/spaces,
  `:`-style characters, control characters, and invisible
  characters (bidi overrides, zero-width/format characters, lone
  surrogates) cannot arrive as signed — collection and
  verification both refuse them, so the name a reader sees is the
  name that was signed. Verification refuses a listed
  secret-looking name the same way: a tree cut any other way
  whose manifest lists `docs/.env` or `docs/id_rsa` fails even
  when every hash matches and no key block is present.
- Signing refuses a `--key-file` inside the repository under any
  name (an innocent name in a walked directory would otherwise ship
  inside the signed release), a group/world-readable key file, and
  a hard-linked key file (another path names the same key and could
  sit inside the repository where the path check cannot see it);
  assembly refuses a destination that would wipe the source tree or
  a collected directory (`--out .`, `--out docs`). Before signing,
  every file the manifest lists — its name included — is scanned
  for the private key itself (raw bytes, hex in any case with
  optional separators between bytes or as a `0x`/decimal byte array,
  base64/base32 line-wrapped or not, base58/Crockford/Z85,
  uuencode/xxencode, base45, BinHex 4.0, yEnc, ROT13,
  ROT47, Atbash, UTF-7, reversed, keyboard-shifted,
  UTF-16 hex), so the
  hex pasted into an innocent `docs/notes.md` refuses the cut
  naming paths only, never the key; that is this key in those
  encodings, not a general secret scanner, and an unsigned cut
  cannot run it. A shipped file the scan cannot read cannot be
  cleared and refuses the cut by name, as do an unreadable
  collected file and an unreadable directory in a walked tree —
  collection never silently omits what it could not read. Any
  other recognizable private-key/credential material (armored
  PEM/PKCS#8, OpenSSH, EC/RSA/DSA, PGP, PuTTY, or SSH2 blocks; an
  age secret key; a BIP32 extended private key; a Nostr `nsec`; a
  WireGuard private/preshared config line; a signify/minisign or
  Tor onion-service secret key, named only by its comment/header
  line; a prefixed credential token — GitHub classic/fine-grained,
  GitLab, npm, PyPI, Slack, an AWS access-key ID, a Google API
  key, a live payment secret/restricted key, a Tailscale auth/API
  key; a service credential — a chat bot token, a mail API key,
  an AI ``sk-`` key, a ``dop_v1_`` cloud token, a labelled
  storage/shared-access key, a database URL with its password
  inline; a bearer credential — a Discord/Slack webhook URL, an
  Authorization Bearer/Basic header, a JSON Web Token; a SaaS/OAuth
  token under its issuer's distinctive prefix — a model-hub,
  issue-tracker, storefront, design-tool, backend, AI-inference,
  container-registry, or mail-service API token, an OAuth access
  token, client secret, or refresh token; a platform/deploy token
  under its issuer's distinctive prefix — a secrets-manager,
  config-service, deploy-platform, data-platform, chat app-level,
  observability, error-tracking, issue-tracker, password-manager
  service, forge runner/deploy, or notes-workspace token; a
  payment/commerce secret — a webhook signing secret, a
  point-of-sale access token or application secret, a shop
  consumer key or secret, a billing-platform API key, a gateway
  access token; a developer-service token — a model-hosting or
  mail-service API key, a database-platform token, a
  code-analysis or code-search token, a spreadsheet-service
  personal access token, a notes-workspace legacy integration
  secret, an analytics personal API key; a
  communication-service token — a telephony API key, a
  mail-service private key, a mailing-list API key, a chat
  bot token in its three dotted segments, a chat config
  token; an AI/search-service token — an answer-engine,
  web-search, web-scraping, embedding, automation, or
  vector-database API key; a CI/infrastructure-service
  token — a build-service API token, a forge repository
  access token, a package-registry API key, an
  API-platform key, a feature-flag key, or an
  infrastructure-state token; a model-platform token —
  a chat-model API key, an inference API key, a
  tracing-platform secret or personal token, a
  voice-synthesis API key, or an embedding API key; a
  business-service token — an observability user key,
  license key, agent token, or ingest key, a CRM
  private-app token, a mapping secret token, a
  media-service private key, an auth-service secret, a
  form-service token, or a media-cloud URL carrying its
  secret inline; an operator/messaging credential — a VPN
  static-key block, an authenticator enrolment URL
  carrying its shared secret inline, a chat access token,
  a realtime-messaging secret key, a file-sync access
  token, a content-platform personal access token, a
  social access token, a push-notification server key, or
  a team or group chat webhook URL; a payment-access
  token — a test-mode payment secret or restricted key
  beside the live one, a wallet OAuth access token, a
  point-of-sale personal access token, a gateway secret
  or encryption key, a profile API key or organization
  access token, a marketplace access token, a billing API
  key, a legacy gateway API key, a checkout secret key,
  or a checkout session secret; a workspace/app-service
  token — a task-workspace personal token or a
  marketing-platform private key, a board-service API
  token, a scheduling API key, a serverless-database API
  key, a market-data API key, a mail-service API key, a
  publishing-platform admin key, a CRM refresh or access
  token, a streaming OAuth token, an automation webhook
  URL, a cloud session token, a realtime-collaboration
  secret key, or an internal-tool API token; a
  cloud/ops-access token — a cloud OAuth or refresh
  token, an observability cloud access-policy token, a
  GraphQL API key, a container-platform OAuth token, a
  deployment-server or workflow-orchestration API key, a
  shipping, travel, or postage API key, a deep-link
  secret, an IoT API key, a cloud access-key ID, a
  marketplace seller auth token, an artifact-registry
  token, a media-review token, a docs-platform API key,
  a fleet-telematics API token, or a cloud-cost API key;
  an identity/commerce-access token — an
  identity-verification API token, an auth secret token,
  a geolocation secret key, a shipment-tracking API
  key, a places API key, a web3 data API key, a banking
  API token, a telephony API token, a voice-synthesis
  API key, a news API key, a transactional-mail API
  key, or a long secret key under the shared secret-key
  prefix;
  a service-platform-access token — a push-notification
  API key, a social-media access token, a cloud secret
  ID, a voice-platform API key, a payment client secret,
  a flag-service server key, a secrets-service token, a
  realtime-messaging key, a payment API key, a social
  bearer token, a support-platform token, a search API
  key, a sandbox API key, a compute-platform secret, a
  browser-automation key, a content-platform token, an
  exchange API key, a cloud access-key ID, an origin-CA
  key, a feature-flag token or SDK key, an analytics
  server secret, a voice-agent API key, a realtime-video
  token, or an auth access key;
  a connection-string
  password — a database, queue, or directory URL carrying
  its password inline under the remaining common schemes,
  or the labelled password segment of a semicolon
  connection string or a JDBC query string) pasted into a
  shipped file, or named into a shipped path itself (the manifest
  publishes paths, so innocent contents do not save it), also
  refuses the cut, signed or not, and fails
  verification, with the matched token redacted in reports: the scan above knows only the release key, so
  another key would otherwise ship inside the signed release.
  Public counterparts still ship; a bare base64/DER/hex key with
  no header or distinctive prefix is not caught. The same
  material base64/hex-encoded (a container-orchestrator secret or CI
  secret-dump value, a container-registry ``auth`` field, a hex dump of a
  key file, double-encoded included) refuses the same way:
  candidate base64/base64url (contiguous or line-wrapped) and
  hex runs are decoded and searched with the same patterns, in
  contents and in paths, with the encoded run redacted in
  reports; encoded public material still ships. The same
  material base32/base85-encoded — base32/base32hex (the
  authenticator-setup and config-file forms, either case,
  line-wrapped) and base85/ascii85 (the Python-repr,
  PostScript/PDF and binary-patch forms, ascii85 framing
  included) — refuses the same way, and the signing-side scan
  searches the same encodings of the release key itself. The
  same material base58/Crockford/Z85-encoded — base58 (the
  Bitcoin/IPFS form), Crockford base32 (the
  ULID/human-transcription form, either case, hyphen-grouped)
  and Z85 (the ZeroMQ form, a label glued on with an alphabet
  character included) — refuses the same way, and the
  signing-side scan searches the same encodings of the release
  key itself. The same material escape-encoded (percent-encoding, quoted-printable,
  `\uXXXX` / `\u{...}` / `\xXX`, octal and CSS escapes,
  numeric (semicolon or not) and named HTML entities,
  separator hex) refuses the same way: each
  window is also searched in escape-decoded regions around
  each escape, whose base64/hex runs decode in turn, in
  contents and in paths, with the escaped run
  redacted in reports; innocent escapes still ship. The same
  material Unicode-folded (fullwidth, mathematical or circled
  characters, or invisible format characters inserted at its
  structural characters) refuses the same way: regions around
  the characters that fold to ASCII are also searched in
  their NFKC-folded view, whose encoded and escape-encoded
  runs decode in turn, in contents and in paths, with the
  folded run redacted in reports; innocent folded text still
  ships, and homoglyphs with no compatibility decomposition
  do not fold and are not caught. The same material
  byte-array-encoded (a list of byte values from a debugger,
  firmware dump or JS/Python REPL: `bytes([103, 104, ...])`,
  `0x67, 0x68, ...`, `String.fromCharCode(...)`,
  space-separated decimals, bare comma-separated hex pairs)
  refuses the same way: runs of at least 20 byte values are
  decoded (bare two-digit values read as both decimals and
  hex pairs) and searched, in contents and in paths, with the
  run redacted in reports, and the signing-side scan searches
  the same form of the release key itself; innocent lookup
  tables and test vectors still ship. The same material
  uuencode/xxencode-encoded (the mail/news-era form from an
  old archive, a Usenet post or a shell `uuencode` backup:
  length-prefixed lines of 6-bit characters, optionally
  framed by `begin`/`end`) refuses the same way: blocks of
  consecutive lines whose length character and encoded
  length agree are decoded (trailing spaces a mailer
  stripped, and backticks written for zeros, read as the
  zeros they encode) and searched, in contents and in
  paths, with the block redacted in reports, and the
  signing-side scan searches the same form of the release
  key itself; innocent uuencoded attachments still ship.
  The same material base45-encoded (the RFC 9285 form
  copied out of a QR-code payload: byte pairs as three
  characters over an alphabet that includes the space and
  `$%*+-./:`, a label glued on with an alphabet character
  and a trailing extension merged into the run included)
  refuses the same way, and the signing-side scan searches
  the same form of the release key itself; innocent QR
  payloads still ship. The same material BinHex-encoded
  (BinHex 4.0, the classic-Mac mail/archive form, RFC 1741,
  from an old mailbox or a `.hqx` backup: header, forks and
  CRCs run-length compressed and packed six bits at a time
  into BinHex's own alphabet between colons) refuses the
  same way: candidate runs decode (every group alignment,
  run-length codes expanded, filename and each fork
  searched on its own so the header CRC bytes cannot mask
  a credential at a fork's start) and are searched, in
  contents and in paths, with the run redacted in reports,
  and the signing-side scan searches the same form of the
  release key itself; innocent BinHex attachments still
  ship, and run-length expansion is capped.
  The same material yEnc-encoded (the Usenet binary form
  from an old news post or a newsreader backup: each byte
  shifted by 42, the critical shifted values escaped
  behind an ``=``, wrapped at 128 columns between
  ``=ybegin`` and ``=yend``) refuses the same way: framed
  bodies and bare body lines decode and are searched, in
  contents and in paths, with the block redacted in
  reports, and the signing-side scan searches the same
  form of the release key itself; innocent yEnc
  attachments still ship. The same material
  ROT13-encoded (the letter rotation a credential is
  pasted in from a forum post, a chat log or a backup
  note written to slip past secret scanners, every letter
  shifted by 13 with digits and punctuation untouched)
  refuses the same way: each window is also searched in
  its ROT13 view, whose encoded and escape-encoded runs
  decode in turn, in contents and in paths, with the
  rotated run redacted in reports, and the signing-side
  scan searches the same form of the release key itself;
  innocent rotated prose still ships, and other Caesar
  shifts are not caught. The same material
  ROT47-encoded (ROT13's canonical companion, the
  rotation of the whole printable ASCII range by 47)
  refuses the same way: each window is also searched in
  its ROT47 view, whose encoded runs decode in turn, in
  contents and in paths, with the rotated run redacted in
  reports, and the signing-side scan searches the same
  form of the release key itself; an escaped ROT47 token
  refuses from the escape side, innocent rotated prose
  still ships, other printable-range shifts are not
  caught, and neither is ROT47 of an already
  escape-encoded credential (the ROT47 view of ordinary
  text is punctuation soup in which every escape marker
  matches everywhere, so that search multiplied the scan
  cost of large text files several-fold). The same material
  Atbash-encoded (the other canonical letter substitution,
  the alphabet reversed with digits and punctuation
  untouched) refuses the same way: each window is also
  searched in its Atbash view, whose encoded and
  escape-encoded runs decode in turn, in contents and in
  paths, with the substituted run redacted in reports, and
  the signing-side scan searches the same form of the
  release key itself; innocent Atbash prose still ships,
  and arbitrary letter substitutions are not caught. The
  same material UTF-7-encoded (the shifted-sequence form
  an old mail archive carries, `+` then base64 of
  UTF-16BE text then `-`) refuses the same way: canonical
  shifted sequences decode, joined with the direct-set
  text around them, in contents and in paths, with the
  shifted run redacted in reports, and the signing-side
  scan searches the same form of the release key itself;
  innocent shifted prose still ships, and a sequence
  broken by line-wrapping whitespace is not rejoined. The
  same material reversed-encoded (written backwards, its
  distinctive prefix at the wrong end, one ``rev`` from
  raw) refuses the same way: each window is also searched
  in its reversed view, whose encoded and escape-encoded
  runs decode in turn, in contents and in paths, with the
  reversed run redacted in reports, and the signing-side
  scan searches the same form of the release key itself;
  innocent reversed prose still ships. The same material
  keyboard-shifted-encoded (typed with the hands one key
  to the right or to the left on a QWERTY keyboard, every
  character replaced by its neighbor on the same row and
  shift layer, one mechanical unshift from raw) refuses
  the same way: each window is also searched in both
  keyboard-shifted views, whose encoded and escape-encoded
  runs decode in turn, in contents and in paths, with the
  keyboard-shifted run redacted in reports, and the
  signing-side scan searches the same form of the release
  key itself; innocent keyboard-shifted prose still
  ships, other keyboard layouts (AZERTY, Dvorak, ABNT,
  ...) are not caught, and neither is a credential
  carrying a character at the row end the hands shifted
  toward, which has no neighbor to be typed as.
  The content
  scan streams files with a 128 KiB overlap, so a long
  credential — a many-claim JSON Web Token, a long
  database-URL password — crossing a read boundary is still
  whole in one window, and the same material encoded as
  UTF-16/UTF-32 text (a note saved by a Windows editor, every
  ASCII byte padded with NULs) is caught in the
  de-interleaved UTF-16/UTF-32 views of each window; a single credential whose structure
  completes only more than 128 KiB after it starts could
  still escape if it crosses a boundary in that span.
- Release verification refuses symlinks, hard links,
  non-regular files, unsafe permission bits, foreign ownership,
  and directories the
  manifest does not imply, anywhere in the tree. The manifest
  attests bytes, not modes, so a setuid/setgid or world-writable
  file, directory, manifest, or release directory itself fails —
  verified code must not be rewritable by any local user after
  the check or run with its owner's privilege — and so does a
  `0644` file owned by another local user, who can rewrite it
  afterwards whatever the modes say, or a tree under a
  foreign-owned ancestor or in a world-writable non-sticky
  directory, where a stranger can rename the whole verified tree
  away and replace it (sticky `/tmp` is fine). An empty
  planted directory is an extra entry like an extra file.
  Assembly pins `0644`/`0755` (destination parents it creates
  included) instead of inheriting the umask,
  so a cut under umask 0 cannot produce the world-writable tree
  itself, and assembling into a swappable destination directory
  refuses before anything is built or deleted. A listed symlink would
  verify against its target's bytes today and run whatever the
  target holds tomorrow, a hard link lets a write through its
  other name change the verified file after verification, and a
  symlinked directory would hide extra files from the walk —
  and a malformed or path-escaping manifest entry fails
  verification instead of crashing it. A manifest with duplicate
  JSON keys, no files, or a wrong name/version/epoch also fails:
  it must mean one thing, and list something.
- Release assembly refuses an incomplete tree (every required
  file/directory present and non-empty, `RELEASE_KEY.pub` excepted),
  refuses to wipe an existing destination that is not empty or
  exactly a previous CypherStack release (the tree must verify
  against its own manifest — a manifest merely naming the project
  in a folder of unrelated files, or a release file edited since
  its cut, is refused with contents untouched), and refuses a
  malformed/negative
  epoch or a version containing a path separator — none of these
  is silently substituted or omitted. The version must agree in
  every shipped file that declares it (`pyproject.toml`'s
  `[project]` table — read section-aware, not first-match —
  `cypherstack/__init__.py`, `frontend/package.json`, and the
  lockfile's top level and root entry, name included): a
  half-finished bump or a lockfile carrying npm-init defaults
  refuses at build, in assembly preflight, and at verification,
  even when every hash matches. Verifying a signed manifest
  without `--pubkey-file` says plainly that the signer was not
  checked.
- Release assembly verifies the assembled tree against the
  manifest as written to disk before reporting success, and
  removes the tree on mismatch — the manifest is hashed and
  signed before copying, so a source file changed in between
  must not produce a "signed" release that does not match its
  own manifest. The key formats are exact: the private key file
  is 64 hex chars on one line, `RELEASE_KEY.pub` holds exactly one
  64-hex key line (comments and blank lines allowed; a second
  non-comment line is refused, never silently ignored), and
  `verify_release.py` refuses `--pubkey` and `--pubkey-file`
  together instead of silently verifying against one of them.
  Signing checks `--key-file` against the published
  `RELEASE_KEY.pub` before building: a signer that differs from
  the published key (or a malformed/symlinked anchor) is refused,
  so a release cannot ship an embedded trust anchor naming a
  different signer than its manifest; signing with nothing
  published yet warns that the signer was not checked.
  Verification holds the same line from the other side: a tree
  whose embedded `RELEASE_KEY.pub` is malformed or names a
  different key than its manifest signer fails, `--pubkey-file`
  pointing inside the release directory is refused (an anchor
  inside the tree attests only itself), and reading a public-key
  file refuses a symlink, a hard link, any non-regular file, a
  file owned by another local user, who could have planted it
  naming their key, a world-writable anchor, or one under a
  foreign-owned ancestor or in a world-writable non-sticky
  directory, where a stranger could rewrite or swap it the same
  way (group-write stays allowed, as in the tree).
  Present-but-wrong-typed entries are never silently skipped: a
  directory or FIFO named `RELEASE_KEY.pub` fails collection and
  verification by name (the anchor is optional only when absent),
  a non-regular entry in a walked directory stops assembly, an
  innocent file under a secret-looking directory (`docs/.env/prod`)
  is refused as a secret, and `--key-file` pointing at a missing
  path, a directory, or a FIFO is refused by name instead of
  crashing or blocking forever. The manifest schema is exact —
  unknown top-level, entry, or signature fields and a wrong-typed
  `format` (`true`/`1.0`, which equal 1 in Python) fail
  verification even when signed — and assembly preflights the
  whole manifest and every source file against it before wiping
  the destination, so a doomed cut (bad format or signature, a
  source changed or deleted since signing) refuses with the
  previous release untouched instead of wiping it first and
  failing after. The verifier's inputs are bounded: a manifest
  over 16 MiB, a public-key file over 64 KiB, or a private key
  file over 4 KiB is refused before parsing, and a listed file
  whose size alone mismatches is refused without hashing it, so
  a hostile download cannot exhaust or hang the tool meant to
  check it, and a listed file or directory it cannot read is a
  named verification error, never a traceback; a copy failing
  midway through assembly removes the partial tree and refuses
  by name. Hostile manifest text cannot crash or spoof it
  either: a lone surrogate in a path fails signature verification
  cleanly instead of raising, and untrusted names, field names,
  and signer strings are reported escaped, never raw to the
  terminal.

The project does **not** claim:

- That publishing is safe from spam or flooding (it currently is not —
  see open question 1).
- That a post can be deleted network-wide (it cannot — there is no
  global takedown, by design). Local deletion that sticks is
  implemented: an operator-deleted or pruned post is remembered in a
  persistent denylist and gossip cannot resurrect it on that node;
  a refused post file left on disk (crash, restored backup) is
  unlinked at startup, not merely skipped (`docs/DELETION.md`).
  What is still missing is an author-signed
  retract message and local deletion for encrypted envelopes and tip
  profiles — see open question 2.
- That a stolen author key can be revoked (it currently cannot — see
  open question 3).
- That post timestamps are trustworthy (they are author-asserted — see
  open question 4).
- That a signed release proves the code is safe (a signature proves
  only that the key holder released exactly those bytes — see
  `docs/RELEASES.md`).

If any claim in `docs/ANONYMITY.md` or the README turns out to be
wrong, that is a finding, not a footnote: a false promise is a
vulnerability too (see `SECURITY.md`).

## Threat model in one page

The full model is `docs/ANONYMITY.md`; this is the short version a
reviewer should hold the code against.

- **Assets:** the link between an author and their words; the
  integrity and availability of signed posts; readers' reading
  patterns; a node operator's disk, bandwidth, and legal exposure;
  the maintainer's future release key.
- **Adversaries in scope:** a hostile or compromised peer node
  (forged, malformed, or flooding input); a spammer with unlimited
  free identities; a censor who can seize or pressure some nodes but
  not all of them; a network observer watching node traffic without
  TLS or Tor; a thief who steals an author key; a malicious author
  abusing timestamps, sizes, or content shape.
- **Out of scope (stated honestly, not silently):** endpoint
  compromise, writing-style fingerprinting, and a global passive
  adversary correlating all traffic. If the docs anywhere imply
  protection against these, that overclaim is itself a finding.
- **Trust assumptions:** Ed25519 and SHA-256 hold; at least one
  honest reachable node keeps a copy of a post; authors guard their
  private keys; operators who need transport privacy use TLS or Tor.

## Review these first

If time is short, spend it here, in this order. These four are the
open design questions that block a credible v1.0 (full text under
"Open questions" below):

1. **Anti-spam** — free identities plus gossip amplification versus
   volunteer nodes with finite disk and bandwidth.
2. **Deletion that sticks** — the local denylist that now persists
   across restarts and gossip: can it leak, be bypassed, or be
   resurrected through any path (archive, search, offline cache)?
   Plus the author-signed retract tombstone, frozen into spec v1 on 2026-12-15.
3. **Key revocation** — a stolen author key currently means permanent
   impersonation; judge whether any revocation design fits a system
   with no central registry, and its failure modes.
4. **Reliable time** — author-asserted `created_at` drives feed
   order, search ranking, publication pages, and pruning; judge the
   smallest trustworthy ordering/expiry mechanism with no central
   clock.

After those four: the prior self-review findings (C1-C4, M1-M8),
frontend verification order, passphrase key derivation, and the
release tooling (with your own throwaway keys — see the ceremony
note above).

## Scope

**In scope:** the Python reference library (`cypherstack/`), the React
frontend (`frontend/src/`), the volunteer node and its HTTP API
(`scripts/run_node.py`, `cypherstack/node.py`), the protocol spec
(`docs/SPEC.md`), and the threat model (`docs/ANONYMITY.md`).

**Out of scope:** vulnerabilities in third-party dependencies (report
those upstream, but tell the maintainer so the project can upgrade),
and social-engineering or physical attacks on individual operators.

**Ground rules:** test only against nodes you operate and identities
you generate. Do not attack volunteer nodes you do not run, do not
publish or distribute other people's private keys, and do not attempt
to de-anonymize real authors. A forged post against your own test key
is a proof of concept, not an attack — that is exactly the research
this project wants.

## Reading list

Read in this order; the first two are the contract, the rest are the
evidence for it.

| Document | What it is |
| --- | --- |
| `docs/SPEC.md` | Protocol specification (identities, posts, content addressing, signatures, node protocol, gossip, versioning, security considerations) |
| `docs/ANONYMITY.md` | Threat model: what anonymity means here, what the system does and does not protect against, adversaries considered |
| `docs/ARCHITECTURE.md` | Components and data flow (publishing, reading, trust model, failure modes) |
| `docs/DECENTRALIZED_DB.md` | Storage model: how nodes store, replicate, and prune posts |
| `docs/RELEASES.md` | Reproducible builds and signed releases; what a signature does and does not prove |
| `docs/TOR.md`, `docs/TLS.md` | Tor onion-service support; node HTTP API over TLS |
| `docs/WEBSOCKET_GOSSIP.md` | Gossip over WebSocket, live push, `wss://` |
| `docs/PEER_DIRECTORY.md` | Signed, volunteer-maintained peer directory |
| `docs/STORAGE_PRUNING.md` | Pruning policy, archives, pins |
| `docs/DELETION.md` | Local deletion that sticks: persistent denylist, fail-closed record, honest limits |
| `docs/JURISDICTION.md` | What an operator can and cannot do under a legal order in their jurisdiction |
| `docs/SEARCH.md`, `docs/PUBLICATIONS.md` | Full-text search; publication pages, RSS/Atom |
| `docs/TIPS.md`, `docs/ENCRYPTED_POSTS.md` | Author tips; optional encrypted posts |
| `docs/INTEROP.md` | Cross-implementation checks (Python ↔ TypeScript) |
| `docs/MOBILE_AND_OFFLINE.md` | Mobile reader, offline cache |
| `SECURITY.md` | Disclosure policy and supported versions |

## Code map

| Area | Files |
| --- | --- |
| Identities, posts, signatures | `cypherstack/identity.py`, `cypherstack/post.py` |
| Local store, search, pruning, deletion denylist | `cypherstack/store.py`, `cypherstack/search.py`, `cypherstack/pruning.py`, `cypherstack/feed.py` (operator CLI: `scripts/run_node.py --delete-cid`/`--undelete-cid`) |
| Node HTTP API, gossip | `cypherstack/node.py`, `cypherstack/sync.py`, `cypherstack/websocket.py` |
| Tor, TLS | `cypherstack/tor.py`, `cypherstack/tls.py` |
| Peer directory | `cypherstack/directory.py` |
| Publications, RSS/Atom | `cypherstack/publication.py` |
| Tips, encrypted posts | `cypherstack/tips.py`, `cypherstack/encrypted.py` |
| Releases | `cypherstack/release.py`, `scripts/make_release.py`, `scripts/verify_release.py` |
| Frontend crypto mirror | `frontend/src/lib/crypto.ts`, `search.ts`, `tips.ts`, `encrypted.ts`, `offline.ts`; rendering and node access in `frontend/src/App.tsx`, `frontend/src/lib/markdown.ts`, `frontend/src/lib/api.ts`, `frontend/src/lib/demoPosts.ts` |
| Demos and checks | `scripts/demo.py`, `scripts/interop_check.py`, `scripts/*_check.py` |

## How to run everything

Prerequisites: Python 3.10 or newer (the suite is developed on 3.12),
Node.js 20 or newer, and `openssl` on PATH (the TLS/WebSocket tests
use it). Install both dependency sets first — PyNaCl is required even
to import the Python package, and the cross-implementation tests, the
interop check, and the frontend build all need the frontend
dependencies (`tsc`, `tweetnacl`) in `frontend/node_modules/`:

```sh
pip install -r requirements.txt   # pynacl, pytest
cd frontend && npm ci && cd ..
```

No login or account is needed; after those installs, no network
access is needed for the test suite. Without Node.js, the frontend
dependencies, or `openssl`, the affected tests skip instead of
failing, so the count below is lower — a skip is not a pass, and the
758 figure assumes all three are present.

```sh
# Full test suite (758 tests; the release-scanner tests take a while)
python -m pytest tests/ -q

# End-to-end demo: node, publish, gossip, offline-origin survival
python scripts/demo.py

# Cross-implementation check: Python-created post verifies in
# TypeScript and vice versa
python scripts/interop_check.py

# Frontend production build
cd frontend && npm run build
```

A single test file can be run on its own, for example
`python -m pytest tests/test_websocket.py -q`. The tests use only the
standard library plus `pytest` (and PyNaCl for encrypted posts); the
Tor tests run against a fake in-process SOCKS5 proxy, so no Tor
daemon is needed.

## Prior self-review

`ADVERSARIAL_REVIEW_2026-12-09.md` is a self-review by the builder:
full codebase read, test suite run (161 tests at the time), and
targeted attack probes against live code. Its verdict is that the
cryptography is fine and the system around it is not. Treat it as a
list of claims to verify independently, not as findings you can trust:

- **C1 (confirmed).** Publishing is free, unlimited, and
  gossip-amplified: no rate limit, no post-size limit, no per-author
  quota, no cost. 200 posts stored in 0.1 s; a 5 MB post stored
  without complaint; `POST /post` reads `Content-Length` bytes with no
  cap.
- **C2 (confirmed at review time; local half fixed 2026-12-12).**
  Deletion and pruning were undone by gossip: the next sync round
  re-downloaded whatever was deleted. A persistent per-node denylist
  now refuses operator-deleted and pruned CIDs at the store door,
  over HTTP and WebSocket gossip and direct publication, surviving
  restarts and failing closed on a corrupt record (`docs/DELETION.md`,
  `tests/test_deletion.py`, 14 tests). Verify that fix independently —
  in particular that the denylist never leaks which CIDs were deleted
  (`/info` reports counts only) and that no path (archive restore,
  search index, offline cache) resurrects a denied post. Still open
  from C2: the author-signed retract message and local deletion for
  encrypted envelopes and tip profiles.
- **C3 (design).** No key revocation, rotation, or recovery: a stolen
  key means permanent impersonation.
- **C4 (code/design).** Anonymity by default is thin: the first node
  learns (IP, key, time), and readers' read patterns are exposed.
- **M1 (confirmed).** Author-asserted `created_at` controls feed
  order, search ranking, publication pages, and pruning eligibility.
- **M2 (code).** The frontend displays posts before verifying them.
- **M3 (confirmed/code).** Passphrase-derived keys use raw SHA-256 —
  no KDF, no salt, no minimum length.
- **M4 (confirmed).** The `version` field is ignored by verification,
  in both implementations.
- **M5 (confirmed).** Peer-directory expiry is the only revocation,
  and validity is unbounded.
- **M6 (code).** No pagination anywhere — unbounded responses and
  one HTTP request per post on reader page load.
- **M7 (design).** Illegal/harmful content: undetectable, not
  deletable network-wide (local deletion now sticks — see C2), and
  force-downloaded to readers.
- **M8 (design).** Censorship by omission is undetectable; discovery
  is centralized in practice.

Confirm, refute, or supersede each one with your own reproduction.
Findings the self-review missed are worth more than findings it
already lists.

## Open questions the maintainer wants answered

These are the questions blocking v1.0. Answer each one with a
judgment, not just a description: is the current design acceptable,
does it need a fix before v1.0, and if so, what is the smallest fix
that preserves the project's principles (no central server, no
accounts, no logs, no global takedown, moderation stays client-side)?

1. **Anti-spam.** Publishing is free and identities are free, so one
   attacker can flood every volunteer node and gossip amplifies the
   flood to the whole network. What is the cheapest honest mechanism
   that stops this without a central authority — proof-of-work per
   post, per-author quotas, per-node ingress limits, a web of trust,
   something else — and what does each option cost legitimate authors
   and small nodes?
2. **Deletion that sticks — and what remains.** The local half is
   implemented (persistent denylist, `docs/DELETION.md`): an operator
   under a court order can now delete a post from their own node and
   gossip will not bring it back, and pruning bounds disk while
   connected. Judge that mechanism (does it leak, can it be bypassed,
   is fail-closed on a corrupt record the right call?), and answer
   what is still undecided: should there be an author-signed retract
   message that nodes honour — and if so, what stops a stolen key
   from retracting everything the author ever wrote — without
   creating a global takedown mechanism? The denylist now also
   covers encrypted envelopes and tip profiles by content ID
   (revocation statements deliberately excluded, so a revocation
   cannot be hidden); is per-ID deletion sufficient for those
   shapes, given a different profile from the same author is
   different content and may still be stored?
3. **Key revocation.** There is no revocation or rotation for author
   identities. A stolen key means permanent impersonation, served
   forever by design. What revocation design fits a system with no
   central registry — and what are its failure modes (can an attacker
   revoke someone else's key)?
4. **Reliable time.** `created_at` is author-asserted (the author's
   clock, default `time.time()`), and the spec itself calls it
   untrusted — yet it controls feed order, search ranking,
   publication pages, and pruning eligibility, so a future-dated post
   sits at the top of every feed forever and can never be pruned.
   What is the smallest trustworthy ordering or expiry mechanism that
   does not need a central clock?
5. **Frontend trust.** The frontend currently displays posts before
   verifying them (M2) and fetches every post with one HTTP request
   each (M6). How bad is this in practice, and what is the minimal
   fix?
6. **Passphrase keys.** Passphrase-derived author keys use raw
   SHA-256 with no salt and no key-derivation function (M3). What
   should replace it, and how should existing keys migrate?
7. **Release-key trust.** The first signed release depends on a
   single Ed25519 release key held by the maintainer (see
   `docs/INIT_KEY_CEREMONY.md`). Is that acceptable for this
   project, and what key-compromise procedure would you require
   before calling the release channel trustworthy?

## Adversarial prompt (copy, paste, adapt)

For a human reviewer as a brief, or for another AI system that did
not build this code. Paste it together with this package and the
repository at a named commit:

```text
You are an independent security reviewer. You did not write this
code and you owe it nothing. Your job is to break CypherStack, or
to prove you tried hard and could not.

Read docs/EXTERNAL_REVIEW.md first, then docs/SPEC.md and
docs/ANONYMITY.md. Run the full test suite and the demo exactly as
documented; report the commit hash you reviewed and the exact
commands you ran.

Attack, in this order: (1) anti-spam - flood your own nodes with
free identities and measure what gossip amplifies; (2) deletion
that sticks - try to resurrect an operator-deleted or pruned post
through gossip, direct publication, archive restore, search, and
the offline cache, and try to learn which CIDs were deleted;
(3) key revocation - assume an author key is stolen and show what
the thief can do forever; (4) reliable time - abuse author-asserted
timestamps to pin, bury, or make posts unprunable. Then verify or
refute every prior self-review finding (C1-C4, M1-M8) with your own
reproduction, and hunt for what that review missed: forgery,
impersonation, de-anonymization, reader tracking, node takedown,
malformed-peer crashes, and any doc claim the code does not keep.

Rules: test only nodes you operate and keys you generate. Never
ask for, generate, or handle the maintainer's release private key;
use throwaway test keys for the release tooling. Do not attack
nodes you do not run and do not try to de-anonymize real authors.

For every finding, give a reproducible proof (see "What counts as
a valid finding"). Separate proven findings from design judgments,
and answer each open question with a judgment: acceptable as-is,
fix before v1.0, or smallest fix that preserves the principles
(no central server, no accounts, no logs, no global takedown,
client-side moderation). If you find nothing in an area, say what
you tried - an untested area and a tested-clean area are different
results.
```

## What counts as a valid finding

A finding is valid when another person, starting from your report
alone, can reproduce it. Each finding needs:

- the exact commit reviewed and the environment (OS, Python and
  Node versions);
- step-by-step reproduction: commands, inputs, or a small script,
  using only nodes and keys you generated;
- expected versus actual behavior, and the claim, spec section, or
  principle the actual behavior violates;
- impact in plain terms: forge a post, impersonate an author,
  censor or track a reader, de-anonymize an author, exhaust or
  crash a node, resurrect deleted content, or falsify a doc claim;
- a severity judgment and, where one exists, the smallest fix that
  preserves the project's principles — or an explicit statement
  that no such fix exists.

Not valid on their own: speculation without a reproduction, a
dependency vulnerability with no reachable path in this code
(report it upstream and tell the maintainer), style preferences,
and attacks that need the maintainer's private release key or a
compromised endpoint (both out of scope above). Design answers to
the open questions are judged differently: there, a reasoned
judgment with trade-offs is the deliverable, and no proof of
concept is required — but label judgment as judgment, never as a
proven finding.

## Who could review this (suggestions, nobody contacted)

This list is a menu for the maintainer, not outreach: nobody has
been contacted and nothing has been sent. Plausible channels and
reviewer types, cheapest first:

- **Another AI system** that did not build the code, given the
  adversarial prompt above — a useful first pass, not a substitute
  for a human review.
- **Independent security auditors and applied-cryptography
  consultants** who review open-source protocols, engaged directly
  or through a security-review grant program for free and
  open-source software.
- **University security and cryptography labs**, as a student
  project, thesis audit, or course exercise with a named supervisor.
- **Privacy, censorship-resistance, and decentralized-protocol
  researcher communities**: mailing lists, forums, workshops, and
  conference calls for papers where protocol reviews are normal.
- **Bug-bounty and coordinated-disclosure platforms**, if and when
  the project has a budget and a public node policy that makes
  bounties safe to offer.
- **Volunteer node operators and downstream users**, once any exist:
  operational abuse reports are review evidence too.

Whoever reviews it must be independent of the builder, work from a
named commit, and be free to publish negative results after
coordinated disclosure (`SECURITY.md`).

## What to deliver

- Findings ordered by severity, each with: what you did step by
  step to reproduce it, what you expected vs. what happened, which
  component is affected, and whether it lets someone forge a post,
  impersonate an author, censor a reader, de-anonymize an author, or
  take down the network.
- A suggested fix (or an explicit statement that no fix exists
  without changing the project's principles).
- An answer to each open question above.
- Anything in the docs that is false, misleading, or out of date.

## Disclosure

Do not open a public issue for a vulnerability. Report privately via
a private security advisory on the GitHub repository (Security →
Report a vulnerability), or open an issue titled "SECURITY: contact
requested" with no details and a maintainer will reach out for a
private channel. The maintainer acknowledges reports within 7 days
and credits the reporter in the release notes if they want to be
credited (or keeps them anonymous). See `SECURITY.md` for the full
policy.
