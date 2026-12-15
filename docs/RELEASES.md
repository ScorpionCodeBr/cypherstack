# Reproducible builds and signed releases

CypherStack has no central server, so there is no central place to
download it from — but there still has to be a trustworthy way to get
the code. A release is a directory of files plus a signed manifest,
so anyone can check that the files they received are exactly the
files the maintainer released, and rebuild them from source to
confirm.

## What a release contains

`scripts/make_release.py` assembles `release/<version>/` from:

- the Python node (`cypherstack/`, `scripts/`, `pyproject.toml`,
  `requirements.txt`),
- the built frontend (`frontend/dist/`, built by `npm run build`),
  plus the frontend source and lockfile,
- the docs, the tests, the logo (`assets/`, referenced by the README),
  and the top-level README/ROADMAP/LICENSE.

Assembly also refuses an incomplete tree: every required file and
directory above must be present and contribute at least one file
(`RELEASE_KEY.pub` is the one exception — it does not exist until
the key ceremony), so `--skip-frontend-build` with no
`frontend/dist/`, or a partial checkout, cannot produce a signed
manifest blessing a tree with no frontend or no license as "the
release". A malformed or negative `SOURCE_DATE_EPOCH`/`--epoch`
and a version containing a path separator are refused by name too,
never silently substituted. The version must also agree everywhere
the shipped tree declares it — `pyproject.toml`'s `[project]`
table, `cypherstack/__init__.py`'s `__version__`,
`frontend/package.json`, and both the top level and the root entry
of `frontend/package-lock.json` (whose package name must match
`package.json` too) — so a half-finished version bump, or a
lockfile still carrying npm-init defaults, refuses instead of
signing a manifest that names a release its own code does not
report. Bump every version-bearing file together. Verification
holds the same line: a manifest naming a version the listed files
do not declare fails even when every hash matches.

Assembly refuses to run while a secret-looking file (`*.key` —
including a backup such as `release.key.bak` — `*.pem`, key
containers such as `*.p12`, a PuTTY private key (`*.ppk`), a
dotenv name in any position
(`.env`, `.env.*`, `prod.env`, `config.env.bak`, `.envrc.bak`),
`id_rsa`
and friends, a tool credential file (`.npmrc`, `.pypirc`,
`.netrc`, `kubeconfig`, backups included), or a credential
store such as `credentials.json`, `private_key.txt`, or
`refresh_token.txt`, wallet recovery material such as
`mnemonic.txt`, `seed-phrase.txt`, or `wallet.dat`, or a key
container such as `*.p8`, `*.ovpn`, or `service-account.json`, or
infrastructure state/credential material such as
`terraform.tfstate`, `prod.tfvars`, `id_ed25519_sk`, `.htpasswd`,
`.pgpass`, `.vault-token`, or `*.keytab`), plural credential
names (`private_keys/`, `access_tokens.db`), camelCase or
concatenated spellings of the same names (`accessToken.json`,
`signingKey.txt`, `accesstoken.txt`, a numbered `access_token2.txt`),
or a remaining
single-word store (`passphrase.txt`, `keypair.json`,
`secring.gpg`, a `.gnupg` directory), a credential directory
(`.ssh`, `.aws`, `.azure`, `.docker` — its `config.json` holds
registry auth — or `.kube`), an `auth.json`, a legacy `.boto`,
or a `*.jwk`/`*.pkcs12` key container, a variant spelling of an
exact-name credential file (`prod.kubeconfig`,
`admin.kubeconfig.yaml`, the Windows `_netrc`, a bare `htpasswd`),
or a client config that holds passwords or tokens by design
(MySQL `.my.cnf`/`.mylogin.cnf`, libpq `.pg_service.conf`, s3cmd
`.s3cfg`, rclone's `rclone.conf`), an exact-name credential
file embedded in a longer name (`backup_id_rsa`,
`id_rsa_backup`, `my-wallet.dat`, `prod-auth.json`) or its
dotless spelling (`pgpass.conf`, `vault-token.txt`,
`prod.npmrc`), a credential store that is not a key file
(shell/REPL/database histories such as
`.bash_history`/`.psql_history`,
`.Rhistory`/`.gdb_history`/`.viminfo`/`.lesshst`, `.curlrc`/`.wgetrc`/
`.dockercfg`, browser stores such as `key4.db`, `logins.json`,
`cookies.sqlite`, Chrome's `Login Data`/`Cookies`/
`Local State`, the NSS `key3.db`/`cert9.db`, Safari's
`*.binarycookies`, or a
password-manager export such as `bitwarden_export` or a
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
`*.pkcs8` PKCS#8 private keys, `*.jceks`/`*.bks` keystores,
a KDE `*.kwl` wallet — binary, so no content scan can see
them), an account rc file that holds passwords or tokens by
design (the mail clients `.fetchmailrc`, `.msmtprc`,
`.mbsyncrc`, `.offlineimaprc`, `.esmtprc`, `.muttrc`,
Alpine's `.pine-passfile`, `.mcabberrc`, `.megarc`, and the
token rc files `.databrickscfg`, `.sentryclirc`,
`.coveralls.yml`) or a chat-client directory whose generic
inner names hold server passwords (`.irssi`, `.weechat`,
`.hexchat`, `.purple`), a session-cookie or
password-hash file (git's `.gitcookies`, the X11/ICE
`.Xauthority`/`.ICEauthority`, Apache's `.htdigest`, a
copy of the system `shadow` file), a version-control
metadata directory (a nested checkout's `.git` — its `config`
remote URLs routinely embed an access token — Mercurial's
`.hg`, Subversion's `.svn`/`.subversion` password cache, or
Bazaar's `.bzr`), a cryptocurrency wallet/node data directory
(`.bitcoin`, `.electrum`, `.ethereum`, `.solana`, `.ipfs`,
`.bitmonero` — their keys sit under generic inner names such
as `wallets/default_wallet`, `id.json`, `config`,
`geth/nodekey`, or `.cookie`) or a Monero `*.keys` wallet
file, a network credential file beside the `*.ovpn` profile
(a NetworkManager `*.nmconnection` keyfile holding the Wi-Fi
PSK and VPN secrets in plaintext, iwd's per-network `*.psk` /
`*.8021x` files, the access-point `hostapd.conf`, or the
Wi-Fi client `wpa_supplicant.conf` /
`wpa_supplicant-wlan0.conf`), a browser/mail profile directory
(Firefox `.mozilla`, Thunderbird `.thunderbird`, or a
Chromium-family profile root such as `google-chrome`, `chromium`,
Brave's `BraveSoftware`/`Brave-Browser`, `microsoft-edge`,
`vivaldi`, or `opera`, backups included — their history, session,
and mail files sit under generic inner names such as
`places.sqlite`, `History`, and `ImapMail/`, while an innocent
`google-chrome.md`/`chromium.md` guide still ships), any symlink, or any hard
link sits in one of the walked directories (or among the top-level
files): copying follows symlinks, so a link pointing at the private
release key would otherwise ship the key's bytes under an innocent
name — and a hard link does the same with no visible link at all,
because the innocent name *is* the key file. A secret-looking
directory component counts too (`docs/.env/prod` ships nothing),
and a non-regular entry (FIFO, socket, device) in a walked
directory stops assembly instead of being silently skipped; a
directory or FIFO named `RELEASE_KEY.pub` is likewise refused —
the anchor is optional only when absent. An unreadable directory
refuses by name too, never silently omitting whatever it holds,
and an unreadable collected file refuses the cut the same way
instead of crashing it. Names must also be
portable and collision-free: `docs/Readme.md` beside
`docs/README.md`, an NFC/NFD pair for one accented name, or
`Docs/` beside `docs/` would merge on extraction to a
case-insensitive or normalization-insensitive filesystem,
silently overwriting one signed file with another, and a
reserved Windows name (`CON.txt`), a trailing dot or space
Windows strips, a `:` in a name, a control character, or an
invisible character (a bidi override, a zero-width/format
character, a lone surrogate from a non-UTF-8 file name) cannot
arrive as signed either — all refuse by name, so the name a
reader sees is the name that was signed. The refusal is loud,
never a silent skip — move the file outside the repository, or
replace the link with a regular copy, and cut the release again.
Verification holds the same line: a tree cut any other way whose
manifest lists a secret-looking name (`docs/.env`, `docs/id_rsa`,
a file under `docs/.ssh/`) fails verification even when every hash
matches and the contents carry no recognizable key block — the
manifest naming it is already the leak, present or not. Treat
anything such a file held as exposed and rotate it.
Contents count too, not just names: recognizable
private-key/credential material — an armored block (PEM/PKCS#8,
OpenSSH, EC/RSA/DSA, PGP, PuTTY, or SSH2), an age secret key, a
BIP32 extended private key (`xprv` and kin), a Nostr `nsec`, a
WireGuard private/preshared config line (bare base64, named only
by its label), a signify/minisign or Tor onion-service secret key
(named only by its comment/header line), or a prefixed credential
token (GitHub classic/fine-grained, GitLab, npm, PyPI, Slack, an
AWS access-key ID, a Google API key, a live payment
secret/restricted key, a Tailscale auth/API key), a service
credential (a chat bot token, a mail API key, an AI `sk-` key, a
`dop_v1_` cloud token, a labelled storage/shared-access key, a
database URL with its password inline), a bearer credential
(a Discord/Slack webhook URL, an Authorization Bearer/Basic
header, a JSON Web Token), or a SaaS/OAuth token under its
issuer's distinctive prefix (a model-hub, issue-tracker,
storefront, design-tool, backend, AI-inference,
container-registry, or mail-service API token; an OAuth access
token, client secret, or refresh token), or a platform/deploy
token under its issuer's distinctive prefix (a secrets-manager,
config-service, deploy-platform, data-platform, chat app-level,
observability, error-tracking, issue-tracker, password-manager
service, forge runner/deploy, or notes-workspace token), or a
payment/commerce secret under its issuer's distinctive prefix
(a webhook signing secret, a point-of-sale access token or
application secret, a shop consumer key or secret, a
billing-platform API key, a gateway access token), or a
developer-service token under its issuer's distinctive prefix
(a model-hosting or mail-service API key, a database-platform
token, a code-analysis or code-search token, a
spreadsheet-service personal access token, a notes-workspace
legacy integration secret, an analytics personal API key —
its public project key still ships), or a
communication-service token under its issuer's distinctive
shape (a telephony API key, a mail-service private key —
its public key still ships — a mailing-list API key, a chat
bot token in its three dotted segments, a chat config
token), an AI/search-service token under its issuer's
distinctive prefix (an answer-engine, web-search,
web-scraping, embedding, automation, or vector-database
API key), or a CI/infrastructure-service token under its
issuer's distinctive prefix or shape (a build-service API
token, a forge repository access token, a package-registry
API key, an API-platform key, a feature-flag key, or an
infrastructure-state token), or a model-platform token
under its issuer's distinctive prefix (a chat-model API
key, an inference API key, a tracing-platform secret or
personal token, a voice-synthesis API key, or an
embedding API key), or a business-service token
under its issuer's distinctive prefix or shape (an
observability user key, license key, agent token, or
ingest key, a CRM private-app token, a mapping secret
token, a media-service private key, an auth-service
secret, a form-service token, or a media-cloud URL
carrying its secret inline), or an operator/messaging
credential (a VPN static-key block, an authenticator
enrolment URL carrying its shared secret inline, a chat
access token, a realtime-messaging secret key — its
publish/subscribe counterparts still ship — a file-sync
access token, a content-platform personal access token, a
social access token, a push-notification server key, or a
team or group chat webhook URL), or a payment-access token
under its issuer's distinctive prefix or shape (a test-mode
payment secret or restricted key beside the live one, a
wallet OAuth access token, a point-of-sale personal access
token, a gateway secret or encryption key — its public key
still ships — a profile API key or organization access
token, a marketplace access token, a billing API key, a
legacy gateway API key, a checkout secret key — its public
key still ships — or a checkout session secret), or a
workspace/app-service token under its issuer's distinctive
prefix or shape (a task-workspace personal token or a
marketing-platform private key — the publishable payment
keys under that prefix still ship — a board-service API
token, a scheduling API key, a serverless-database API
key, a market-data API key, a mail-service API key, a
publishing-platform admin key, a CRM refresh or access
token, a streaming OAuth token, an automation webhook URL
carrying its secret path, a cloud session token, a
realtime-collaboration secret key — its public key still
ships — or an internal-tool API token), or a
cloud/ops-access token under its issuer's distinctive
prefix or shape (a cloud OAuth or refresh token beside
the personal cloud token above, an observability cloud
access-policy token, a GraphQL API key, a
container-platform OAuth token, a deployment-server API
key, a workflow-orchestration API key, a shipping or
travel API key, a postage API key, a deep-link secret —
its publishable key still ships — an IoT API key, a
cloud access-key ID, a marketplace seller auth token, an
artifact-registry token, a media-review token, a
docs-platform API key, a fleet-telematics API token, or
a cloud-cost API key), or an identity/commerce-access
token under its issuer's distinctive prefix or shape (an
identity-verification API token, an auth secret token —
its public project token still ships — a geolocation
secret key — its publishable key still ships — a
shipment-tracking API key, a places API key, a web3
data API key, a banking API token, a telephony API
token, a voice-synthesis API key, a news API key, a
transactional-mail API key, or a long secret key under
the shared secret-key prefix), or a
service-platform-access token under its issuer's
distinctive prefix or shape (a push-notification API
key, a social-media access token, a cloud secret ID, a
voice-platform API key, a payment client secret — its
client ID still ships — a flag-service server key, a
secrets-service token, a realtime-messaging key, a
payment API key, a social bearer token, a
support-platform token, a search API key, a sandbox API
key, a compute-platform secret — its token ID still
ships — a browser-automation key, a content-platform
token, an exchange API key, a cloud access-key ID, an
origin-CA key, a feature-flag token or SDK key, an
analytics server secret, a voice-agent API key, a
realtime-video token, or an auth access key), or a connection-string password (a database, queue, or
directory URL carrying its password inline under the
remaining common schemes,
or the labelled password segment of a semicolon
connection string or a JDBC query string — passwordless
URLs and empty or masked values still ship) — pasted into an
innocent file such as `docs/notes.md`, or named into a file or
directory path itself (the manifest and every tree listing publish
paths, so innocent contents do not save it) — refuses the cut,
signed or not, and a tree
carrying one fails verification; reports redact the matched token
so refusing does not re-publish it — the signing-side scan knows only
the release key itself, so any other key would otherwise ship
inside the signed release. Public counterparts still ship; a bare
base64/DER/hex key with no header or distinctive prefix is not
caught, and this is not a general secret scanner. The same
material base64/hex-encoded — a container-orchestrator secret or CI
secret-dump value, a container-registry ``auth`` field, a hex dump of a
key file, double-encoded included — refuses the same way:
candidate base64/base64url (contiguous or line-wrapped) and
hex runs are decoded and searched with the same patterns, in
contents and in paths, and reports redact the encoded run.
Encoded public material still ships; decoding is not itself
a finding. The same material base32/base85-encoded —
base32/base32hex (the authenticator-setup and config-file
forms, either case, line-wrapped) and base85/ascii85 (the
Python-repr, PostScript/PDF and binary-patch forms, ascii85
framing and a label glued on with an alphabet character
included) — refuses the same way, and the signing-side scan
searches the same encodings of the release key itself. The
same material base58/Crockford/Z85-encoded — base58 (the
Bitcoin/IPFS form), Crockford base32 (the
ULID/human-transcription form, either case, hyphen-grouped)
and Z85 (the ZeroMQ form, a label glued on with an alphabet
character included) — refuses the same way, and the
signing-side scan searches the same encodings of the release
key itself. The same material escape-encoded — percent-encoding
(a token in a URL or form dump), quoted-printable (a mail
archive), `\uXXXX` / `\u{...}` / `\xXX` escapes (a JSON or
JS string dump), octal escapes (a C string or shell backup),
CSS escapes (a saved stylesheet, its underscore written
`\5f ` or `\00005f`; the CSS and octal readings of a
backslash are searched as separate views), numeric (with or
without the semicolon a browser still decodes past) and
named HTML entities (a saved web page, its underscore
written `&lowbar;`), separator hex (spaced, coloned or
dashed byte pairs) — refuses the same way: each window is also searched in escape-decoded regions
around each escape, whose base64/hex runs decode in turn, in
contents and in paths, with the escaped run redacted in
reports. Innocent
escapes still ship. The same material Unicode-folded —
fullwidth, mathematical or circled characters, or invisible
format characters inserted at its structural characters (a
token pasted from a rich-text page) — refuses the same way:
regions around the characters that fold to ASCII are also
searched in their NFKC-folded view, whose encoded and
escape-encoded runs decode in turn, in contents and in paths,
with the folded run redacted in reports. Innocent folded text
still ships; homoglyphs with no compatibility decomposition
do not fold and are not caught. The same material
byte-array-encoded — a list of byte values copied out of a
debugger, a firmware dump or a JS/Python REPL
(`bytes([103, 104, 112, 95, ...])`, a C array of `0x67, 0x68,
...`, `String.fromCharCode(...)`, space-separated decimals,
bare comma-separated hex pairs) — refuses the same way: runs
of at least 20 byte values are decoded (bare two-digit values
read as both decimals and hex pairs) and searched with the
same patterns, in contents and in paths, with the run redacted
in reports, and the signing-side scan searches the same form
of the release key itself. Innocent lookup tables and test
vectors still ship. The same material
uuencode/xxencode-encoded — the mail/news-era form from an
old archive, a Usenet post or a shell `uuencode` backup,
length-prefixed lines of 6-bit characters, optionally framed
by `begin`/`end` — refuses the same way: blocks of
consecutive lines whose length character and encoded length
agree are decoded (trailing spaces a mailer stripped, and
backticks written for zeros, read as the zeros they encode)
and searched with the same patterns, in contents and in
paths, with the block redacted in reports, and the
signing-side scan searches the same form of the release key
itself. Innocent uuencoded attachments still ship. The same
material base45-encoded — the RFC 9285 form copied out of a
QR-code payload, byte pairs as three characters over an
alphabet that includes the space and `$%*+-./:`, a label
glued on with an alphabet character and a trailing
extension merged into the run included — refuses the same
way, and the signing-side scan searches the same form of
the release key itself. Innocent QR payloads still ship.
The same material BinHex-encoded — BinHex 4.0, the
classic-Mac mail/archive form (RFC 1741) from an old
mailbox or a `.hqx` backup: header, forks and CRCs
run-length compressed and packed six bits at a time into
BinHex's own alphabet between colons — refuses the same
way: candidate runs decode (every group alignment,
run-length codes expanded, filename and each fork searched
on its own so the header CRC bytes cannot mask a
credential at a fork's start) and are searched with the
same patterns, in contents and in paths, with the run
redacted in reports, and the signing-side scan searches
the same form of the release key itself. Innocent BinHex
attachments still ship; run-length expansion is capped,
so a credential past the cap in a hugely repetitive
attachment could escape. The same material yEnc-encoded —
the Usenet binary form from an old news post or a
newsreader backup, each byte shifted by 42 with the
critical shifted values escaped behind an ``=``, wrapped
at 128 columns between ``=ybegin`` and ``=yend`` — refuses
the same way: framed bodies and bare body lines decode
and are searched with the same patterns, in contents and
in paths, with the block redacted in reports, and the
signing-side scan searches the same form of the release
key itself. Innocent yEnc attachments still ship. The same
material ROT13-encoded — the letter rotation a credential
is pasted in from a forum post, a chat log or a backup
note written to slip past secret scanners, every letter
shifted by 13 with digits and punctuation untouched, so
its distinctive prefix arrives rotated — refuses the same
way: each window is also searched in its ROT13 view, whose
encoded and escape-encoded runs decode in turn, in
contents and in paths, with the rotated run redacted in
reports, and the signing-side scan searches the same form
of the release key itself. Innocent rotated prose still
ships; other Caesar shifts and letter substitutions have
no canonical form to search and are not caught. The same
material ROT47-encoded — ROT13's canonical companion, the
rotation of the whole printable ASCII range by 47, used
when the credential's digits and punctuation must hide
too — refuses the same way: each window is also searched
in its ROT47 view, whose encoded runs decode in turn, in
contents and in paths, with the rotated run redacted in
reports, and the signing-side scan searches the same form
of the release key itself; an escaped ROT47 token refuses
from the escape side. Innocent rotated prose still ships;
other printable-range shifts are not caught, and neither
is ROT47 of an already escape-encoded credential — the
ROT47 view of ordinary text is punctuation soup in which
every escape marker matches everywhere, so searching that
view's escape-decoded regions multiplied the scan cost of
large text files several-fold for that one
doubly-obfuscated form. The same
material Atbash-encoded — the other canonical letter
substitution the same forum posts, chat logs and backup
notes use, the alphabet reversed (A<->Z, B<->Y, ...) with
digits and punctuation untouched, so its distinctive
prefix arrives substituted — refuses the same way: each
window is also searched in its Atbash view, whose encoded
and escape-encoded runs decode in turn, in contents and
in paths, with the substituted run redacted in reports,
and the signing-side scan searches the same form of the
release key itself. Innocent Atbash prose still ships;
arbitrary letter substitutions have no canonical form to
search and are not caught. The same
material UTF-7-encoded — the shifted-sequence form an old
mail archive or a backup note exported from one carries,
`+` then base64 of UTF-16BE text then `-`, so the token
arrives as an opaque base64 run whose decoding is
NUL-interleaved text no pattern matches — refuses the
same way: canonical shifted sequences decode, joined with
the direct-set text around them (an encoder may leave a
prefix literal or split the token across sequences), in
contents and in paths, with the shifted run redacted in
reports, and the signing-side scan searches the same form
of the release key itself. Innocent shifted prose still
ships; a sequence broken by line-wrapping whitespace is
not rejoined. The same
material reversed-encoded — written backwards, the form
a forum post, a chat log or a backup note uses to slip
past secret scanners, its distinctive prefix at the
wrong end, one ``rev`` from raw — refuses the same way:
each window is also searched in its reversed view, whose
encoded and escape-encoded runs decode in turn, in
contents and in paths, with the reversed run redacted in
reports, and the signing-side scan searches the same
form of the release key itself. Innocent reversed prose
still ships. The same
material keyboard-shifted-encoded — typed with the hands
one key to the right (or to the left) on a QWERTY
keyboard, every character replaced by its neighbor on
the same row and shift layer, so its distinctive prefix
arrives shifted, one mechanical unshift from raw —
refuses the same way: each window is also searched in
both keyboard-shifted views, whose encoded and
escape-encoded runs decode in turn, in contents and in
paths, with the keyboard-shifted run redacted in
reports, and the signing-side scan searches the same
form of the release key itself. Innocent
keyboard-shifted prose still ships; other keyboard
layouts (AZERTY, Dvorak, ABNT, ...) are not caught, and
neither is a credential carrying a character at the row
end the hands shifted toward, which has no neighbor to
be typed as. The same
material encoded as UTF-16/UTF-32 text — a note saved by a
Windows editor, every ASCII byte padded with NULs — refuses
the same way: the scan also searches the de-interleaved
UTF-16/UTF-32 views of each window. The content
scan streams files with a 128 KiB overlap, so a long credential
— a many-claim JSON Web Token, a long database-URL password —
crossing a read boundary is still whole in one window; a single
credential whose structure completes only more than 128 KiB
after it starts could still escape if it crosses a boundary in
that span.
Treat a key found this way as exposed and rotate it.

It writes `manifest.json` into the release directory: the version,
the `SOURCE_DATE_EPOCH` used, and the SHA-256 and byte size of every
file. The manifest is signed with the maintainer's Ed25519 release
key — the same key type as author identities, but a different key
with a different job.

## Cutting a release

First time only, the maintainer creates the release key. The private
half lives outside the repo, offline, and is never committed:

```sh
python scripts/make_release.py --init-key ~/.cypherstack-release.key
```

That prints the public key. Publish it as `RELEASE_KEY.pub` at the
repo root (one hex line; `#` comment lines are allowed) so verifiers
can find it.

Then cut the release (Node.js 20 or newer, with the frontend
dependencies installed once via `cd frontend && npm ci && cd ..` —
the release builds the frontend, and on a clean checkout without
`npm ci` that build fails and no release is cut):

```sh
python scripts/make_release.py --key-file ~/.cypherstack-release.key
```

This builds the frontend, assembles `release/0.1.0/`, and signs the
manifest. Without `--key-file` the manifest is written unsigned and
the script warns — an unsigned release is a draft, not a release.
Signing checks the key against the published `RELEASE_KEY.pub`
first: a `--key-file` whose public half differs from the published
key (an old, test, or stray key) is refused before anything is
built, so a release never ships an embedded trust anchor naming a
different signer than its manifest; a malformed or symlinked
`RELEASE_KEY.pub` refuses too, and signing before any key is
published warns that the signer was not checked. Signing also
refuses a key file inside the repository under any name (an
innocent name in a walked directory would otherwise ship inside the
signed release), a group/world-readable key file (`chmod 600`
it), a key file you do not own or one sitting in a directory
another local user can write to (mode `0600` stops reading, but
a writable directory lets someone unlink the key and plant their
own; `--init-key` refuses to create one there too), and a
hard-linked key file (another path names the same key
and could sit inside the repository where the path check cannot
see it), and a `--key-file` that is missing or not a regular
file (a directory, a FIFO) is refused by name. The key file
living outside the repo is not enough on its own: its contents
copied into an innocent file (`docs/notes.md` with the hex pasted
as a backup note) would ship inside the signed release, and
collection checks names, links, and modes, not contents. So
before signing, every file the manifest lists — its name
included — is scanned for this key (raw bytes, hex in any case
with optional separators between bytes or as a `0x`/decimal byte array,
base64/base32 line-wrapped or not, base58/Crockford/Z85,
uuencode/xxencode, base45, BinHex 4.0, yEnc, ROT13,
ROT47, Atbash, UTF-7, reversed, keyboard-shifted,
UTF-16 hex); a
hit refuses the cut naming the paths, never the key, and the key
must be treated as exposed; a shipped file the scan cannot read
cannot be cleared, so it refuses the cut by name too. That scan
finds this key in those
encodings; it is not a general secret scanner, and an unsigned
cut, which never sees the key, cannot run it. Assembly wipes
its destination first, so `--out` pointing at
the repository, a collected directory (`docs/`, `frontend/`, ...),
or inside one is refused before anything is built or deleted. An
existing destination is wiped only when it is empty or is exactly
a previous CypherStack release — its `manifest.json` names this
project and format *and* the tree verifies against that manifest,
every listed file present with its recorded hash and nothing
extra. A manifest merely naming the project is not enough: one
planted or left over in a folder of unrelated files must not
bless wiping files it never listed, and a release file edited
since its cut must not lose its edits. A mistyped `--out`
pointing at any other non-empty directory is refused with its
contents untouched; move or delete them yourself if the wipe is
really intended.

## Verifying a release

```sh
python scripts/verify_release.py release/0.1.0 --pubkey-file RELEASE_KEY.pub
```

This checks three things and fails loudly on any of them:

1. every listed file exists in the directory with the recorded size
   and SHA-256 (a changed byte fails);
2. no file is missing and no extra file is present;
3. the manifest signature is valid **and** was made by the public key
   you expected (a signature from any other key fails).

Symlinks, hard links, and non-regular files anywhere in the tree
fail the check, listed or not: a listed symlink verifies against
its target's bytes today and runs whatever the target holds
tomorrow, a hard link lets a write through its other name change
the verified file after verification, and a symlinked directory
hides extra files from the walk. Unsafe permission bits fail it
too: the manifest attests bytes, not modes, so a setuid/setgid or
world-writable file, directory, manifest, or release directory
itself is refused — verified code must not be rewritable by any
local user after the check, nor run with its owner's privilege.
Ownership counts the same way: a file, directory, manifest, or
release directory owned by another local user (not you, not root)
fails, because its owner can rewrite the verified bytes afterwards
whatever the modes say, and so does a tree sitting under a
foreign-owned ancestor or in a world-writable directory without
the sticky bit, where a stranger can rename the whole verified
tree away and replace it (a sticky directory such as `/tmp` is
fine — there only an entry's owner may rename it). Copy or
re-extract such a release as yourself, then verify again.
Assembly pins modes (`0644` files, `0755` directories, including
any destination parents it creates) instead of
inheriting the umask, so a cut under umask 0 cannot produce that
world-writable tree itself, and assembling into a swappable
destination directory is refused before anything is built or
deleted. A directory the manifest does not
imply (an empty planted directory, say) is an extra entry and
fails the same way an extra file does. A
malformed manifest entry, a duplicate, or a path escaping the
tree (`../`, absolute) fails verification rather than crashing it,
as does a non-portable or case-fold-colliding path (above), so a
manifest cut any other way cannot bless a tree extraction would
merge or rename; a control or invisible character in a reported
path, field name, or signer string is escaped, never printed raw
to the terminal, and a lone surrogate in the manifest fails
signature verification cleanly instead of crashing the verifier.
So do duplicate JSON keys in the manifest (plain parsing would
silently keep the last value, so the bytes could mean two things),
an empty file list, and a wrong name, version, or epoch. The
verifier's inputs are bounded, because it runs on an untrusted
download: a manifest over 16 MiB or a public-key file over 64 KiB
is refused before parsing (a real manifest is tens of kilobytes;
the anchor is one key line plus comments), the private key file
is refused over 4 KiB, and a listed file whose size alone
mismatches is refused without hashing it, so a planted huge file
cannot hang the check on a tree already rejected, and a listed
file or directory the verifier cannot read is a named
verification error, never a traceback. The
schema is exact: unknown top-level, entry, or signature fields
fail even when signed — a field this verifier ignores could mean
something to another tool — and `format` must be the integer 1,
not `true` or `1.0` (both equal 1 in Python).
`--pubkey` and `--pubkey-file` are mutually exclusive, and both
key formats are exactly 64 hex chars — a spaced or otherwise
malformed key is refused by name, not misreported as a different
signer. `RELEASE_KEY.pub` must hold exactly one key line (comments
and blank lines allowed): a second non-comment line is refused,
so the trust anchor can never name two keys at once, and reading
it refuses a symlink, a hard link, any non-regular file, a file
owned by another local user, who could have planted it naming
their key, a world-writable anchor, or one sitting under a
foreign-owned ancestor or in a world-writable non-sticky
directory, where a stranger could rewrite or swap it the same
way (group-write stays allowed, as in the tree). The anchor embedded
in the release tree must also name the manifest signer — a tree
whose embedded `RELEASE_KEY.pub` is malformed or names a different
key fails, a non-regular entry carrying the anchor's name fails
too — and `--pubkey-file` must point outside the release
directory: an anchor inside the tree being verified attests only
itself, so verify against the `RELEASE_KEY.pub` from a clean
checkout or the announced fingerprint (`--pubkey`).

Assembly checks itself the same way, in both directions. Before
wiping the destination it preflights the whole manifest (header,
entries, signature) and every source file against it, so a doomed
cut — a bad format or signature, a source changed or deleted
since signing — refuses with the previous release untouched
instead of wiping it first and failing after. After copying, the
assembled tree is verified against the manifest as written to
disk: a source file that changed during assembly (or a copy that
went wrong) fails the cut and removes the assembled tree, instead
of reporting a signed release whose manifest does not describe
its bytes; a copy that fails midway (source turned unreadable
after preflight, disk full) likewise removes the partial tree
and refuses by name. This does not replace verifying before publishing —
it means the tool never claims success on a tree it has not
checked.

Without `--pubkey-file`, a signed manifest still verifies its
hashes, but the script says plainly that the signer was not
checked — a valid signature from an unnamed key attests nothing.
Exit code 0 means the directory is exactly what the key holder
signed. Verify a pristine copy, before running anything from it:
the check counts every file in the tree, so caches (`__pycache__/`,
`.pyc`) created by running the code are reported as extra files. Without `--pubkey-file` the script still checks the file
hashes, but says plainly that no signer is attested.

## Reproducing a build

A release is reproducible from the same source tree, the same epoch,
and the same dependency versions (`requirements.txt` and
`frontend/package-lock.json` pin them). Rebuild with the epoch
recorded in the release's manifest and compare:

```sh
SOURCE_DATE_EPOCH=1796322000 python scripts/make_release.py \
  --epoch 1796322000 --out /tmp/rebuilt-0.1.0 --skip-frontend-build
python scripts/verify_release.py /tmp/rebuilt-0.1.0
```

(The `--skip-frontend-build` form reuses the `frontend/dist/` already
on disk; a full rebuild runs `npm run build` again. The frontend
build itself is byte-deterministic — `tests/test_releases.py`
builds it twice and requires identical output.)

## Honest limits

- A signature proves the manifest was signed by whoever holds the
  release key. It does not prove the code is safe, reviewed, or
  correct — only that it is the code the key holder released.
- The release key is a single point of trust for the release
  *channel*. It is not a point of trust for the network: nodes and
  readers still verify every post by its author key, never by the
  release key. If the release key is ever compromised, publish a
  revocation notice through the same out-of-band channel the public
  key came from, generate a new key, and re-sign.
- Reproducibility holds for the same dependency versions. A
  different Node or Python version may produce different bytes; the
  manifest will say so instead of silently passing. That is the
  point: a mismatch is a signal, not a failure to hide.
- Until the maintainer runs `--init-key` and publishes
  `RELEASE_KEY.pub`, no signed release exists — only the tooling to
  make one. That one-minute ceremony is the remaining step before
  the first signed release.
