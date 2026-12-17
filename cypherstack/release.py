"""Reproducible builds and signed releases.

A release is a directory containing exactly the files listed in
``manifest.json`` — the Python node, the built frontend, the docs, and
the tests — plus the manifest itself. The manifest records the SHA-256
of every file, the release version, and the ``SOURCE_DATE_EPOCH`` the
build used, so anyone can rebuild from the same source and the same
epoch and get byte-identical files. The manifest is signed with the
maintainer's Ed25519 release key (the same key type as author
identities); the public half is published as ``RELEASE_KEY.pub``.

Honest limits, stated plainly:

* A signature proves the manifest was signed by whoever holds the
  release key. It does not prove the code is safe, reviewed, or
  correct — only that it is the code the key holder released.
* Reproducibility holds for the same source tree, the same epoch, and
  the same dependency versions (``requirements.txt`` and
  ``frontend/package-lock.json`` pin them). A different Node or
  Python version may produce different bytes; the manifest will say
  so instead of silently passing.
* The release key is a single point of trust for the release
  *channel*, not for the network: nodes and readers still verify
  every post by its author key, never by the release key.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import unicodedata
from pathlib import Path

from .identity import Identity

RELEASE_FORMAT = 1
RELEASE_NAME = "cypherstack"
MANIFEST_FILENAME = "manifest.json"

# Files at the repository root that ship in a release.
INCLUDE_FILES = [
    "pyproject.toml",
    "requirements.txt",
    "README.md",
    "ROADMAP.md",
    "LICENSE",
    "SECURITY.md",
    "frontend/package.json",
    "frontend/package-lock.json",
    "frontend/vite.config.ts",
    "frontend/tsconfig.json",
    "frontend/index.html",
    "RELEASE_KEY.pub",
]

# Directories walked recursively for release files.
INCLUDE_DIRS = [
    "cypherstack",
    "scripts",
    "docs",
    "tests",
    "assets",
    "frontend/src",
    "frontend/dist",
    # The installed app's packaging (NSIS script, icon) and the
    # public site ship too: a release that cannot rebuild the
    # installer a person downloaded, or show the page that
    # described it, is incomplete in exactly the way the required
    # pieces above guard against. Both walk the same credential
    # scanner as everything else.
    "packaging",
    "site",
]

# Everything above except RELEASE_KEY.pub (which does not exist until
# the maintainer runs the --init-key ceremony) is required: a release
# silently missing the built frontend, the node code, or the license
# would still hash, sign, and verify clean, blessing an incomplete
# tree as "the release". Missing pieces refuse loudly instead.
OPTIONAL_FILES = {"RELEASE_KEY.pub"}

# A version becomes a directory name (release/<version>/), so it must
# never contain a path separator or a parent reference.
_VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+!_-]*")

# Names never collected, wherever they appear.
EXCLUDE_NAMES = {
    "__pycache__",
    ".pytest_cache",
    ".DS_Store",
}

# Suffixes never collected.
EXCLUDE_SUFFIXES = (".pyc", ".pyo", ".tsbuildinfo")

# Names that look like secrets. Unlike caches, these are never
# silently skipped: a private key or credential file sitting in a
# walked directory (``docs/``, ``scripts/``, ...) must stop the
# release loudly, because silently dropping it would hide the fact
# that it was one include-pattern away from shipping in a signed
# release, and silently including it would publish the secret.
SECRET_SUFFIXES = (
    ".key",
    ".pem",
    ".p12",
    ".pfx",
    ".keystore",
    ".jks",
    ".kdbx",
    ".kdb",
    ".ppk",
    ".p8",
    ".ovpn",
    ".keytab",
    ".jwk",
    ".pkcs12",
    ".1pux",
    ".agilekeychain",
    ".opvault",
    ".keyring",
    # Binary key/wallet containers beside the ones above: a
    # PKCS#8 private key (``.pk8`` — the Android platform signing
    # key — and ``.pkcs8``) beside Apple's ``.p8``, the Java and
    # BouncyCastle keystores ``.jceks``/``.bks`` beside
    # ``.jks``/``.keystore``, and a KDE KWallet ``.kwl`` beside
    # the GNOME ``.keyring``. Their contents are binary, so the
    # armored-block content scan cannot see them; the suffix is
    # the only signal, and backups refuse via the mid-name check.
    ".pk8",
    ".pkcs8",
    ".jceks",
    ".bks",
    ".kwl",
    # Safari's cookie jar (``Cookies.binarycookies``) beside the
    # other browser credential stores in SECRET_NAMES below:
    # session cookies in a binary container the content scan
    # cannot read, so the suffix is the only signal.
    ".binarycookies",
    # A Monero wallet's ``<wallet>.keys`` file holds the private
    # spend/view keys (password-encrypted, still the keys)
    # beside the cache file of the same stem; the suffix is the
    # only signal, and backups refuse via the mid-name check.
    ".keys",
    # Network credential files beside the ``.ovpn`` profile
    # above, which embeds its private key: a NetworkManager
    # ``*.nmconnection`` keyfile holds the Wi-Fi PSK and VPN
    # secrets in plaintext, and iwd's per-network ``*.psk`` /
    # ``*.8021x`` files hold the passphrase / EAP password.
    # The suffix is the only signal — the stem is just the
    # network name — and backups refuse via the mid-name check.
    ".nmconnection",
    ".psk",
    ".8021x",
    # Signing keys of other ecosystems beside the ``.ppk``/``.p8``
    # above: a signify/minisign secret key is ``<name>.sec``
    # beside its ``<name>.pub``, and a GPG revocation certificate
    # is ``<fingerprint>.rev`` (in ``openpgp-revocs.d``) — whoever
    # holds one can revoke the release key, so it is key material
    # even though it cannot sign. Both are short text files whose
    # contents carry no armored header the content scan knows, so
    # the suffix is the only signal, and backups refuse via the
    # mid-name check. The bare words are topics, so
    # ``sec-design.md``/``rev-design.md`` still ship.
    ".sec",
    ".rev",
    # Authenticator vault backups beside the ``backup_codes`` /
    # ``recovery_codes`` pairs below: a 2FAS backup is
    # ``<name>.2fas`` and an Authenticator Pro export is
    # ``<name>.authpro``, each carrying the TOTP seeds that are
    # the second factor itself. Their contents are JSON whose
    # seed fields no content pattern knows, so the suffix is the
    # only signal, and backups refuse via the mid-name check.
    ".2fas",
    ".authpro",
)
# Exact names other tooling writes credentials into: SSH private
# keys, the npm/PyPI/netrc credential files, kubeconfig
# (cluster client keys and tokens), and the client config files
# that hold passwords or tokens by design — MySQL ``.my.cnf`` /
# ``.mylogin.cnf``, libpq ``.pg_service.conf``, s3cmd ``.s3cfg``,
# and rclone's ``rclone.conf`` (OAuth tokens). A backup counts too
# (``.npmrc.bak``), via the ``stem.`` check in _looks_like_secret.
SECRET_NAMES = {
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "id_ed25519_sk",
    "id_ecdsa_sk",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "kubeconfig",
    "wallet.dat",
    ".htpasswd",
    ".pgpass",
    ".vault-token",
    ".ssh",
    ".aws",
    ".azure",
    ".docker",
    ".kube",
    ".boto",
    "auth.json",
    ".my.cnf",
    "my.cnf",
    ".mylogin.cnf",
    ".pg_service.conf",
    "pg_service.conf",
    ".s3cfg",
    "rclone.conf",
    # Shell/REPL/database histories (commands as typed, tokens and
    # passwords included), the client configs that carry basic-auth
    # credentials by design, and the browser credential stores
    # (saved logins, session cookies, autofill) other tooling
    # writes under exact names.
    ".bash_history",
    ".zsh_history",
    ".sh_history",
    ".ash_history",
    ".ksh_history",
    ".fish_history",
    "fish_history",
    ".python_history",
    ".node_repl_history",
    ".irb_history",
    ".pry_history",
    ".psql_history",
    ".mysql_history",
    ".rediscli_history",
    ".mongosh_history",
    ".sqlite_history",
    ".curlrc",
    ".wgetrc",
    ".dockercfg",
    "key4.db",
    "logins.json",
    "signons.sqlite",
    "cookies.sqlite",
    "login data",
    "web data",
    # The remaining browser credential stores beside those:
    # Chromium's extensionless ``Cookies`` jar and its
    # ``Local State`` file (which holds the os_crypt key that
    # decrypts the saved logins and cookies), the per-account
    # ``Login Data For Account`` beside ``Login Data``, and the
    # legacy/current NSS databases ``key3.db``/``cert8.db``/
    # ``cert9.db`` beside ``key4.db`` (encrypted private keys
    # and certificates). ``cookies`` and ``local state`` are
    # exact names, not secret words, so ``cookies-guide.md``
    # and ``local-state-design.md`` still ship.
    "cookies",
    "local state",
    "login data for account",
    "key3.db",
    "cert8.db",
    "cert9.db",
    # Application configs that hold secrets by design under exact
    # names: WordPress ``wp-config.php`` (database password and
    # salts), Terraform CLI ``.terraformrc``/``terraform.rc``
    # (credentials blocks with API tokens), Emacs/Gnus
    # ``.authinfo`` (passwords), Talos ``talosconfig`` (client
    # key, like kubeconfig), pip ``pip.conf``/``pip.ini`` and
    # Yarn ``.yarnrc.yml``/conda ``.condarc``/NuGet
    # ``nuget.config`` (index/registry credentials and API keys),
    # and the Azure MSAL token cache.
    "wp-config.php",
    ".terraformrc",
    "terraform.rc",
    ".authinfo",
    "authinfo",
    "talosconfig",
    "pip.conf",
    "pip.ini",
    ".yarnrc.yml",
    ".condarc",
    "nuget.config",
    "msal_token_cache.json",
    # Home-directory CLI credential stores under exact names,
    # beside ``.ssh``/``.aws``/``.docker`` above: RubyGems
    # ``.gemrc`` (API key), classic Yarn ``.yarnrc`` (registry
    # auth, beside ``.yarnrc.yml``), OpenStack ``clouds.yaml``
    # (cloud passwords), OVH ``.ovh.conf`` (application secret
    # and consumer key), Linode ``.linode-cli`` (API token),
    # Firebase CLI ``firebase-tools.json`` (OAuth tokens), Maven
    # ``settings-security.xml`` (the master password that
    # decrypts ``settings.xml``), and the credential
    # directories dbt (``profiles.yml`` warehouse passwords),
    # Fly.io/Railway/JFrog/glab (CLI auth tokens), and Maven
    # ``.m2`` (``settings.xml`` server passwords). A GNOME
    # ``*.keyring`` file is the desktop credential store itself.
    ".gemrc",
    ".yarnrc",
    "clouds.yaml",
    ".ovh.conf",
    ".linode-cli",
    "firebase-tools.json",
    "settings-security.xml",
    ".dbt",
    ".fly",
    ".railway",
    ".jfrog",
    ".glab-cli",
    ".m2",
    # Account rc files that hold passwords or tokens by design,
    # beside ``.curlrc``/``.wgetrc``/``.gemrc`` above: the mail
    # clients fetchmail (``.fetchmailrc`` server passwords),
    # msmtp (``.msmtprc``), mbsync (``.mbsyncrc`` ``Pass``),
    # OfflineIMAP (``.offlineimaprc``), esmtp (``.esmtprc``),
    # and mutt (``.muttrc`` ``imap_pass``/``smtp_pass``),
    # Alpine's saved-password ``.pine-passfile``, the XMPP
    # client mcabber (``.mcabberrc`` account password),
    # megatools (``.megarc`` account password), and the token
    # rc files Databricks (``.databrickscfg``), Sentry
    # (``.sentryclirc``), and Coveralls (``.coveralls.yml``
    # ``repo_token``). The chat-client directories beside them
    # hold the same material under generic inner names:
    # ``.irssi``/``.weechat``/``.hexchat`` (server and SASL
    # passwords) and Pidgin's ``.purple`` (``accounts.xml``
    # passwords in plaintext).
    ".fetchmailrc",
    ".msmtprc",
    ".mbsyncrc",
    ".offlineimaprc",
    ".esmtprc",
    ".muttrc",
    ".pine-passfile",
    ".mcabberrc",
    ".megarc",
    ".databrickscfg",
    ".sentryclirc",
    ".coveralls.yml",
    ".irssi",
    ".weechat",
    ".hexchat",
    ".purple",
    # Session-cookie and password-hash files beside
    # ``.htpasswd`` and the ``passwd`` word: git's HTTP cookie
    # jar ``.gitcookies`` (session cookies for the remotes it
    # fetches from), the X11/ICE session cookies
    # ``.Xauthority``/``.ICEauthority`` (whoever holds one can
    # connect to the display), Apache's ``.htdigest`` (digest
    # password hashes, beside ``.htpasswd``), and a copy of the
    # system ``shadow`` file (password hashes, beside the
    # ``passwd`` word). ``shadow`` is an exact name only, not a
    # secret word, so ``shadow-design.md`` still ships.
    ".gitcookies",
    ".xauthority",
    ".iceauthority",
    ".htdigest",
    "shadow",
    # Version-control metadata directories beside the credential
    # directories above: a nested checkout copied into a walked
    # directory carries its ``.git/config`` (remote URLs routinely
    # embed an access token), Mercurial's ``.hg/hgrc`` (auth
    # passwords), and Subversion's ``.svn`` plus the home
    # ``.subversion`` cache (``auth/`` holds server passwords,
    # plaintext by default), and Bazaar's ``.bzr``. The bare words
    # are topics, not stores (``git.md``, ``svn-design.md`` must
    # ship), so only the exact dotted directory names — and their
    # backups — refuse; see the embedded-stem exclusions below.
    ".git",
    ".hg",
    ".svn",
    ".subversion",
    ".bzr",
    # The remaining REPL/debugger/editor histories beside the
    # shell/REPL/database histories above: R ``.Rhistory``,
    # Octave ``.octave_hist``, gnuplot ``.gnuplot_history``,
    # the debuggers' ``.gdb_history``/``.lldb_history``, GHCi's
    # ``ghci_history``, Julia's ``repl_history.jl``, Elixir's
    # ``.iex_history``, less's ``.lesshst``, and Vim's
    # ``.viminfo`` (registers, search and command history —
    # whatever was pasted or typed, tokens included). The bare
    # words are topics, so ``history-design.md``,
    # ``vim-design.md``, and ``gdb-design.md`` still ship.
    ".rhistory",
    ".octave_hist",
    ".gnuplot_history",
    ".gdb_history",
    ".lldb_history",
    "ghci_history",
    "repl_history.jl",
    ".iex_history",
    ".lesshst",
    ".viminfo",
    # Cryptocurrency wallet/node data directories beside the
    # credential directories above: their keys sit under generic
    # inner names no other rule sees — Electrum's
    # ``wallets/default_wallet``, Solana's ``id.json`` (a bare
    # keypair byte array), IPFS's ``config`` (its identity
    # ``PrivKey`` as bare base64), geth's ``geth/nodekey`` under
    # ``.ethereum``, Bitcoin Core's ``.cookie`` RPC auth under
    # ``.bitcoin`` (``wallet.dat`` already refuses on its own),
    # and Monero's ``.bitmonero``. The bare words are topics, so
    # ``bitcoin.md``/``electrum-design.md``/``ipfs.md`` still
    # ship; only the exact dotted directory names — and their
    # backups — refuse. See the embedded-stem exclusions below.
    ".bitcoin",
    ".electrum",
    ".ethereum",
    ".solana",
    ".ipfs",
    ".bitmonero",
    # The access-point daemon's ``hostapd.conf`` holds the
    # ``wpa_passphrase`` in plaintext, beside the network
    # credential suffixes above. The bare word is a topic, so
    # ``hostapd-design.md`` still ships; only the exact config
    # name — embedded at a boundary, and its backups — refuses.
    # Its client counterpart is named by pattern rather than
    # exactly (``wpa_supplicant.conf`` and the per-interface
    # ``wpa_supplicant-wlan0.conf``), so it is a word pair below.
    "hostapd.conf",
    # The Android/Flutter signing-properties file beside the
    # ``*.jks``/``*.keystore`` suffixes above: ``key.properties``
    # (in ``android/``) holds ``storePassword``/``keyPassword`` in
    # plaintext by the platform's own documented convention, under
    # a name no word rule sees (``key`` alone is a topic). Only
    # the exact name — embedded at a boundary, and its backups —
    # refuses, so ``key-properties-guide.md`` and
    # ``properties-design.md`` still ship.
    "key.properties",
}
# Browser/mail profile directories beside the browser credential
# stores in SECRET_NAMES above: only some inner names refuse on
# their own (``logins.json``, ``key4.db``, ``Cookies``,
# ``Local State``), while the rest of a copied profile — history
# and session files (``places.sqlite``, ``sessionstore.jsonlz4``,
# Chrome's ``History``/``Current Session``), form history, and
# Thunderbird's mail folders under ``ImapMail/`` — sit under
# generic names no other rule sees, so the profile root itself
# must refuse: Firefox ``.mozilla``, Thunderbird ``.thunderbird``,
# and the Chromium-family profile roots under ``~/.config``
# (``google-chrome`` and its beta/unstable channels, ``chromium``,
# Brave's ``BraveSoftware``/``Brave-Browser``, ``microsoft-edge``,
# ``vivaldi``, ``opera``). These are exact names only, checked
# separately below, because the SECRET_NAMES backup rule
# (``stem.``) would also refuse an innocent ``google-chrome.md``
# or ``chromium.md`` guide; a backup of the profile root
# (``google-chrome.bak``, ``.mozilla.old``) still refuses, and
# ``mozilla.md``/``thunderbird.md``/``firefox.md``/
# ``brave-design.md`` still ship.
SECRET_PROFILE_DIRS = {
    ".mozilla",
    ".thunderbird",
    "google-chrome",
    "google-chrome-beta",
    "google-chrome-unstable",
    "chromium",
    "bravesoftware",
    "brave-browser",
    "microsoft-edge",
    "microsoft-edge-beta",
    "vivaldi",
    "opera",
}
# Whole delimited words that name a credential store wherever they
# appear in a file or directory name: credentials.json, secrets/,
# password.txt. Delimited, so tokenizer.ts and secretary.md — words
# merely containing a substring — are not refused.
SECRET_WORDS = {
    "credential",
    "credentials",
    "secret",
    "secrets",
    "password",
    "passwords",
    "passwd",
    "apikey",
    "privatekey",
    "keystore",
    "mnemonic",
    "keychain",
    "passphrase",
    "passphrases",
    "keypair",
    "keypairs",
    "secring",
    "gnupg",
    "kubeconfig",
    "netrc",
    "htpasswd",
}
# Plurals of the single words count exactly like singulars, the
# same rule the word pairs below already follow: only some
# plurals were listed by hand (credentials, secrets, passwords,
# passphrases, keypairs), so a ``keystores/`` directory (the
# Foundry/Ethereum keystore directory), a ``mnemonics.txt``
# backup, a ``keychains/`` copy, ``secrings``, ``passwds``,
# ``htpasswds``, ``kubeconfigs``, ``netrcs``, and ``gnupgs``
# collected and would have shipped while their singulars
# refused. ``keyrings`` is added on its own: it is the GNOME
# credential-store directory (``~/.local/share/keyrings``),
# while the singular stays a topic word (``keyring-design.md``
# must ship, and a ``*.keyring`` file already refuses by suffix).
SECRET_WORDS |= {
    word + "s" for word in SECRET_WORDS if not word.endswith("s")
}
SECRET_WORDS.add("keyrings")
# Delimited word pairs with the same meaning: private_key.txt,
# api-key.json, access_token.txt, refresh_token.txt, ssh_key.txt,
# signing-key.txt. "key" or "token" alone is not secret-looking
# (INIT_KEY_CEREMONY.md and token-design.md must ship).
SECRET_WORD_PAIRS = {
    ("private", "key"),
    ("api", "key"),
    ("api", "token"),
    ("access", "token"),
    ("auth", "token"),
    ("refresh", "token"),
    ("ssh", "key"),
    ("signing", "key"),
    ("seed", "phrase"),
    ("recovery", "phrase"),
    ("service", "account"),
    ("bearer", "token"),
    ("session", "token"),
    # Password-manager exports are the whole vault in one file,
    # usually plaintext CSV/JSON under exactly these names.
    ("bitwarden", "export"),
    ("lastpass", "export"),
    ("keepass", "export"),
    ("1password", "export"),
    # A Firebase Admin SDK key file is named
    # ``<project>-firebase-adminsdk-<id>.json`` and carries a
    # service-account private key; an OAuth ``token_cache`` is
    # cached bearer tokens by name.
    ("firebase", "adminsdk"),
    ("token", "cache"),
    # Keys and tokens named for their job rather than their kind:
    # a ``deploy_key`` is an SSH private key, an
    # ``encryption_key``/``hmac_key``/``master_key`` is the
    # secret itself, and a ``github_token``/``gitlab_token``/
    # ``ci_token``/``npm_token``/``pypi_token``/``bot_token`` is
    # a bearer credential saved under the service it unlocks.
    # ``backup_codes`` are the one-time codes that bypass a
    # second factor, and ``vault_pass`` is the Ansible vault
    # password file by convention. ``recovery_codes`` are the
    # same one-time codes under the other name services give
    # them, beside ``recovery_phrase`` above.
    ("deploy", "key"),
    ("encryption", "key"),
    ("hmac", "key"),
    ("master", "key"),
    ("github", "token"),
    ("gitlab", "token"),
    ("ci", "token"),
    ("npm", "token"),
    ("pypi", "token"),
    ("bot", "token"),
    ("backup", "code"),
    ("recovery", "code"),
    ("vault", "pass"),
    # The Wi-Fi client config is named by pattern, not exactly:
    # ``wpa_supplicant.conf`` and the per-interface
    # ``wpa_supplicant-wlan0.conf`` both hold network PSKs in
    # plaintext, beside ``hostapd.conf`` in SECRET_NAMES and
    # the ``*.nmconnection``/``*.psk`` suffixes above. Either
    # word alone is a topic (``wpa-design.md``,
    # ``supplicant-design.md`` ship); the pair is the config.
    ("wpa", "supplicant"),
    # The second factor itself, beside its one-time
    # ``backup_codes``/``recovery_codes`` above: an Aegis vault
    # or backup (``aegis-vault.json``, ``aegis-backup.json``),
    # an andOTP backup, a FreeOTP token export, and a TOTP/OTP
    # seed or authenticator/2FA backup under the names those
    # exports actually get — whoever holds one mints valid
    # codes forever, which is stronger than a backup code. A
    # ``seed_backup`` is the same material for a wallet. Either
    # word alone is a topic (``totp-design.md``,
    # ``authenticator-design.md``, ``backup-design.md``,
    # ``seed-design.md``, ``aegis-design.md`` ship); the pair
    # is the vault.
    ("aegis", "backup"),
    ("aegis", "vault"),
    ("andotp", "backup"),
    ("freeotp", "token"),
    ("totp", "seed"),
    ("totp", "backup"),
    ("otp", "seed"),
    ("authenticator", "backup"),
    ("authenticator", "seed"),
    ("2fa", "backup"),
    ("2fa", "seed"),
    ("seed", "backup"),
}
# Plurals count exactly like singulars: the single words above
# already carry both forms (credentials, secrets, passwords), but
# the pairs did not, so a ``private_keys/`` directory or the
# ``access_tokens.db`` other tooling writes collected and would
# have shipped while ``private_key.txt`` refused.
SECRET_WORD_PAIRS |= {
    (first, second + "s") for first, second in SECRET_WORD_PAIRS
}
# The same pairs written as one word count too: ``accesstoken.txt``
# and ``signingkey.txt`` are the delimited names with the delimiter
# dropped, and ``privatekey``/``apikey`` above already conceded the
# point for two of them. CamelCase spellings (``accessToken.json``,
# the cache file other tooling writes) are split at the case
# boundary in _looks_like_secret, so they reach the pair check.
SECRET_WORDS |= {
    first + second for first, second in SECRET_WORD_PAIRS
}
# The exact names above also count embedded in a longer name, at a
# non-alphanumeric boundary on both sides: ``backup_id_rsa`` and
# ``id_rsa_backup`` are the same SSH key under the names a copy
# actually gets, and ``my-wallet.dat`` / ``prod-auth.json`` /
# ``my-rclone.conf`` are the same credential files with a prefix.
# Exact/startswith matching shipped all of them. The dotless
# spelling counts too (``pgpass.conf``, ``vault-token.txt``,
# ``mylogin.cnf``, ``s3cfg.ini``, ``prod.npmrc``), except for the
# credential directories, whose bare words name topics, not
# stores: ``ssh-design.md``/``docker-design.md``/``kube-design.md``
# and ``railway.md``/``fly-design.md``/``dbt-design.md`` must
# ship, so ``ssh``/``aws``/``azure``/``docker``/``kube``/
# ``boto``/``dbt``/``fly``/``railway``/``jfrog``/``glab-cli``/
# ``m2`` are not embedded stems — only the exact dotted
# directory names (and their backups) refuse. The chat-client
# directories follow the same rule: ``irssi.md``/
# ``weechat.md``/``hexchat.md``/``purple.md`` are topics, so
# ``irssi``/``weechat``/``hexchat``/``purple`` are not
# embedded stems either. The boundary rule keeps
# ``dummy.cnf`` (``my.cnf`` preceded by a letter) and
# ``oauth.json`` (``auth.json`` preceded by a letter) innocent.
# A bare word stem (``npmrc``, ``pgpass``) counts only at the
# end of the name or before an extension dot, so a guide about
# the file (``npmrc-guide.md``) still ships; a stem carrying
# its own dot or underscore (``id_rsa``, ``wallet.dat``) counts
# at any boundary, ``id_rsa_backup`` included.
_EMBEDDED_SECRET_NAMES = SECRET_NAMES | {
    stem.lstrip(".")
    for stem in SECRET_NAMES
    if stem.lstrip(".")
    not in {
        "ssh",
        "aws",
        "azure",
        "docker",
        "kube",
        "boto",
        "dbt",
        "fly",
        "railway",
        "jfrog",
        "glab-cli",
        "m2",
        "irssi",
        "weechat",
        "hexchat",
        "purple",
        # The version-control directories follow the same rule:
        # ``git.md``/``svn-design.md``/``subversion-design.md``
        # are topics, so only the exact dotted names refuse.
        "git",
        "hg",
        "svn",
        "subversion",
        "bzr",
        # The wallet/node directories follow the same rule:
        # ``bitcoin.md``/``electrum-design.md``/
        # ``ethereum-design.md``/``solana-design.md``/
        # ``ipfs.md``/``monero-design.md`` are topics, so only
        # the exact dotted names refuse.
        "bitcoin",
        "electrum",
        "ethereum",
        "solana",
        "ipfs",
        "bitmonero",
    }
}


def _embedded_secret_name(lowered: str) -> bool:
    for stem in _EMBEDDED_SECRET_NAMES:
        start = lowered.find(stem)
        while start != -1:
            end = start + len(stem)
            before_ok = start == 0 or not lowered[start - 1].isalnum()
            if "." in stem or "_" in stem:
                after_ok = (
                    end == len(lowered) or not lowered[end].isalnum()
                )
            else:
                after_ok = end == len(lowered) or lowered[end] == "."
            if before_ok and after_ok:
                return True
            start = lowered.find(stem, start + 1)
    return False


def _looks_like_secret(name: str) -> bool:
    """True if a file name looks like a private key or credential file.

    A secret suffix counts in the middle of a name too:
    ``release.key.bak`` is a backup of a key, not a document about
    one, and suffix-only matching shipped it. ``.envrc`` counts
    with ``.env``/``.env.*`` — it is where direnv users keep the
    same values. An ``env``/``envrc`` dot-component counts wherever
    it sits: ``prod.env``, ``config.env.bak``, and ``.envrc.bak``
    are the same dotenv file under the names deployment tooling
    actually gives it, and startswith-only matching shipped all
    three (``vite-env.d.ts`` is unaffected — ``vite-env`` is not an
    ``env`` component). Key containers (``.p12``/``.pfx``/
    ``.keystore``/``.jks``, and a bare ``keystore.json``), password
    databases (``.kdbx``), and PuTTY private keys (``.ppk``) count
    with ``.key``/``.pem``. So do the credential files other
    tooling writes by exact name — ``.npmrc``, ``.pypirc``,
    ``.netrc``, ``kubeconfig`` (backups included) — and delimited
    ``refresh_token``/``api_token``/``ssh_key``/``signing-key``
    names, all of which collected and would have shipped. So
    does wallet recovery material — a ``mnemonic.txt``, a
    ``seed-phrase``/``recovery_phrase`` note, a ``wallet.dat``,
    a ``login.keychain-db`` — and the remaining key containers
    other tooling writes: an Apple ``.p8`` signing key, an
    ``.ovpn`` profile (which embeds its private key), a legacy
    KeePass ``.kdb``, and a cloud ``service-account.json`` key
    file. ``seed``/``recovery``/``wallet`` alone stay innocent
    (``seed.ts``, ``recovery.md``, ``wallet-design.md`` ship).
    Infrastructure state and credential files count too:
    ``terraform.tfstate``/``prod.tfvars`` (state and variable
    files hold secrets in plaintext, backups included, via the
    dot-component check), the FIDO-backed SSH key names
    ``id_ed25519_sk``/``id_ecdsa_sk``, ``.htpasswd`` (password
    hashes), ``.pgpass`` (database passwords), ``.vault-token``,
    and Kerberos ``*.keytab`` files — all collected and would
    have shipped. ``state.md``/``vars.md``/``terraform-design.md``
    stay innocent. Plural pair names count like singulars
    (``private_keys/``, ``access_tokens.db``, ``api_tokens.txt``),
    as do ``bearer_token``/``session_token`` beside the other
    token names, and the remaining single-word stores:
    ``passphrase.txt``, ``keypair.json``, a GPG ``secring.gpg``,
    and a ``.gnupg`` directory. So do the credential directories
    other tooling keeps under the home directory — ``.ssh``,
    ``.aws``, ``.azure``, ``.docker`` (its ``config.json`` holds
    registry auth), ``.kube`` — beside ``.gnupg``, an ``auth.json``
    (Composer/Docker-style registry credentials), a legacy
    ``.boto``, and the remaining key containers ``*.jwk`` (a
    private JWK) and ``*.pkcs12`` beside ``*.p12``; all collected
    and would have shipped. ``tokens.md``/``keys.md``/
    ``session-design.md``/``ssh-design.md``/``docker-design.md``/
    ``auth-design.md`` stay innocent — ``key``/``token``/``auth``
    alone still ship. CamelCase and concatenated spellings of the
    pairs count like the delimited ones: the word split knew only
    non-alphanumeric delimiters, so ``accessToken.json`` (the cache
    file other tooling writes), ``signingKey.txt``, ``sshKey.txt``,
    ``seedPhrase.txt``, and ``accesstoken.txt`` collected and would
    have shipped while ``access_token.txt`` refused — in a
    TypeScript-frontend project, camelCase is the spelling a stray
    credential file is most likely to carry. A trailing number on
    a word (``access_token2.txt``, a numbered copy) does not save
    it either. ``publicKey.txt``, ``tokenDesign.md``, and
    ``tokenizer.ts`` stay innocent. The exact-name credential
    files count under their variant spellings too: ``kubeconfig``
    as an extension (``prod.kubeconfig``,
    ``admin.kubeconfig.yaml`` — how cluster exports are actually
    named), the Windows ``_netrc`` spelling curl and git read
    there, and a bare ``htpasswd`` beside ``.htpasswd`` all
    collected and would have shipped while the canonical names
    refused, as did the client config files that hold passwords
    or tokens by design: MySQL ``.my.cnf``/``.mylogin.cnf``,
    libpq ``.pg_service.conf``, s3cmd ``.s3cfg``, and rclone's
    ``rclone.conf`` (backups included). ``kube-design.md``,
    ``mysql-design.md``, and ``rclone-design.md`` stay innocent.
    The exact names count embedded in a longer name too, at a
    non-alphanumeric boundary: ``backup_id_rsa``,
    ``id_rsa_backup``, ``old_id_ed25519``, ``my-wallet.dat``,
    ``prod-auth.json``, and ``my-rclone.conf`` collected and
    would have shipped while the canonical names refused, as did
    the dotless spellings ``pgpass.conf``, ``vault-token.txt``,
    ``mylogin.cnf``, ``s3cfg.ini``, and ``prod.npmrc``.
    ``dummy.cnf``, ``oauth.json``, ``ssh-design.md``, and
    ``docker-design.md`` stay innocent. So do the credential
    stores that are not key files at all: shell/REPL/database
    histories (``.bash_history``, ``.zsh_history``,
    ``.python_history``, ``.psql_history`` — commands as typed,
    tokens and passwords included), the client configs carrying
    basic-auth credentials by design (``.curlrc``, ``.wgetrc``,
    ``.dockercfg``), browser credential stores (``key4.db`` +
    ``logins.json``, ``cookies.sqlite``, Chrome's ``Login Data``
    / ``Web Data``), and password-manager exports — the whole
    vault in one usually-plaintext file (``bitwarden_export`` /
    ``lastpass-export`` / ``keepass_export`` /
    ``1password_export``, and the ``.1pux`` / ``.agilekeychain``
    / ``.opvault`` containers) — all collected and would have
    shipped. ``history-design.md``, ``browser-history.md``,
    ``export-guide.md``, ``login-design.md``, ``curl-design.md``,
    and ``bitwarden-design.md`` stay innocent. So do the
    application configs that hold secrets by design under exact
    names — WordPress ``wp-config.php`` (database password and
    salts), Terraform CLI ``.terraformrc``/``terraform.rc``
    (credentials blocks), Emacs ``.authinfo``, Talos
    ``talosconfig``, pip ``pip.conf``/``pip.ini``, Yarn
    ``.yarnrc.yml``, conda ``.condarc``, NuGet ``nuget.config``
    — and the credential files named by pattern rather than
    exactly: a ``<project>-firebase-adminsdk-<id>.json``
    service-account key and an OAuth ``token_cache`` (the Azure
    ``msal_token_cache.json`` included); all collected and would
    have shipped. ``terraform-design.md``,
    ``wordpress-design.md``, ``authinfo-design.md``,
    ``talos-design.md``, ``firebase-design.md``,
    ``pip-design.md``, ``yarn-design.md``, ``conda-design.md``,
    ``nuget-design.md``, and ``token-design.md`` stay innocent.
    So do the remaining home-directory CLI credential stores:
    RubyGems ``.gemrc``, classic Yarn ``.yarnrc``, OpenStack
    ``clouds.yaml``, OVH ``.ovh.conf``, Linode ``.linode-cli``,
    Firebase CLI ``firebase-tools.json``, Maven
    ``settings-security.xml``, the ``.dbt``/``.fly``/
    ``.railway``/``.jfrog``/``.glab-cli``/``.m2`` credential
    directories beside ``.ssh``/``.aws``/``.docker``, and a
    GNOME ``login.keyring`` — all collected and would have
    shipped. ``gemrc-guide.md``, ``cloud-design.md``,
    ``railway.md``, ``fly-design.md``, ``dbt-design.md``,
    ``m2-design.md``, ``keyring-design.md``,
    ``settings-design.md``, ``linode-design.md``, and
    ``ovh-design.md`` stay innocent. So do keys and tokens named
    for their job rather than their kind — a ``deploy_key`` (an
    SSH private key), ``encryption_key``/``hmac_key``/
    ``master_key``, a ``github_token``/``gitlab_token``/
    ``ci_token``/``npm_token``/``pypi_token``/``bot_token``
    saved under the service it unlocks, ``backup_codes`` (the
    one-time codes that bypass a second factor), and
    ``vault_pass`` (the Ansible vault password file) — all
    collected and would have shipped while ``private_key.txt``
    and ``access_token.txt`` refused. ``deploy-design.md``,
    ``encryption-design.md``, ``master-design.md``,
    ``github-design.md``, ``backup-design.md``, and
    ``vault-design.md`` stay innocent. So do the plurals of the
    single secret words — ``keystores/``, ``mnemonics.txt``,
    ``keychains/``, ``secrings``, ``passwds``, ``htpasswds``,
    ``kubeconfigs``, ``netrcs``, ``gnupgs``, and the GNOME
    ``keyrings`` directory — which collected while their
    singulars refused, because only some plurals were listed by
    hand. ``keyring-design.md`` stays innocent. So do the
    binary key/wallet containers beside the listed ones — a
    PKCS#8 private key (``platform.pk8`` / ``*.pkcs8``), the
    Java/BouncyCastle keystores ``*.jceks``/``*.bks``, and a
    KDE KWallet ``*.kwl`` — whose binary contents the
    armored-block scan cannot see. ``pk8-design.md`` stays
    innocent. So do the account rc files that hold passwords
    or tokens by design beside ``.curlrc``/``.wgetrc``/
    ``.gemrc`` — the mail clients ``.fetchmailrc``,
    ``.msmtprc``, ``.mbsyncrc``, ``.offlineimaprc``,
    ``.esmtprc``, and ``.muttrc``, Alpine's
    ``.pine-passfile``, the XMPP client ``.mcabberrc``,
    megatools' ``.megarc``, and the token rc files
    ``.databrickscfg``, ``.sentryclirc``, and
    ``.coveralls.yml`` — and the chat-client directories
    ``.irssi``/``.weechat``/``.hexchat``/``.purple``, whose
    generic inner names hold server passwords; all collected
    and would have shipped. ``fetchmail-design.md``,
    ``mutt-design.md``, ``irssi.md``, ``weechat.md``,
    ``purple.md``, ``sentry-design.md``,
    ``databricks-design.md``, and ``coveralls-design.md``
    stay innocent. So do the session-cookie and
    password-hash files beside ``.htpasswd`` and the
    ``passwd`` word — git's HTTP cookie jar ``.gitcookies``,
    the X11/ICE session cookies ``.Xauthority``/
    ``.ICEauthority``, Apache's ``.htdigest``, and a copy of
    the system ``shadow`` file — all collected and would have
    shipped. ``shadow-design.md``, ``x11-design.md``, and
    ``git-design.md`` stay innocent. So do ``recovery_codes``
    — the same one-time second-factor codes as
    ``backup_codes``, under the other name services give them,
    beside ``recovery_phrase``; delimited, plural,
    concatenated, and camelCase spellings all collected while
    ``backup_codes.txt`` refused. ``recovery-design.md``,
    ``recovery.md``, and ``code-design.md`` stay innocent. So
    do the remaining browser credential stores beside
    ``key4.db``/``logins.json``/``cookies.sqlite``/``Login
    Data`` — Chromium's extensionless ``Cookies`` jar, its
    ``Local State`` file holding the os_crypt key that
    decrypts the saved logins and cookies, the per-account
    ``Login Data For Account``, the NSS databases
    ``key3.db``/``cert8.db``/``cert9.db``, and Safari's binary
    ``Cookies.binarycookies`` — all collected and would have
    shipped. ``cookies-guide.md``, ``cookie-design.md``,
    ``local-state-design.md``, ``key-design.md``, and
    ``cert-design.md`` stay innocent. So do the
    version-control metadata directories beside the credential
    directories — a nested checkout's ``.git`` (its ``config``
    remote URLs routinely embed an access token), Mercurial's
    ``.hg``, Subversion's ``.svn`` and the ``.subversion``
    password cache, and Bazaar's ``.bzr`` — all collected and
    would have shipped. ``git.md``, ``git-design.md``,
    ``svn-design.md``, and ``subversion-design.md`` stay
    innocent. So do the remaining REPL/debugger/editor
    histories beside the shell histories — R ``.Rhistory``,
    Octave ``.octave_hist``, gnuplot ``.gnuplot_history``,
    ``.gdb_history``/``.lldb_history``, GHCi's
    ``ghci_history``, Julia's ``repl_history.jl``, Elixir's
    ``.iex_history``, less's ``.lesshst``, and Vim's
    ``.viminfo`` (registers and command history, whatever was
    pasted or typed) — all collected and would have shipped.
    ``history-design.md``, ``vim-design.md``, and
    ``gdb-design.md`` stay innocent. So do the cryptocurrency
    wallet/node data directories beside the credential
    directories — ``.bitcoin``, ``.electrum``, ``.ethereum``,
    ``.solana``, ``.ipfs``, ``.bitmonero`` — whose keys sit
    under generic inner names (``wallets/default_wallet``,
    ``id.json``, ``config``, ``geth/nodekey``, ``.cookie``) no
    other rule sees, and a Monero ``*.keys`` wallet file.
    ``bitcoin.md``, ``electrum-design.md``, ``ipfs.md``, and
    ``keys-design.md`` stay innocent. So do the network
    credential files beside the ``.ovpn`` profile — a
    NetworkManager ``*.nmconnection`` keyfile (Wi-Fi PSK and
    VPN secrets in plaintext), iwd's per-network ``*.psk`` /
    ``*.8021x`` files, the access-point ``hostapd.conf``, and
    the Wi-Fi client ``wpa_supplicant.conf`` /
    ``wpa_supplicant-wlan0.conf`` — all collected and would
    have shipped. ``wifi-design.md``, ``network-design.md``,
    ``hostapd-design.md``, ``wpa-design.md``,
    ``psk-design.md``, and ``nmconnection-design.md`` stay
    innocent. So do the signing keys of other ecosystems beside
    the ``.ppk``/``.p8`` containers — a signify/minisign secret
    key ``<name>.sec``, a GPG revocation certificate
    ``<fingerprint>.rev`` (whoever holds one can revoke the
    release key), and the Android/Flutter ``key.properties``
    holding the keystore passwords in plaintext — all collected
    and would have shipped. ``sec-design.md``, ``rev-design.md``,
    ``key-properties-guide.md``, and ``properties-design.md``
    stay innocent. So do browser/mail profile directories beside
    the browser credential stores — Firefox ``.mozilla``,
    Thunderbird ``.thunderbird``, and the Chromium-family profile
    roots ``google-chrome``, ``chromium``, Brave's
    ``BraveSoftware``/``Brave-Browser``, ``microsoft-edge``,
    ``vivaldi``, and ``opera`` (backups included) — whose history,
    session, form-history, and mail files sit under generic inner
    names (``places.sqlite``, ``History``, ``ImapMail/``) no other
    rule sees, while only some inner stores (``logins.json``,
    ``Cookies``) refused on their own. Exact names only, so
    ``google-chrome.md``, ``chromium.md``, ``mozilla.md``,
    ``thunderbird.md``, ``firefox.md``, and ``brave-design.md``
    stay innocent.
    """
    lowered = name.lower()
    if (
        lowered.endswith(SECRET_SUFFIXES)
        or any(f"{suffix}." in lowered for suffix in SECRET_SUFFIXES)
        or lowered in SECRET_NAMES
        or any(lowered.startswith(f"{stem}.") for stem in SECRET_NAMES)
        or lowered in SECRET_PROFILE_DIRS
        or any(
            lowered.startswith(f"{stem}.{backup}")
            for stem in SECRET_PROFILE_DIRS
            for backup in ("bak", "old", "backup", "orig")
        )
        or _embedded_secret_name(lowered)
        or any(
            component in ("env", "envrc", "tfstate", "tfvars")
            for component in lowered.split(".")
        )
    ):
        return True
    # Split camelCase at the case boundary (accessToken -> access
    # Token, SSHKey -> SSH Key) before lowering, or the pair check
    # below never sees the two words. Trailing digits are dropped
    # per word, so a numbered copy (access_token2) matches too.
    spaced = re.sub(
        r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", name
    )
    words = [
        stripped
        for word in re.split(r"[^a-z0-9]+", spaced.lower())
        if (stripped := word.rstrip("0123456789"))
    ]
    if any(word in SECRET_WORDS for word in words):
        return True
    return any(
        pair in SECRET_WORD_PAIRS for pair in zip(words, words[1:])
    )


# A release directory is copied and extracted on other machines,
# whose filesystems may fold case (default macOS/Windows) or
# normalize Unicode (macOS): ``docs/Readme.md`` and ``docs/README.md``
# are two files here and one file there, so extraction silently
# overwrites one signed file with the other and the tree that
# arrives is not the tree that was signed. The same goes for names
# Windows cannot represent at all (reserved device names, ``:`` and
# friends, trailing dots/spaces it strips — ``trail.`` arriving as
# ``trail``) and for control characters, which can also spoof the
# verifier's own output when a path is printed. Release paths must
# therefore be portable and collision-free under case folding and
# NFC normalization, directories included (``Docs/`` vs ``docs/``
# merge on extraction). Invisible characters are refused for the
# same reason: a bidi override (U+202E), a zero-width space, or a
# lone surrogate (how a non-UTF-8 file name arrives from the
# filesystem, and how hostile manifest JSON spells one) makes the
# name a reader sees different from the name that was signed, can
# spoof the verifier's own output, and a surrogate cannot even be
# encoded into the canonical bytes that get signed. Nothing in a
# real release is refused: the tree's own names are plain ASCII.
_WINDOWS_RESERVED_NAMES = (
    {"con", "prn", "aux", "nul"}
    | {f"com{digit}" for digit in range(10)}
    | {f"lpt{digit}" for digit in range(10)}
)
_PORTABLE_FORBIDDEN_CHARS = set('<>:"|?*')


def _portable_path_error(path: str) -> str | None:
    """Reason ``path`` cannot ship in a release, or None if it can."""
    if unicodedata.normalize("NFC", path) != path:
        return "is not NFC-normalized"
    for part in path.split("/"):
        if part != part.rstrip(" ."):
            return "has a component ending in a dot or space"
        if any(
            ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F for char in part
        ):
            return "contains a control character"
        if any(not char.isprintable() for char in part):
            # Bidi overrides, zero-width/format characters, line
            # separators, unassigned code points, lone surrogates:
            # invisible in a listing, so the displayed name is not
            # the signed name.
            return "contains an invisible or non-printable character"
        if any(char in _PORTABLE_FORBIDDEN_CHARS for char in part):
            return "contains a character Windows forbids in file names"
        if part.split(".")[0].rstrip(" ").casefold() in (
            _WINDOWS_RESERVED_NAMES
        ):
            return "uses a reserved Windows device name"
    return None


def _path_collision_errors(paths: list[str]) -> list[str]:
    """Errors where two paths (or their directories) collide folded.

    Every prefix is checked, so ``Docs/a.md`` against ``docs/b.md``
    fails for the directory merge even though the files differ.
    """
    errors: list[str] = []
    seen: dict[str, str] = {}
    reported: set[tuple[str, str]] = set()
    for path in paths:
        parts = path.split("/")
        for index in range(1, len(parts) + 1):
            prefix = "/".join(parts[:index])
            folded = unicodedata.normalize("NFC", prefix).casefold()
            existing = seen.setdefault(folded, prefix)
            if existing != prefix and (existing, prefix) not in reported:
                reported.add((existing, prefix))
                errors.append(
                    "paths collide on case-insensitive or "
                    f"normalization-insensitive filesystems: "
                    f"{_display_path(existing)!r} and {_display_path(prefix)!r}"
                )
    return errors


def _path_bytes(path: str) -> bytes:
    """``path`` as the bytes its name actually carries.

    A file name that is not valid UTF-8 reaches here with
    surrogateescape code points; encoding those back with
    surrogateescape returns the raw name bytes a credential
    scan must search (a yEnc body named into a path is
    high bytes, not text), where surrogatepass would search
    the three-byte UTF-8 of each surrogate instead and miss
    it. A surrogate outside the escape range (a planted
    manifest string) falls back to surrogatepass.
    """
    try:
        return path.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return path.encode("utf-8", "surrogatepass")


def _display_path(path: str) -> str:
    """``path`` for an error message, with control chars escaped.

    A planted file name carrying terminal escape sequences must not
    be able to rewrite the verifier's output when it is reported,
    and a bidi override or lone surrogate must not make the
    reported name read as a different one (or fail to print). A
    path that itself carries recognizable private-key/credential material
    (see ``_PRIVATE_KEY_BLOCK_RE`` below), raw, base64/hex/base32/base85/base58/Crockford/Z85-encoded,
    byte-array-encoded, uuencode/xxencode, base45, BinHex,
    yEnc-encoded or ROT13/ROT47/Atbash/keyboard-shifted-encoded,
    escape-encoded or Unicode-folded, is redacted at the match:
    reporting the refusal must not re-publish the key into logs.
    """
    redacted = _redact_encoded_credentials(
        _PRIVATE_KEY_BLOCK_RE.sub(
            b"<redacted-private-key>",
            _path_bytes(path),
        )
    ).decode("utf-8", "surrogateescape")
    if any(not char.isprintable() for char in redacted):
        return repr(redacted)
    return redacted


def _display_signer(value: str) -> str:
    """A manifest signer string for an error message.

    A real signer is 64 hex chars and prints as itself; anything
    else is untrusted text that must not carry terminal escapes or
    bidi overrides into the verifier's report, so it is repr'd.
    """
    if re.fullmatch(r"[0-9a-fA-F]{64}", value):
        return value.lower()
    return repr(value)


def _is_included(path: Path) -> bool:
    """True if a path inside a walked directory belongs in a release."""
    if any(part in EXCLUDE_NAMES for part in path.parts):
        return False
    if path.suffix in EXCLUDE_SUFFIXES:
        return False
    return True


def _link_count(path: Path) -> int:
    """Number of hard links naming ``path`` (1 for an ordinary file).

    A hard link is a second name for the same file, so it defeats
    every path-based check the way a symlink does, without looking
    like one: ``docs/notes.md`` hard-linked to the private release
    key outside the repo is not secret-looking, is not a symlink,
    and copying it ships the key's bytes. In a release tree the
    same link lets a write through the other name change a
    verified file after verification. Platforms that do not report
    link counts return 1 and are unaffected.
    """
    try:
        return path.stat().st_nlink
    except OSError:
        return 1


def collect_release_files(root: Path) -> list[Path]:
    """All files that belong in a release, as paths relative to ``root``.

    The list is sorted, so two runs over the same tree produce the
    same order. Files that do not exist yet (``frontend/dist`` before
    a build, ``RELEASE_KEY.pub`` before the maintainer creates a key)
    are simply absent.
    """
    root = Path(root)
    found: list[Path] = []
    refused: list[str] = []
    missing: list[str] = []
    for name in INCLUDE_FILES:
        candidate = root / name
        if candidate.is_symlink():
            refused.append(f"{name} (symlink)")
        elif candidate.is_file() and _link_count(candidate) > 1:
            refused.append(
                f"{name} (hard link, {_link_count(candidate)} links)"
            )
        elif candidate.is_file():
            found.append(Path(name))
        elif candidate.exists():
            # Present but not a regular file (a directory or FIFO
            # named RELEASE_KEY.pub, say): the optional file is
            # optional only when absent. Silently omitting a
            # present-but-wrong-typed trust anchor would cut a
            # release whose embedded anchor is not what the tree
            # appears to carry.
            refused.append(f"{name} (not a regular file)")
        elif name not in OPTIONAL_FILES:
            missing.append(name)
    for dirname in INCLUDE_DIRS:
        base = root / dirname
        if base.is_symlink():
            refused.append(f"{dirname} (symlink)")
            continue
        if not base.is_dir():
            missing.append(f"{dirname}/")
            continue
        contributed = 0

        def _walk_error(exc: OSError) -> None:
            # An unreadable directory must refuse by name, never
            # silently omit whatever it holds: rglob/glob swallow
            # permission errors, so a mode-000 subdirectory beside
            # readable files collected as if it did not exist and
            # the signed manifest blessed a tree missing part of
            # itself. os.walk reports the failure instead.
            where = (
                Path(exc.filename).relative_to(root).as_posix()
                if exc.filename
                else dirname
            )
            refused.append(
                f"{_display_path(where)} (unreadable directory)"
            )

        for dirpath, dirnames, filenames in os.walk(
            base, onerror=_walk_error
        ):
            dirnames.sort()
            filenames.sort()
            for name in dirnames + filenames:
                path = Path(dirpath) / name
                relative = path.relative_to(root)
                # A symlink's target can live anywhere — including the
                # maintainer's private release key — and copying it would
                # ship the target's bytes under the link's innocent name.
                # A hard link does the same with no visible link at all:
                # the innocent name *is* the key file. Secret-looking
                # names are refused for the same reason. All three stop
                # the release instead of being silently skipped, so the
                # maintainer moves the file out of the tree.
                if path.is_symlink():
                    refused.append(f"{_display_path(relative.as_posix())} (symlink)")
                    continue
                # A secret-looking directory component is a secret too:
                # docs/.env/prod or scripts/id_rsa/backup carries an
                # innocent file name under a name that must never ship.
                if any(_looks_like_secret(part) for part in relative.parts):
                    refused.append(
                        f"{_display_path(relative.as_posix())} "
                        "(looks like a secret)"
                    )
                    continue
                if path.is_dir():
                    continue
                if not path.is_file():
                    # A FIFO, socket, or device is present but not a
                    # file that can ship; skipping it silently would
                    # hide exactly the kind of stray entry the loud
                    # refusals above exist to surface.
                    refused.append(
                        f"{_display_path(relative.as_posix())} "
                        "(not a regular file)"
                    )
                    continue
                if _link_count(path) > 1:
                    refused.append(
                        f"{_display_path(relative.as_posix())} (hard link, "
                        f"{_link_count(path)} links)"
                    )
                    continue
                if _is_included(relative):
                    found.append(relative)
                    contributed += 1
        if contributed == 0:
            missing.append(f"{dirname}/ (empty)")
    # Portable, collision-free names only (see _portable_path_error):
    # refusing here stops the maintainer signing a tree that
    # extraction on another filesystem would silently merge or
    # rename; verification refuses the same paths in a manifest cut
    # any other way.
    collected = sorted({path.as_posix() for path in found})
    for name in collected:
        reason = _portable_path_error(name)
        if reason is not None:
            refused.append(f"{_display_path(name)!r} ({reason})")
    refused.extend(_path_collision_errors(collected))
    if missing:
        raise ValueError(
            "refusing to assemble an incomplete release; missing: "
            + ", ".join(sorted(missing))
            + ". Build the frontend first (npm run build) and cut "
            "the release from a complete checkout."
        )
    if refused:
        raise ValueError(
            "refusing to assemble a release containing: "
            + ", ".join(sorted(refused))
            + ". Move secrets outside the repository, replace "
            "symlinks and hard links with regular copies, remove "
            "non-regular entries, make unreadable directories "
            "readable or remove them, and rename paths that are not "
            "portable or that collide when case-folded, then cut "
            "the release again."
        )
    return sorted(set(found), key=lambda p: p.as_posix())


def sha256_file(path: Path) -> str:
    """SHA-256 hex digest of a file, streamed so large files are fine."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# Recognizable private-key/credential material: armored block headers
# (PEM/PKCS#8, OpenSSH, EC/RSA/DSA, PGP ``... PRIVATE KEY BLOCK``,
# the PuTTY key-file header, and the SSH2/Tectia four-dash header),
# plus the headerless formats whose prefix and length are
# unambiguous on their own — an age secret key, a BIP32/SLIP-0132
# extended private key (``xprv`` and kin, 111 base58 chars), a
# Nostr ``nsec``, a WireGuard config line — its private and
# preshared keys are bare 44-char base64, indistinguishable from
# any other base64 until the config label in front of them names
# them, and a tunnel config pasted into ``docs/examples/`` as a
# node-operator example is exactly how one would ship — and the
# comment/header lines that name two more secret keys outright:
# a signify/minisign secret key (its ``.sec`` name already refuses,
# but the key pasted into notes carries only its untrusted-comment
# header) and a Tor onion-service secret key (the header line of
# ``hs_ed25519_secret_key``, whose node-operator copy is exactly
# what a Tor guide example would paste) — and the prefixed
# credential tokens a maintainer pastes beside them: forge and
# registry tokens (GitHub classic/fine-grained, GitLab, npm,
# PyPI), a Slack token, an AWS access-key ID, a Google API key, a
# live or test payment secret/restricted key, and a Tailscale
# auth/API key — and the service credentials pasted the same
# way: a chat
# bot token (numeric bot id, colon, fixed-length body), a mail
# API key in its dotted three-part shape, an AI API key under
# its ``sk-`` prefixes, a cloud API token under its ``dop_v1_``
# prefix, a storage account / shared-access key on its labelled
# connection-string line (bare base64 until the label names it,
# like the WireGuard line), and a database connection URL
# carrying its password inline (the passwordless and user-only
# spellings do not match) — and the bearer credentials pasted
# the same way: a chat webhook URL (its path token is the whole
# credential; anyone holding the URL can post as the webhook),
# an ``Authorization`` header carrying a Bearer or Basic
# credential (a placeholder such as ``<token>`` does not match),
# and a JSON Web Token in its three dotted segments (the first
# two are JSON objects, so both start with the same base64url
# prefix; a single segment does not match) — and the SaaS/OAuth
# tokens pasted the same way under their issuers' distinctive
# prefixes: a model-hub, issue-tracker, storefront, design-tool,
# backend, AI-inference, container-registry, or mail-service API
# token, and an OAuth access token, client secret, or refresh
# token (short prefix mentions do not match) — and the
# platform/deploy tokens pasted the same way under their
# issuers' distinctive prefixes: a secrets-manager token, a
# config-service token, a deploy-platform token (several
# issuers), a data-platform token, a chat app-level token, an
# observability or error-tracking token, an issue-tracker API
# token in its fixed-prefix shape, a password-manager service
# token, a forge runner/deploy token beside the personal one
# above, and a notes-workspace integration token — and the
# payment/commerce secrets pasted the same way under their
# issuers' distinctive prefixes: a webhook signing secret
# beside the live payment key above, a point-of-sale access
# token or application secret, a shop consumer key or secret
# in its fixed hex shape, a billing-platform API key, and a
# gateway access token in its dollar-delimited shape — and the
# developer-service tokens pasted the same way under their
# issuers' distinctive prefixes: a model-hosting or mail-service
# API key, a database-platform token/password/OAuth token, a
# code-analysis token in its fixed hex shape, a code-search
# access token, a spreadsheet-service personal access token in
# its dotted fixed shape, a notes-workspace legacy integration
# secret beside the current one above, and an analytics
# personal API key (its public project key does not match) —
# and the communication-service tokens pasted the same way
# under their issuers' distinctive shapes: a telephony API
# key in its fixed hex shape, a mail-service private key, a
# mailing-list API key in its datacenter-suffixed hex shape,
# a chat bot token in its three dotted segments (beside the
# numeric bot token and webhook URL above), and a chat
# config token beside the workspace token above (short
# prefix mentions and non-hex bodies do not match) — and
# the AI/search-service tokens pasted the same way under
# their issuers' distinctive prefixes: an answer-engine,
# web-search, web-scraping, embedding, or automation API
# key, and a vector-database API key (the scraping key's
# body is fixed-length hex, so a non-hex body of the same
# length does not match either; short prefix mentions do
# not match) — and the CI/infrastructure-service tokens
# pasted the same way under their issuers' distinctive
# prefixes or shapes: a build-service API token (two
# issuers), a forge repository access token beside the
# personal one above, a package-registry API key (two
# issuers), an API-platform key in its dotted fixed
# shape, a feature-flag SDK/API/mobile key, and an
# infrastructure-state token (two issuers; the registry,
# API-platform, feature-flag, and one infrastructure
# body are fixed-length hex, so a non-hex body of the
# same length does not match either; short prefix
# mentions do not match) — and the connection-string
# passwords pasted the same way: a database, queue, or
# directory URL carrying its password inline under the
# remaining common schemes (a SQLAlchemy ``+driver``
# suffix counts too), and the labelled password segment
# of a semicolon connection string or a JDBC query
# string (an empty value and a ``<placeholder>`` /
# ``****`` mask do not match; the passwordless and
# user-only URL spellings do not match either) — and the
# model-platform tokens pasted the same way under their
# issuers' distinctive prefixes: a chat-model API key, an
# inference API key (two issuers), a tracing-platform
# secret or personal token in its fixed hex shape, a
# voice-synthesis API key in its fixed hex shape, and an
# embedding API key beside the one above (the fixed-shape
# bodies are hex, so a non-hex body of the same length
# does not match either; short prefix mentions do not
# match) — and the business-service tokens pasted the
# same way under their issuers' distinctive prefixes or
# shapes: an observability user key, license key, agent
# token, or ingest key, a CRM private-app token in its
# region-tagged UUID shape, a mapping secret token beside
# its public counterpart (which does not match), a
# media-service private key, an auth-service secret, a
# form-service token, and a media-cloud URL carrying its
# secret inline (the credential-free spelling does not
# match; short prefix mentions and non-hex fixed-shape
# bodies do not match either) — and the operator/messaging
# credentials pasted the same way: a VPN static-key block
# (its armored header names no private key, so the block
# patterns above miss it), an authenticator enrolment URL
# carrying its shared secret inline, a chat access token, a
# realtime-messaging secret key beside its publish/subscribe
# counterparts (which do not match), a file-sync access
# token, a content-platform personal access token, a social
# access token, a push-notification server key, and a team
# or group chat webhook URL beside the chat webhook URLs
# above (short prefix mentions and the credential-free
# spellings do not match) — and the payment-access tokens
# pasted the same way under their issuers' distinctive
# prefixes or shapes: a wallet OAuth access token, a
# point-of-sale personal access token beside the access
# token and application secret above, a gateway secret or
# encryption key beside its public key (which does not
# match), a profile API key or organization access token
# whose prefix alone names its mode, a marketplace access
# token in its segmented shape, a billing API key under
# its dollar-prefixed environment tag, a legacy gateway
# API key beside its client encryption key (which does
# not match), a checkout secret key beside its public key
# (which does not match), and a checkout session secret
# (short prefix mentions do not match) — and the
# workspace/app-service tokens pasted the same way under
# their issuers' distinctive prefixes or shapes: a task
# workspace personal token and a marketing-platform
# private key under one shared prefix (the publishable
# payment keys under that prefix, whose next segment is a
# mode word, do not match), a board-service API token, a
# scheduling API key, a serverless-database API key, a
# market-data API key, a mail-service API key beside the
# ones above, a publishing-platform admin key in its
# colon-joined fixed hex shape, a CRM refresh token in
# its dotted fixed shape and a CRM access token in its
# org-tagged shape, a streaming OAuth token, an
# automation webhook URL carrying its secret path, a
# cloud session token beside the access-key IDs above, a
# realtime-collaboration secret key beside its public
# key (which does not match), and an internal-tool API
# token (short prefix mentions and non-hex fixed-shape
# bodies do not match either) — and the cloud/ops-access
# tokens pasted the same way under their issuers'
# distinctive prefixes or shapes: a cloud OAuth or refresh
# token beside the personal cloud token above, an
# observability cloud access-policy token beside the
# service-account token above, a GraphQL API key, a
# container-platform OAuth token, a deployment-server API
# key, a workflow-orchestration API key, a shipping or
# travel API key, a postage API key, a deep-link secret
# beside its publishable key (which does not match), an
# IoT API key, a cloud access-key ID beside the one above,
# a marketplace seller auth token, an artifact-registry
# token, a media-review token, a docs-platform API key, a
# fleet-telematics API token, and a cloud-cost API key
# (short prefix mentions and non-hex fixed-shape bodies do
# not match either) — and the identity/commerce-access
# tokens pasted the same way under their issuers'
# distinctive prefixes or shapes: an identity-verification
# API token in its environment-tagged shape, an auth
# secret token beside its public project token (which
# does not match), a geolocation secret key beside its
# publishable key (which does not match), a shipment
# tracking API key, a places API key, a web3 data API
# key in its environment-tagged shape, a banking API
# token in its environment-tagged shape, a telephony API
# token in its fixed hex shape beside the one above, a
# voice-synthesis API key beside the one above, a news
# API key in its fixed hex shape, a transactional-mail
# API key, and a long secret key under the shared
# secret-key prefix beside the mode-tagged ones above
# (short prefix mentions and non-hex fixed-shape bodies
# do not match either) — and the service-platform-access
# tokens pasted the same way under their issuers'
# distinctive prefixes or shapes: a push-notification API
# key, a social-media access token, a cloud secret ID, a
# voice-platform API key, a payment client secret beside
# its client ID (which does not match), a flag-service
# server key, a secrets-service token, a
# realtime-messaging key in its dotted colon shape, a
# payment API key, a social bearer token in its
# percent-encoded shape, a support-platform token, a
# search API key, a sandbox API key, a compute-platform
# secret beside its token ID (which does not match), a
# browser-automation key, a content-platform token, an
# exchange API key, a cloud access-key ID, an origin-CA
# key, a feature-flag token in its project/environment
# shape and a flag SDK key, an analytics server secret, a
# voice-agent API key, a realtime-video token, and an
# auth access key (short prefix mentions and non-hex
# fixed-shape bodies do not match either).
# Their name checks
# (``github_token``, ``npm_token``, ...)
# refuse the file a token is saved in, but a token pasted into
# notes carries only its prefix. Publishable/test counterparts
# (a payment ``pk_live`` key, a short ``ghp_`` mention) do not
# match. Name checks
# cannot see these: a key pasted into ``docs/notes.md`` as a backup
# note has an innocent name — and the reverse, a key named into the
# path itself (``docs/xprv….md`` with innocent contents), ships in
# the manifest and every tree listing, so the path is scanned with
# the same patterns and redacted wherever it is reported — and the
# signing-side scan (``private_key_leak_paths``) looks only for the
# release key itself, so any *other* private key — a node identity,
# an SSH key, a TLS key, a wallet seed key — hashed, signed,
# assembled, and verified clean inside the release. Each pattern is
# unambiguous (public-key and certificate blocks, ``xpub``, an age
# recipient, ``npub``, and a WireGuard public-key line do not
# match), so its presence in a shipped file refuses the cut and
# fails verification, paths only reported. Honest limit:
# recognizable formats only — a bare
# base64/DER/hex key with no header or distinctive prefix is not
# caught here, and this is not a general secret scanner. The
# patterns are spelled so this file does not match itself, and
# shipped docs/tests must not quote a full header or token.
_BECH32 = rb"[qpzry9x8gf2tvdw0s3jn54khce6mua7l]"
_PRIVATE_KEY_BLOCK_RE = re.compile(
    rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
    rb"|---- BEGIN SSH2 (?:ENCRYPTED )?PRIVATE KEY ----"
    rb"|PuTTY-User-Key-File-[0-9]+:"
    rb"|(?<![A-Z0-9-])AGE-SECRET-KEY-1"
    rb"[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}(?![A-Z0-9])"
    rb"|(?<![1-9A-HJ-NP-Za-km-z])"
    rb"(?:xprv|yprv|zprv|Yprv|Zprv|tprv|uprv|vprv|Uprv|Vprv)"
    rb"[1-9A-HJ-NP-Za-km-z]{107}(?![1-9A-HJ-NP-Za-km-z])"
    rb"|(?<![a-z0-9])nsec1" + _BECH32 + rb"{58}(?![a-z0-9])"
    rb"|(?<![A-Za-z])(?:PrivateKey|PresharedKey)[ \t]*=[ \t]*"
    rb"[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])"
    # The alternation/concatenation keep this file from matching
    # itself; the public-key comment/header lines do not match.
    rb"|untrusted comment: (?:minisign|signify) secret key"
    rb"|== ed25519v1-" + rb"secret: type0 =="
    # Prefixed credential tokens (see above). Minimum lengths
    # are the issuers' own; longer spellings match whole, so a
    # path report redacts the entire token, never a prefix of it.
    rb"|(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,}"
    rb"|github_pat_[A-Za-z0-9_]{82,}"
    rb"|glpat-[A-Za-z0-9_-]{20,}"
    rb"|npm_[A-Za-z0-9]{36,}"
    rb"|pypi-[A-Za-z0-9_-]{50,}"
    rb"|xox[baprs]-[A-Za-z0-9-]{10,}"
    rb"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"
    rb"|tskey-(?:api|auth|client)-[A-Za-z0-9-]{10,})"
    rb"|(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}"
    rb"(?![A-Z0-9])"
    rb"|(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}"
    rb"(?![A-Za-z0-9_-])"
    # Service credentials (see above). The bot token's body is
    # a fixed 35 chars; the mail key's two dotted parts are
    # fixed lengths; the labelled connection-string key is
    # 88-char base64; a database URL matches only with a
    # password between the userinfo colon and the host.
    rb"|(?<![0-9:])[0-9]{8,10}:AA[A-Za-z0-9_-]{33}"
    rb"(?![A-Za-z0-9_-])"
    rb"|(?<![A-Za-z0-9_-])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"
    rb"(?![A-Za-z0-9_-])"
    rb"|(?<![A-Za-z0-9_-])sk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}"
    rb"|(?<![A-Za-z0-9_])dop_v1_[0-9a-f]{64}(?![0-9a-f])"
    rb"|(?<![A-Za-z])(?:AccountKey|SharedAccessKey)="
    rb"[A-Za-z0-9+/]{86}==(?![A-Za-z0-9+/=])"
    rb"|(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb"
    rb"|rediss?|amqps?|cockroachdb|sqlserver|mssql|oracle"
    rb"|cassandra|neo4j|bolt|clickhouse|snowflake|couchdb"
    rb"|ldaps?|mqtts?|nats|stomp)(?:\+[a-z0-9]+)?"
    rb"://[^\s/:@]+:[^\s/@]+@"
    # Connection-string passwords (see above). The labelled
    # segment is the secret; empty and masked/placeholder
    # values are how examples spell it, so they do not match.
    # The alternation keeps this file from matching itself.
    rb"|(?i:[;?&][ \t]*(?:password|pwd)[ \t]*=[ \t]*"
    rb"[^;\s&<*{][^;\s&]*)"
    # Bearer credentials (see above). The webhook token and the
    # header credential are the secret; the JWT shape is fixed
    # by its JSON header/payload prefixes and signature segment.
    rb"|https://(?:canary\.|ptb\.)?discord(?:app)?\.com"
    rb"/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,}"
    rb"|https://hooks\.slack\.com/services/"
    rb"T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24}"
    rb"|(?i:Authorization[ \t]*:[ \t]*(?:Bearer|Basic))"
    rb"[ \t]+[A-Za-z0-9._~+/=-]{20,}"
    rb"|(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}"
    rb"\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}"
    # SaaS/OAuth tokens (see above). Minimum lengths sit at or
    # just under the issuers' own, so a short prefix mention in
    # prose does not match but a real token always does.
    rb"|(?<![A-Za-z0-9_])(?:hf_[A-Za-z0-9]{34,}"
    rb"|lin_api_[A-Za-z0-9]{40,}"
    rb"|shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32,}"
    rb"|figd_[A-Za-z0-9_-]{30,}"
    rb"|sbp_[0-9a-f]{36,}"
    rb"|gsk_[A-Za-z0-9]{48,}"
    rb"|dckr_pat_[A-Za-z0-9_-]{20,}"
    rb"|xkeysib-[A-Za-z0-9-]{40,}"
    rb"|ya29\.[A-Za-z0-9_-]{20,}"
    rb"|GOCSPX-[A-Za-z0-9_-]{20,})"
    rb"|(?<![0-9/])1//0[A-Za-z0-9_-]{20,}"
    # Platform/deploy tokens (see above). Minimum lengths sit
    # at or just under the issuers' own, so a short prefix
    # mention in prose does not match but a real token does.
    rb"|(?<![A-Za-z0-9_])(?:hv[bsr]\.[A-Za-z0-9]{24,}"
    rb"|dp\.(?:st|sa|pt|ct|scim|audit)\.[A-Za-z0-9_.-]{20,}"
    rb"|(?:fm1|fo1|fu1)_[A-Za-z0-9_-]{20,}"
    rb"|rnd_[A-Za-z0-9]{20,}"
    rb"|nfp_[A-Za-z0-9]{20,}"
    rb"|HRKU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}"
    rb"-[0-9a-f]{4}-[0-9a-f]{12}"
    rb"|dapi[0-9a-f]{32}(?![0-9a-f])"
    rb"|xapp-[0-9]-[A-Za-z0-9-]{20,}"
    rb"|glsa_[A-Za-z0-9]{20,}"
    rb"|sntrys_[A-Za-z0-9_-]{20,}"
    rb"|ATATT3xFfGF0[A-Za-z0-9_-]{20,}"
    rb"|ops_eyJ[A-Za-z0-9_-]{20,}"
    rb"|gl(?:rt|dt|soat|agent|cbt)-[A-Za-z0-9_-]{20,}"
    rb"|ntn_[A-Za-z0-9]{30,})"
    # Payment/commerce secrets (see above). Minimum lengths sit
    # at or just under the issuers' own, so a short prefix
    # mention in prose does not match but a real secret does;
    # the shop consumer pair is fixed-length hex, so a non-hex
    # body of the same length does not match either.
    rb"|(?<![A-Za-z0-9_])(?:whsec_[A-Za-z0-9]{24,}"
    rb"|sq0(?:atp|csp|idp)-[A-Za-z0-9_-]{20,}"
    rb"|c[ks]_[0-9a-f]{40}(?![0-9a-f])"
    rb"|pdl_(?:live|sdbx)_apikey_[A-Za-z0-9_-]{20,})"
    rb"|access_token\$(?:production|sandbox)\$"
    rb"[A-Za-z0-9]{8,}\$[A-Za-z0-9]{16,}"
    # Developer-service tokens (see above). Minimum lengths sit
    # at or just under the issuers' own, so a short prefix
    # mention in prose does not match but a real token does;
    # the code-analysis body and the spreadsheet token's dotted
    # suffix are fixed-length hex, so a non-hex body of the
    # same length does not match either.
    rb"|(?<![A-Za-z0-9_])(?:r8_[A-Za-z0-9]{30,}"
    rb"|re_[A-Za-z0-9]{24,}"
    rb"|pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_-]{20,}"
    rb"|sq[apu]_[0-9a-f]{32,}"
    rb"|sgp_(?:local_)?[0-9a-f]{16,}(?:_[0-9a-f]{16,})?"
    rb"|secret_[A-Za-z0-9]{40,}"
    rb"|phx_[A-Za-z0-9]{30,})"
    rb"|(?<![A-Za-z0-9])pat[A-Za-z0-9]{14}\.[0-9a-f]{64}"
    rb"(?![0-9a-f])"
    # Communication-service tokens (see above). The telephony
    # and mailing-list bodies are fixed-length hex, so a
    # non-hex body of the same length does not match either;
    # the chat bot token's three dotted segments are each
    # long enough that a version string or a two-segment
    # mention does not match.
    rb"|(?<![A-Za-z0-9_])(?:SK[0-9a-f]{32}(?![0-9a-f])"
    rb"|key-[0-9a-z]{32}(?:-[0-9a-z]{8}-[0-9a-z]{8})?"
    rb"(?![0-9a-z-])"
    rb"|xoxe(?:\.xox[bp])?-[A-Za-z0-9-]{20,})"
    rb"|(?<![0-9a-f])[0-9a-f]{32}-us[0-9]{1,2}(?![0-9])"
    rb"|(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{24,28}"
    rb"\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}"
    rb"(?![A-Za-z0-9_-])"
    # AI/search-service tokens (see above). Minimum lengths
    # sit at or just under the issuers' own, so a short
    # prefix mention in prose does not match but a real
    # token always does; the scraping key's body is
    # fixed-length hex, so a non-hex body of the same
    # length does not match either.
    rb"|(?<![A-Za-z0-9_])(?:pplx-[A-Za-z0-9]{40,}"
    rb"|tvly-(?:dev-)?[A-Za-z0-9]{24,}"
    rb"|fc-[0-9a-f]{32}(?![0-9a-f])"
    rb"|jina_[A-Za-z0-9_]{30,}"
    rb"|apify_api_[A-Za-z0-9]{30,}"
    rb"|pcsk_[A-Za-z0-9_-]{30,})"
    # CI/infrastructure-service tokens (see above). Minimum
    # lengths sit at or just under the issuers' own, so a
    # short prefix mention in prose does not match but a
    # real token always does; the fixed-length hex bodies
    # mean a non-hex body of the same length does not
    # match either.
    rb"|(?<![A-Za-z0-9_])(?:bkua_[A-Za-z0-9]{30,}"
    rb"|CCIPAT_[A-Za-z0-9_-]{30,}"
    rb"|ATCTT3xFfGN0[A-Za-z0-9_-]{20,}"
    rb"|rubygems[0-9a-f]{48}(?![0-9a-f])"
    rb"|oy2a[A-Za-z0-9]{30,}"
    rb"|(?:sdk|api|mob)-[0-9a-f]{40}(?![0-9a-f])"
    rb"|pul-[0-9a-f]{40}(?![0-9a-f]))"
    rb"|(?<![A-Za-z0-9-])PMAK-[0-9a-f]{24}-[0-9a-f]{34}"
    rb"(?![0-9a-f])"
    rb"|(?<![A-Za-z0-9])[A-Za-z0-9]{14}\.atlasv1\."
    rb"[A-Za-z0-9_-]{50,}"
    # Model-platform tokens (see above). Minimum lengths sit
    # at or just under the issuers' own, so a short prefix
    # mention in prose does not match but a real token does;
    # the tracing and voice bodies are fixed-length hex, so
    # a non-hex body of the same length does not match.
    rb"|(?<![A-Za-z0-9_])(?:xai-[A-Za-z0-9]{40,}"
    rb"|csk-[A-Za-z0-9]{32,}"
    rb"|fw_[A-Za-z0-9]{24,}"
    rb"|lsv2_(?:sk|pt)_[0-9a-f]{32}_[0-9a-f]{10}"
    rb"|sk_[0-9a-f]{48}(?![0-9a-f])"
    rb"|pa-[A-Za-z0-9_-]{40,})"
    # Business-service tokens (see above). Minimum lengths
    # sit at or just under the issuers' own, so a short
    # prefix mention in prose does not match but a real
    # token does; the license-key and CRM bodies are hex,
    # so a non-hex body of the same length does not match,
    # and the mapping public token does not match either.
    rb"|(?<![A-Za-z0-9_])(?:NRAK-[A-Za-z0-9]{20,}"
    rb"|NRAL-[0-9a-f]{32,}(?![0-9a-f])"
    rb"|dt0c01\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{40,}"
    rb"|hcaik_[A-Za-z0-9]{30,}"
    rb"|pat-(?:na1|eu1)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}"
    rb"-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f-])"
    rb"|sk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}"
    rb"|private_[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])"
    rb"|secret-(?:live|test)-[A-Za-z0-9=_-]{20,}"
    rb"|tfp_[A-Za-z0-9_-]{30,})"
    rb"|cloudinary://[0-9]+:[^\s/@<*{][^\s/@]*@"
    # Operator/messaging credentials (see above). The static
    # key's header is split by concatenation so this file does
    # not match itself; the realtime publish/subscribe keys
    # and short prefix mentions do not match either.
    rb"|-----BEGIN OpenVPN Static " + rb"key V1-----"
    rb"|otpauth://(?:totp|hotp)/[^\s?]*[?&]secret="
    rb"[A-Za-z2-7]{16,}"
    rb"|(?<![A-Za-z0-9_])(?:syt_[A-Za-z0-9_-]{20,}"
    rb"|CFPAT-[A-Za-z0-9_-]{30,})"
    rb"|(?<![A-Za-z0-9_-])(?:sec-c-[0-9a-f]{8}-[0-9a-f]{4}"
    rb"-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f-])"
    rb"|sl\.[A-Za-z0-9_-]{40,})"
    rb"|(?<![A-Za-z0-9])EAA[A-Za-z0-9]{50,}"
    rb"|(?<![A-Za-z0-9_-])AAAA[A-Za-z0-9_-]{7}:APA91b"
    rb"[A-Za-z0-9_-]{80,}"
    rb"|https://[A-Za-z0-9.-]+\.webhook\.office\.com"
    rb"/webhookb2/[^\s/]+/IncomingWebhook/[A-Za-z0-9]{16,}"
    rb"/[^\s/]+"
    rb"|https://chat\.googleapis\.com/v1/spaces/"
    rb"[A-Za-z0-9_-]+/messages\?key=[A-Za-z0-9_-]{10,}"
    rb"&token=[A-Za-z0-9_-]{10,}"
    # Payment-access tokens (see above). Minimum lengths sit
    # at or just under the issuers' own, so a short prefix
    # mention in prose does not match but a real token does;
    # the public/encryption counterparts do not match either.
    rb"|(?<![A-Za-z0-9_])(?:A21AA[A-Za-z0-9_-]{50,}"
    rb"|FLWSECK(?:_TEST)?-[A-Za-z0-9]{20,}(?:-[A-Za-z0-9])?"
    rb"|FLWSECK_TEST[0-9a-fA-F]{12}(?![0-9a-fA-F])"
    rb"|(?:live|test)_[A-Za-z0-9]{30,}"
    rb"|access_[A-Za-z0-9]{40,}"
    rb"|ak_(?:live|test)_[A-Za-z0-9]{14,}"
    rb"|sk_(?:sbox_)?[A-Za-z0-9]{26}(?![A-Za-z0-9])"
    rb"|sek_[A-Za-z0-9+/=_-]{20,})"
    rb"|(?:APP_USR|TEST)-[0-9]{6,}-[0-9]{6}"
    rb"-[A-Za-z0-9]{16,}-[0-9]+"
    rb"|\$aact_(?:prod|hmlg)_[A-Za-z0-9_-]{16,}"
    # Workspace/app-service tokens (see above). Minimum
    # lengths sit at or just under the issuers' own, so a
    # short prefix mention in prose does not match but a
    # real token does; the admin/refresh bodies are
    # fixed-length hex, so a non-hex body of the same
    # length does not match either, and the publishable
    # payment keys under the shared prefix do not match
    # because a mode word and underscore follow it.
    rb"|(?<![A-Za-z0-9_])(?:pk_[A-Za-z0-9]{30,}"
    rb"|ATTA[0-9a-f]{64}(?![0-9a-f])"
    rb"|cal_live_[A-Za-z0-9_-]{20,}"
    rb"|xau_[A-Za-z0-9_-]{20,}"
    rb"|CG-[A-Za-z0-9_-]{20,}"
    rb"|mlsn\.[A-Za-z0-9_-]{20,}"
    rb"|sk_(?:prod|dev)_[A-Za-z0-9_-]{20,}"
    rb"|retool_ak_[A-Za-z0-9_-]{20,})"
    rb"|(?<![0-9a-f])[0-9a-f]{24}:[0-9a-f]{64}(?![0-9a-f])"
    rb"|(?<![0-9])1000\.[0-9a-f]{32}\.[0-9a-f]{32}"
    rb"(?![0-9a-f])"
    rb"|(?<![A-Za-z0-9])00D[A-Za-z0-9]{12,15}![A-Za-z0-9._-]{20,}"
    rb"|(?<![A-Za-z0-9_])oauth:[a-z0-9]{30}(?![a-z0-9])"
    rb"|https://hooks\.zapier\.com/hooks/catch/"
    rb"[0-9]+/[A-Za-z0-9_-]{6,}/?"
    rb"|(?<![A-Za-z0-9_+/])FQoGZXIvYXdz[A-Za-z0-9_+/=-]{40,}"
    # Cloud/ops-access tokens (see above). Minimum lengths
    # sit at or just under the issuers' own, so a short
    # prefix mention in prose does not match but a real
    # token does; the fixed-shape bodies are hex or
    # lowercase, so a non-hex or uppercase body of the same
    # length does not match either, and the publishable
    # deep-link key does not match.
    rb"|(?<![A-Za-z0-9_])(?:do[or]_v1_[0-9a-f]{64}(?![0-9a-f])"
    rb"|glc_eyJ[A-Za-z0-9_-]{30,}"
    rb"|da2-[a-z0-9]{26}(?![a-z0-9])"
    rb"|sha256~[A-Za-z0-9_-]{40,}"
    rb"|API-[A-Z0-9]{26}(?![A-Z0-9])"
    rb"|pnu_[A-Za-z0-9_-]{20,}"
    rb"|(?:shippo|duffel)_(?:live|test)_[A-Za-z0-9_-]{20,}"
    rb"|EZ[AT]K[A-Za-z0-9]{20,}"
    rb"|secret_(?:live|test)_[A-Za-z0-9_-]{20,}"
    rb"|aio_[A-Za-z0-9]{20,}"
    rb"|LTAI[A-Za-z0-9]{12,}"
    rb"|AKCp[A-Za-z0-9_-]{20,}"
    rb"|fio-u-[A-Za-z0-9_-]{20,}"
    rb"|rdme_[A-Za-z0-9_-]{20,}"
    rb"|samsara_api_[A-Za-z0-9_-]{20,}"
    rb"|ico-[A-Za-z0-9_-]{20,})"
    rb"|(?<![A-Za-z0-9_])amzn\.mws\.[0-9a-f-]{20,}"
    # Identity/commerce-access tokens (see above). Minimum
    # lengths sit at or just under the issuers' own, so a
    # short prefix mention in prose does not match but a
    # real token does; the fixed-shape bodies are hex, so a
    # non-hex body of the same length does not match
    # either, and the public project/publishable
    # counterparts do not match.
    rb"|(?<![A-Za-z0-9_])(?:api_(?:live|sandbox|test)_"
    rb"[A-Za-z0-9_-]{20,}"
    rb"|secret-token-(?:live|test)-[A-Za-z0-9_-]{20,}"
    rb"|prj_(?:live|test)_sk_[A-Za-z0-9]{20,}"
    rb"|asat_[A-Za-z0-9]{20,}"
    rb"|fsq3[A-Za-z0-9+/=_-]{30,}"
    rb"|zk_(?:dev|prod)_[A-Za-z0-9_-]{20,}"
    rb"|mercury_(?:production|sandbox)_[A-Za-z0-9_-]{20,}"
    rb"|PT[0-9a-f]{32}(?![0-9a-f])"
    rb"|sk_car_[A-Za-z0-9]{20,}"
    rb"|pub_[0-9a-f]{32}(?![0-9a-f])"
    rb"|md-[A-Za-z0-9_-]{20,}"
    rb"|sk_[A-Za-z0-9]{32,}"
    # Service-platform-access tokens (see above). Minimum
    # lengths sit at or just under the issuers' own, so a
    # short prefix mention in prose does not match but a
    # real token does; the sandbox and voice-agent bodies
    # are fixed-length hex, so a non-hex body of the same
    # length does not match either, and the client-ID and
    # token-ID counterparts do not match.
    rb"|os_v2_app_[A-Za-z0-9_-]{30,}"
    rb"|pina_[A-Za-z0-9_-]{30,}"
    rb"|AKID[A-Za-z0-9]{32,}"
    rb"|KEY0[A-Za-z0-9]{40,}"
    rb"|Client_Secret_[A-Za-z0-9_-]{20,}"
    rb"|ser\.[A-Za-z0-9_-]{20,}"
    rb"|st\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}"
    rb"|AQEp[A-Za-z0-9+/=_-]{40,}"
    rb"|dG9rOi[A-Za-z0-9+/=_-]{30,}"
    rb"|BSA[A-Za-z0-9_-]{28,}"
    rb"|e2b_[0-9a-f]{32,}(?![0-9a-f])"
    rb"|as-[A-Za-z0-9]{20,}"
    rb"|bb_live_[A-Za-z0-9_-]{20,}"
    rb"|sk[A-Za-z0-9]{80,}"
    rb"|(?:account|master)-[A-Za-z0-9]{20,}"
    rb"|mx0[A-Za-z0-9]{18,}"
    rb"|SCW[A-Z0-9]{17}(?![A-Z0-9])"
    rb"|v1\.0-[A-Za-z0-9_-]{40,}"
    rb"|configcat-sdk-[0-9]/[A-Za-z0-9_-]{12,}"
    rb"/[A-Za-z0-9_-]{12,}"
    rb"|secret-[A-Za-z0-9]{30,}"
    rb"|key_[0-9a-f]{32,}(?![0-9a-f])"
    rb"|K2[A-Za-z0-9_-]{28,})"
    rb"|(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{6,}"
    rb"\.[A-Za-z0-9_-]{6,}:[A-Za-z0-9_-]{20,}"
    rb"|(?<![A-Za-z0-9])AAAA[A-Za-z0-9_-]{20,}%3D"
    rb"[A-Za-z0-9_-]{10,}"
    rb"|(?<![A-Za-z0-9_-])[a-z][a-z0-9_-]{1,}"
    rb":[a-z][a-z0-9_-]{1,}\."
    rb"(?=[A-Za-z0-9_-]*[0-9])(?=[A-Za-z0-9_-]*[a-z])"
    rb"[A-Za-z0-9_-]{24,}"
    rb"|(?<![0-9])006(?=[A-Za-z0-9+/=_-]*[A-Za-z])"
    rb"[A-Za-z0-9+/=_-]{60,}"
)


# Searching the pattern above naively is the scan's dominant cost:
# dozens of alternatives, most opening with a lookbehind, are tried
# at every byte position, so one search of the minified frontend
# bundle or the logo takes seconds and a whole-tree release cut
# minutes. The search below therefore derives, from the pattern
# itself, a gate for each alternative: a set of literal strings of
# which a match must contain at least one, at a known offset range
# from the match start (a token prefix, a header fragment, the
# ``password`` of a connection string). Occurrences of the gate
# literals are found with ``bytes.find`` and the alternative is
# tried only at the match starts those occurrences allow, so the
# result is exactly the full pattern's result — every real match
# contains its gate literal and is tried at its own start — at a
# fraction of the cost. Alternatives with no usable literal (the
# generic token shapes) are searched only inside runs of the
# characters a match can consist of, long enough to hold one, with
# one context character either side for their lookarounds; that is
# exact too, provided every lookaround's characters are a subset
# of the run characters, which the derivation checks. If the
# derivation cannot be made (an unfamiliar Python ``re`` internals
# shape, a pattern shape it does not understand), the search falls
# back to the full pattern: slower, never weaker. Adding a token
# format above needs no gate bookkeeping — its gate is derived —
# and a format the derivation cannot gate is simply searched in
# full, as before.
def _split_top_level_alternatives(pattern: bytes) -> list[bytes]:
    parts = []
    depth = 0
    in_class = False
    escaped = False
    start = 0
    for index, char in enumerate(pattern):
        if escaped:
            escaped = False
        elif char == 0x5C:  # backslash
            escaped = True
        elif in_class:
            if char == 0x5D:  # ]
                in_class = False
        elif char == 0x5B:  # [
            in_class = True
        elif char == 0x28:  # (
            depth += 1
        elif char == 0x29:  # )
            depth -= 1
        elif char == 0x7C and depth == 0:  # |
            parts.append(pattern[start:index])
            start = index + 1
    parts.append(pattern[start:])
    return parts


def _build_credential_alternatives():
    """Per-alternative (regex, gate, run regex) for the gated search.

    ``gate`` is ``(literals, case_insensitive, anchored)`` where
    ``literals`` holds ``(literal, min_offset, max_offset)`` — a
    match contains at least one literal starting between those
    offsets from the match start — or ``None`` when no gate could
    be derived. Returns ``None`` altogether when the derivation is
    unavailable, and the caller searches the full pattern instead.
    """
    try:
        from re import _parser as parser
    except ImportError:  # pragma: no cover - Python 3.10
        try:
            import sre_parse as parser
        except ImportError:
            return None
    maxrepeat = parser.MAXREPEAT

    def elem_minmax(op, av, ci=False):
        if op in (parser.LITERAL, parser.IN):
            return (1, 1)
        if op == parser.SUBPATTERN:
            return seq_minmax(av[3], ci or bool(av[1] & re.IGNORECASE))
        if op == parser.BRANCH:
            spans = [seq_minmax(branch, ci) for branch in av[1]]
            return (
                min(span[0] for span in spans),
                max(span[1] for span in spans),
            )
        if op in (parser.MAX_REPEAT, parser.MIN_REPEAT):
            low, high, inner = av
            inner_low, inner_high = seq_minmax(inner, ci)
            return (
                low * inner_low,
                maxrepeat
                if high == maxrepeat and inner_high > 0
                else high * inner_high,
            )
        if op in (parser.ASSERT, parser.ASSERT_NOT):
            return (0, 0)
        return (0, maxrepeat)

    def seq_minmax(seq, ci=False):
        low = high = 0
        for op, av in seq:
            elem_low, elem_high = elem_minmax(op, av, ci)
            low += elem_low
            high = (
                maxrepeat
                if maxrepeat in (high, elem_high)
                else high + elem_high
            )
        return (low, high)

    def class_chars(av):
        chars = set()
        for op, arg in av:
            if op == parser.LITERAL:
                chars.add(arg)
            elif op == parser.RANGE:
                if arg[1] - arg[0] > 64:
                    return None
                chars.update(range(arg[0], arg[1] + 1))
            else:
                return None
        return chars

    def exact_options_seq(seq, ci=False):
        """The exact strings ``seq`` can match, or ``None``.

        Bounded: at most 128 options of at most 40 bytes, and only
        from literals, small classes, branches and short repeats —
        the shape of a token prefix. Under a case-insensitive flag
        the options are lowercased and the gate is checked against
        a lowercased copy of the data.
        """
        options = {b""}
        for op, av in seq:
            elem = exact_options(op, av, ci)
            if elem is None:
                return None
            options = {head + tail for head in options for tail in elem}
            if len(options) > 128 or any(
                len(option) > 40 for option in options
            ):
                return None
        return options

    def exact_options(op, av, ci=False):
        if op == parser.LITERAL:
            char = av + 32 if ci and 65 <= av <= 90 else av
            return {bytes([char])}
        if op == parser.IN:
            chars = class_chars(av)
            if chars is None or len(chars) > 8:
                return None
            if ci:
                chars = {
                    char + 32 if 65 <= char <= 90 else char
                    for char in chars
                }
            return {bytes([char]) for char in chars}
        if op == parser.SUBPATTERN:
            if av[1] & re.IGNORECASE and not ci:
                # A case-insensitive island inside a sensitive
                # sequence: its gate is derived separately, with
                # its own flag, not folded into an exact window.
                return None
            return exact_options_seq(
                av[3], ci or bool(av[1] & re.IGNORECASE)
            )
        if op == parser.BRANCH:
            options = set()
            for branch in av[1]:
                branch_options = exact_options_seq(branch, ci)
                if branch_options is None:
                    return None
                options |= branch_options
                if len(options) > 128:
                    return None
            return options
        if op in (parser.MAX_REPEAT, parser.MIN_REPEAT):
            low, high, inner = av
            if low == 0 and high == 1:
                inner_options = exact_options_seq(inner, ci)
                return (
                    None
                    if inner_options is None
                    else inner_options | {b""}
                )
            if low == high and low <= 4:
                inner_options = exact_options_seq(inner, ci)
                if inner_options is None:
                    return None
                options = {b""}
                for _ in range(low):
                    options = {
                        head + tail
                        for head in options
                        for tail in inner_options
                    }
                    if len(options) > 128:
                        return None
                return options
            return None
        if op in (parser.ASSERT, parser.ASSERT_NOT):
            return {b""}
        return None

    def seq_candidates(seq, ci=False):
        """Gate candidates for a sequence.

        Each candidate is ``(literals, case_insensitive)`` with
        ``literals`` a tuple of ``(literal, min_offset,
        max_offset)``: a match of the sequence contains at least
        one of the literals starting in that offset range.
        """
        candidates = []
        prefixes = []
        low = high = 0
        for op, av in seq:
            prefixes.append((low, high))
            elem_low, elem_high = elem_minmax(op, av, ci)
            low += elem_low
            high = (
                maxrepeat
                if maxrepeat in (high, elem_high)
                else high + elem_high
            )
        # Windows of consecutive exact elements: the window's text
        # is one of its exact options, at the window's offset.
        for start in range(len(seq)):
            options = {b""}
            for end in range(start, len(seq)):
                elem = exact_options(seq[end][0], seq[end][1], ci)
                if elem is None:
                    break
                options = {
                    head + tail for head in options for tail in elem
                }
                if len(options) > 128 or any(
                    len(option) > 40 for option in options
                ):
                    break
                if all(options) and min(
                    len(option) for option in options
                ) >= 2:
                    candidates.append(
                        (
                            tuple(
                                sorted(
                                    (
                                        option,
                                        prefixes[start][0],
                                        prefixes[start][1],
                                    )
                                    for option in options
                                )
                            ),
                            ci,
                        )
                    )
        # Candidates from a single element: a branch contributes
        # the union of its branches' gates, a subpattern or a
        # repeat's first iteration its inner gate, each shifted by
        # the length of what precedes the element.
        for (op, av), (prefix_low, prefix_high) in zip(seq, prefixes):

            def shifted(literals):
                return tuple(
                    sorted(
                        (
                            literal,
                            prefix_low + offset_low,
                            maxrepeat
                            if maxrepeat in (prefix_high, offset_high)
                            else prefix_high + offset_high,
                        )
                        for literal, offset_low, offset_high in literals
                    )
                )

            if op == parser.BRANCH:
                parts = []
                for branch in av[1]:
                    branch_candidates = seq_candidates(branch, ci)
                    if not branch_candidates:
                        parts = None
                        break
                    parts.append(pick_candidate(branch_candidates))
                if parts and len({part_ci for _l, part_ci in parts}) == 1:
                    candidates.append(
                        (
                            shifted(
                                [
                                    literal
                                    for part, _ci in parts
                                    for literal in part
                                ]
                            ),
                            parts[0][1],
                        )
                    )
            elif op == parser.SUBPATTERN:
                inner_ci = ci or bool(av[1] & re.IGNORECASE)
                for literals, cand_ci in seq_candidates(av[3], inner_ci):
                    candidates.append((shifted(literals), cand_ci))
            elif op in (parser.MAX_REPEAT, parser.MIN_REPEAT) and av[0] >= 1:
                for literals, cand_ci in seq_candidates(av[2], ci):
                    candidates.append((shifted(literals), cand_ci))
        return candidates

    def pick_candidate(candidates):
        def score(candidate):
            literals, _ci = candidate
            shortest = min(len(literal) for literal, _l, _h in literals)
            span = max(high - low for _lit, low, high in literals)
            anchored = (
                all(high != maxrepeat for _lit, _l, high in literals)
                and span <= 64
            )
            return (
                anchored and shortest >= 3,
                shortest,
                anchored,
                -span if span != maxrepeat else -(10**9),
                -len(literals),
            )

        return max(candidates, key=score)

    def charset_minlen(seq, ci=False):
        """(characters a match can consist of, minimum length).

        ``None`` when some consumed element is unbounded (a negated
        class, a category): no run restriction is then possible.
        Lookarounds consume nothing and contribute no characters;
        their own character sets are checked separately.
        """
        charset = set()
        minlen = 0
        for op, av in seq:
            elem = elem_charset(op, av, ci)
            if elem is None:
                return None
            charset |= elem[0]
            minlen += elem[1]
        return (charset, minlen)

    def elem_charset(op, av, ci=False):
        if op == parser.LITERAL:
            chars = {av}
            if ci and (65 <= av <= 90 or 97 <= av <= 122):
                chars.add(av ^ 32)
            return (chars, 1)
        if op == parser.IN:
            chars = class_chars(av)
            if chars is None:
                return None
            if ci:
                chars |= {
                    char ^ 32
                    for char in list(chars)
                    if 65 <= char <= 90 or 97 <= char <= 122
                }
            return (chars, 1)
        if op == parser.SUBPATTERN:
            return charset_minlen(
                av[3], ci or bool(av[1] & re.IGNORECASE)
            )
        if op == parser.BRANCH:
            charset = set()
            minlen = None
            for branch in av[1]:
                branch_charset = charset_minlen(branch, ci)
                if branch_charset is None:
                    return None
                charset |= branch_charset[0]
                minlen = (
                    branch_charset[1]
                    if minlen is None
                    else min(minlen, branch_charset[1])
                )
            return (charset, minlen)
        if op in (parser.MAX_REPEAT, parser.MIN_REPEAT):
            inner = charset_minlen(av[2], ci)
            if inner is None:
                return None
            return (inner[0], av[0] * inner[1])
        if op in (parser.ASSERT, parser.ASSERT_NOT):
            return (set(), 0)
        return None

    def assert_charsets(seq, ci=False):
        """Character sets of every lookaround in ``seq``."""
        found = []
        for op, av in seq:
            if op in (parser.ASSERT, parser.ASSERT_NOT):
                inner = charset_minlen(av[1], ci)
                if inner is None:
                    return None
                found.append(inner[0])
            elif op == parser.SUBPATTERN:
                nested = assert_charsets(
                    av[3], ci or bool(av[1] & re.IGNORECASE)
                )
                if nested is None:
                    return None
                found.extend(nested)
            elif op == parser.BRANCH:
                for branch in av[1]:
                    nested = assert_charsets(branch, ci)
                    if nested is None:
                        return None
                    found.extend(nested)
            elif op in (parser.MAX_REPEAT, parser.MIN_REPEAT):
                nested = assert_charsets(av[2], ci)
                if nested is None:
                    return None
                found.extend(nested)
        return found

    def run_regex(branch):
        derived = charset_minlen(branch)
        if derived is None:
            return None
        charset, minlen = derived
        if minlen < 12 or not charset:
            return None
        lookarounds = assert_charsets(branch)
        if lookarounds is None or any(
            not chars <= charset for chars in lookarounds
        ):
            return None
        class_body = b"".join(
            re.escape(bytes([char])) for char in sorted(charset)
        )
        return re.compile(rb"[" + class_body + rb"]{%d,}" % minlen)

    try:
        parsed = parser.parse(_PRIVATE_KEY_BLOCK_RE.pattern)
        if len(parsed) != 1 or parsed[0][0] != parser.BRANCH:
            return None
        branches = parsed[0][1][1]
        parts = _split_top_level_alternatives(
            _PRIVATE_KEY_BLOCK_RE.pattern
        )
        if len(parts) != len(branches):
            return None
        alternatives = []
        for part, branch in zip(parts, branches):
            candidates = seq_candidates(branch)
            gate = None
            if candidates:
                literals, ci = pick_candidate(candidates)
                anchored = all(
                    high != maxrepeat and high - low <= 64
                    for _lit, low, high in literals
                )
                gate = (literals, ci, anchored)
            alternatives.append(
                (re.compile(part), gate, run_regex(branch))
            )
        return tuple(alternatives)
    except Exception:  # pragma: no cover - derivation is best-effort
        return None


_CREDENTIAL_ALTERNATIVES = _build_credential_alternatives()


def _build_gate_trigram_index():
    """Gate literals indexed by their first three bytes.

    Checking every gate literal with ``bytes.find`` costs a scan
    of the data per literal — hundreds of scans per search, and
    the scan searches thousands of small decoded candidates. A
    literal can only occur where its first trigram occurs, so the
    search builds the data's trigram set once and only checks the
    literals that set admits. Literals shorter than a trigram are
    always checked. Case-insensitive literals are indexed by
    their lowercased trigram and checked against a lowercased
    copy, exactly as their gate requires.
    """
    if _CREDENTIAL_ALTERNATIVES is None:
        return None
    index: dict[tuple[int, int, int], list] = {}
    always = []
    for alt_index, (_regex, gate, _run) in enumerate(
        _CREDENTIAL_ALTERNATIVES
    ):
        if gate is None:
            continue
        literals, case_insensitive, anchored = gate
        for literal, offset_low, offset_high in literals:
            entry = (
                alt_index,
                literal,
                offset_low,
                offset_high,
                case_insensitive,
                anchored,
            )
            if len(literal) < 3:
                always.append(entry)
            else:
                key = (literal[0], literal[1], literal[2])
                index.setdefault(key, []).append(entry)
    return (index, tuple(always))


_CREDENTIAL_GATE_INDEX = _build_gate_trigram_index()


def _private_key_block_search_large(data: bytes) -> bool:
    """The gated search for large inputs.

    Same gates, checked with ``bytes.find`` per literal: building
    a trigram set of a megabyte binary costs more than the finds
    it saves, while for the thousands of small decoded candidates
    the trigram index below is the cheaper check.
    """
    lowered = None
    for regex, gate, run in _CREDENTIAL_ALTERNATIVES:
        if gate is not None:
            literals, case_insensitive, anchored = gate
            haystack = data
            if case_insensitive:
                if lowered is None:
                    lowered = data.lower()
                haystack = lowered
            if anchored:
                tried = set()
                for literal, offset_low, offset_high in literals:
                    start = 0
                    while True:
                        found = haystack.find(literal, start)
                        if found < 0:
                            break
                        start = found + 1
                        for match_start in range(
                            max(0, found - offset_high),
                            found - offset_low + 1,
                        ):
                            if match_start in tried:
                                continue
                            tried.add(match_start)
                            if regex.match(data, match_start):
                                return True
                continue
            if not any(
                literal in haystack for literal, _l, _h in literals
            ):
                continue
        if run is not None:
            for match in run.finditer(data):
                window = data[
                    max(0, match.start() - 1) : match.end() + 1
                ]
                if regex.search(window):
                    return True
        elif regex.search(data):
            return True
    return False

def _private_key_block_search(data: bytes) -> bool:
    """True if ``data`` matches ``_PRIVATE_KEY_BLOCK_RE``.

    The gated search derived above, exact by construction; any
    derivation failure takes the full pattern instead.
    """
    if _CREDENTIAL_ALTERNATIVES is None or len(data) < 3:
        return _PRIVATE_KEY_BLOCK_RE.search(data) is not None
    if len(data) >= 32768:
        return _private_key_block_search_large(data)
    index, always = _CREDENTIAL_GATE_INDEX
    # Gate literals whose first trigram occurs in the data (the
    # lowercased copy for the case-insensitive gates), plus the
    # always-checked short literals, grouped by alternative.
    candidates: dict[int, list] = {}
    for entry in always:
        candidates.setdefault(entry[0], []).append(entry)
    trigrams = set(zip(data, data[1:], data[2:]))
    for trigram in trigrams:
        for entry in index.get(trigram, ()):
            if not entry[4]:
                candidates.setdefault(entry[0], []).append(entry)
    lowered = data.lower()
    if lowered != data:
        trigrams = set(zip(lowered, lowered[1:], lowered[2:]))
    for trigram in trigrams:
        for entry in index.get(trigram, ()):
            if entry[4]:
                candidates.setdefault(entry[0], []).append(entry)
    for alt_index, (regex, gate, run) in enumerate(
        _CREDENTIAL_ALTERNATIVES
    ):
        if gate is not None:
            entries = candidates.get(alt_index)
            if not entries:
                continue
            _literals, _ci, anchored = gate
            if anchored:
                tried = set()
                for (
                    _alt,
                    literal,
                    offset_low,
                    offset_high,
                    case_insensitive,
                    _anchored,
                ) in entries:
                    haystack = lowered if case_insensitive else data
                    start = 0
                    while True:
                        found = haystack.find(literal, start)
                        if found < 0:
                            break
                        start = found + 1
                        for match_start in range(
                            max(0, found - offset_high),
                            found - offset_low + 1,
                        ):
                            if match_start in tried:
                                continue
                            tried.add(match_start)
                            if regex.match(data, match_start):
                                return True
                continue
            if not any(
                literal
                in (lowered if case_insensitive else data)
                for (
                    _alt,
                    literal,
                    _low,
                    _high,
                    case_insensitive,
                    _anchored,
                ) in entries
            ):
                continue
        if run is not None:
            for match in run.finditer(data):
                window = data[
                    max(0, match.start() - 1) : match.end() + 1
                ]
                if regex.search(window):
                    return True
        elif regex.search(data):
            return True
    return False


# The same material base64- or hex-encoded refuses too. That is
# how credentials routinely travel outside a password manager: a
# container-orchestrator secret manifest or a CI secret dump carries every
# value base64-encoded by design, a container-registry ``auth`` field
# and an ``_auth`` line are base64, and a hex dump of a key file
# is hex — pasted into an operator example or a backup note, none
# of them matched a pattern above and all of them shipped, one
# trivial decode away from the raw token. So candidate encoded
# runs in each window are decoded and the decoded bytes searched
# with the same patterns: contiguous base64/base64url (padding
# only at the end, so an ``TOKEN=<value>`` line yields the value
# alone), line-wrapped base64 (PEM/MIME columns), and contiguous
# hex. A second level catches double encoding (a base64 value
# pasted into a tool that base64-encodes it again). Decoding is
# not itself a finding — only a decoded match is — so hashes,
# integrity strings, public-key blobs, and encoded prose still
# ship: their decodings are binary or innocent text and match
# nothing. Short decodings must also be almost entirely printable
# text (every credential above is ASCII) before they are
# searched, which keeps the many long identifiers and hash
# strings in source and lockfiles from paying for a pattern
# search each; long decodings are searched outright, so a token
# inside a larger encoded document is still found.
#
# Base32/base85 encodings refuse too: base32 and base32hex
# (the authenticator-setup and config-file forms, either case,
# line-wrapped included) and base85/ascii85 (the Python-repr,
# PostScript/PDF and binary-patch forms, ascii85 ``<~ ~>``
# framing included) are the other standard text encodings a
# credential is pasted in, and none of them matched a pattern
# above either. Candidate runs in each alphabet are decoded
# and searched the same way; a label glued to the value with
# an alphabet character (``TOKEN=<base85>``) is tried from
# after the separator too. Decoding is not itself a finding:
# an encoded public key, prose or hash whose decoding matches
# nothing still ships.
#
# The remaining standard alphabets refuse too: base58 (the
# Bitcoin/IPFS form a key or token is pasted in from a wallet
# or node tool), Crockford base32 (the ULID/human-transcription
# form, either case, hyphen-grouped included), and Z85 (the
# ZeroMQ form, a label glued on with an alphabet character
# included) are decoded and searched the same way. A base58
# run longer than 16 KiB is not decoded — the big-integer
# conversion is quadratic and no credential is anywhere near
# that size — which is the one honest limit here.
#
# Escape encodings refuse too: percent-encoding (a token in a
# URL or a form dump), quoted-printable (a token in a mail
# archive or an .eml backup), ``\uXXXX`` / ``\u{...}`` / ``\xXX``
# escapes (a token in a JSON or JS string dump — the braced
# form is the ES6 code-point escape), octal escapes (a token in
# a C string or a shell ``$'...'`` / ``printf`` backup), CSS
# escapes (a token in a saved stylesheet or page style, its
# underscore written ``\5f `` or ``\00005f``), numeric
# (semicolon or not — a browser still decodes ``&#95``) and
# named HTML entities (a token in a saved web page, its
# underscore written ``&lowbar;``), and separator hex
# (spaced, coloned or dashed byte pairs, the fingerprint
# form). Each is one
# mechanical decode away from raw, exactly like base64, so the
# window is also searched in its escape-decoded view — and that
# view's base64/hex runs are decoded in turn, so an escaped
# encoding of an encoded token refuses as well. Decoding is not
# itself a finding: an escaped URL, mail body or web page whose
# decoding matches nothing still ships. Honest limit: a bare key
# with no header or distinctive prefix, encoded or not, is not
# caught.
#
# Byte arrays refuse too: a credential copied out of a debugger,
# a firmware dump or a JS/Python REPL travels as a list of byte
# values — ``bytes([103, 104, 112, 95, ...])``, a C array of
# ``0x67, 0x68, ...``, ``String.fromCharCode(103, 104, ...)``, a
# ``Uint8Array`` printout of space-separated decimals, or bare
# comma-separated hex pairs. None of them matched a pattern
# above either, and each is one mechanical decode from raw, so
# a run of at least 20 byte values (the shortest credential
# above) is decoded and searched the same way. A value over 255
# (a length prefix, a neighbouring count) becomes a space in
# the decoding, so it cannot hide the values after it, and a
# run of bare two-digit values is read both as decimals and as
# hex pairs, since the text alone does not say which. Decoding
# is not itself a finding: an innocent lookup table, palette
# or test vector whose decoding matches nothing still ships.
#
# Uuencode/xxencode refuse too: the mail/news-era encodings a
# credential is still pasted in from an old archive, a Usenet
# post or a shell ``uuencode`` backup — length-prefixed lines
# of 6-bit characters, optionally framed by ``begin``/``end``
# lines the body does not need. Neither matched a pattern
# above. A block of consecutive lines whose length character
# and encoded length agree is decoded and searched the same
# way; trailing spaces a mailer stripped from a uu line (and
# the backtick some encoders write for a zero) are read as
# the zeros they encode, and characters past the length the
# line declares are ignored, as decoders ignore them.
# Decoding is not itself a finding: an innocent uuencoded
# attachment whose decoding matches nothing still ships.
#
# Base45 refuses too: the RFC 9285 form a credential travels
# in copied out of a QR-code payload (the alphabet QR codes
# carry most densely, space and ``$%*+-./:`` included) —
# byte pairs as three characters, a trailing single byte as
# two. It matched no pattern above either. Candidate runs
# are decoded and searched the same way; a label glued on
# with an alphabet character (``TOKEN:<value>``, a path
# segment, a space) is tried from after the separator too,
# and a trailing extension or sentence period merged into
# the run is trimmed back to a length base45 can have.
# Decoding is not itself a finding: an innocent QR payload
# whose decoding matches nothing still ships.
#
# BinHex 4.0 refuses too: the classic-Mac mail/archive form
# (RFC 1741) a credential is still pasted in from an old
# mailbox or a ``.hqx`` backup — a header, the file's forks
# and CRCs, run-length compression with a ``0x90`` marker,
# then 6-bit packing into BinHex's own alphabet (no ``7``,
# ``O``, ``W`` or lowercase past ``r``), wrapped at 64
# characters between colons. It matched no pattern above
# either. Candidate runs (one line or the wrapped body) are
# decoded — the four group alignments, so a label glued on
# or a body starting mid-window does not shift the packing
# out of reach — the run-length codes expanded, and the
# result searched the same way, the filename and each fork
# on its own as well as the whole stream, so the header
# CRC bytes glued before the data fork cannot mask a
# credential at its start.
# Decoding is not itself a finding: an innocent BinHex
# attachment whose decoding matches nothing still ships.
# Honest limit: run-length expansion is capped, so a
# credential past the cap in a hugely repetitive attachment
# could escape; no credential needs that much padding.
#
# yEnc refuses too: the Usenet binary form a credential is
# still pasted in from an old news post or a newsreader
# backup — each byte shifted by 42, the shifted values
# that would be NUL, LF, CR or ``=`` escaped behind an
# ``=``, wrapped at 128 columns between ``=ybegin`` and
# ``=yend`` lines. It matched no pattern above either:
# the shifted letters sit in the high half of the byte
# range, outside every alphabet here. Framed bodies and
# bare body lines (framing lost in a paste) are decoded
# and searched the same way. Decoding is not itself a
# finding: an innocent yEnc attachment whose decoding
# matches nothing still ships.
#
# ROT13 refuses too: the letter rotation a credential is
# pasted in from a forum post, a chat log or a backup note
# written to slip past secret scanners — every letter
# shifted by 13, digits and punctuation untouched, so a
# ``ghp_`` token arrives as ``tuc_...`` and matched no
# pattern above. It is the one obfuscation whose whole
# point is defeating exactly this scan, and one mechanical
# rotation restores the raw credential, so each window is
# also searched in its ROT13 view — whose encoded and
# escape-encoded runs decode in turn, so a rotated base64
# value or a rotated percent-escape refuses as well, and
# a base64 value that decodes to a rotated token refuses
# from the other side. Decoding is not itself a finding:
# rotated prose whose rotation matches nothing still
# ships. Honest limit: other Caesar shifts and letter
# substitutions have no canonical form to search and are
# not claimed.
#
# ROT47 refuses too: ROT13's canonical companion, the
# rotation of the whole printable ASCII range (33-126) by
# 47 that the same forum posts, chat logs and backup notes
# use when the credential's digits and punctuation must
# hide too — a ``ghp_`` token arrives as ``89A0...`` and
# matched no pattern above either. One mechanical rotation
# restores the raw credential, so each window is also
# searched in its ROT47 view, whose encoded runs decode
# in turn, and a base64 value that decodes to a ROT47
# token — or an escaped or fullwidth ROT47 token —
# refuses from the other side. Decoding is not itself a
# finding: rotated prose whose rotation matches nothing
# still ships. Honest limits: other printable-range
# shifts have no canonical form to search and are not
# claimed, and ROT47 of an already escape-encoded
# credential is not claimed either — the ROT47 view of
# ordinary text is punctuation soup in which every
# escape marker matches everywhere, so searching that
# view's escape-decoded regions multiplied the scan cost
# of large text files several-fold (measured on the
# frontend bundle) for that one doubly-obfuscated form.
#
# Atbash refuses too: the other canonical letter
# substitution the same forum posts, chat logs and backup
# notes use to slip past secret scanners — the alphabet
# reversed (A<->Z, B<->Y, ...), digits and punctuation
# untouched, so a ``ghp_`` token arrives as ``tsk_...``
# and matched no pattern above either. Like ROT13 it is
# its own inverse and one mechanical substitution
# restores the raw credential, so each window is also
# searched in its Atbash view — whose encoded and
# escape-encoded runs decode in turn, so an Atbash
# base64 value or an Atbash percent-escape refuses as
# well, and a base64 value that decodes to an Atbash
# token refuses from the other side. Decoding is not
# itself a finding: Atbash prose whose substitution
# matches nothing still ships. Honest limit: arbitrary
# letter substitutions have no canonical form to search
# and are not claimed; Atbash is the one with a name.
#
# Keyboard-shifted refuses too: the credential typed with
# the hands one key to the right (or to the left) on a
# QWERTY keyboard — the other forum-post, chat-log and
# backup-note trick to slip past secret scanners, every
# character replaced by its neighbor on the same row and
# the same shift layer, so a ``ghp_`` token arrives as
# ``hj[+...`` typed right-shifted or ``fgo)...`` typed
# left-shifted and matched no pattern above either. One
# mechanical unshift restores the raw credential, so each
# window is also searched in both keyboard-shifted views
# — whose encoded and escape-encoded runs decode in
# turn, so a keyboard-shifted base64 value or
# percent-escape refuses as well, and a base64 value that
# decodes to a keyboard-shifted token, or an escaped or
# fullwidth keyboard-shifted token, refuses from the
# other side. Decoding is not itself a finding:
# keyboard-shifted prose whose unshift matches nothing
# still ships. Honest limits: the US QWERTY rows below
# are the one canonical neighbor table searched — other
# layouts (AZERTY, Dvorak, ABNT, ...) are not claimed —
# and a character at the row end the hands shifted
# toward (``=``, ``+``, ``\``, ``|``, ``'``, ``"``,
# ``/`` or ``?`` rightward; `` ` ``, ``~``, ``q``,
# ``Q``, ``a``, ``A``, ``z`` or ``Z`` leftward) has no
# neighbor to be typed as, so a credential carrying one
# cannot be recovered from its shifted form and is not
# claimed. A typed character that cannot be a shift
# result at all (a row start in the right-shifted view,
# a row end in the left-shifted one) decodes to a space,
# so it cannot join two halves the shifted text kept
# apart.
_ROT13_TABLE = bytes.maketrans(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    b"NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
)
_ROT47_TABLE = bytes.maketrans(
    bytes(range(33, 127)),
    bytes(33 + (value + 47) % 94 for value in range(94)),
)
_ATBASH_TABLE = bytes.maketrans(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    b"ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba",
)
# The US QWERTY rows, unshifted and shifted layers side
# by side: a keyboard shift keeps the shift layer, so
# ``_`` (shift-``-``) typed right-shifted is ``+``
# (shift-``=``) and left-shifted is ``)`` (shift-``0``).
# The decode tables map each typed character back to the
# neighbor it was shifted from; the impossible typed
# characters (see above) map to a space.
_KEYBOARD_ROWS = (
    b"`1234567890-=",
    b"~!@#$%^&*()_+",
    b"qwertyuiop[]\\",
    b"QWERTYUIOP{}|",
    b"asdfghjkl;'",
    b'ASDFGHJKL:"',
    b"zxcvbnm,./",
    b"ZXCVBNM<>?",
)
_KEYBOARD_DECODE_RIGHT_SHIFTED_TABLE = bytes.maketrans(
    b"".join(_KEYBOARD_ROWS),
    b"".join(b" " + row[:-1] for row in _KEYBOARD_ROWS),
)
_KEYBOARD_DECODE_LEFT_SHIFTED_TABLE = bytes.maketrans(
    b"".join(_KEYBOARD_ROWS),
    b"".join(row[1:] + b" " for row in _KEYBOARD_ROWS),
)
_B64_CANDIDATE_RE = re.compile(rb"[A-Za-z0-9+/_-]{24,}={0,2}")
_B64_WRAPPED_RE = re.compile(
    rb"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{16,}={0,2}[ \t]*\r?\n"
    rb"[ \t]*){1,}[A-Za-z0-9+/]{8,}={0,2}(?![A-Za-z0-9+/=])"
)
_HEX_CANDIDATE_RE = re.compile(rb"[0-9a-fA-F]{40,}")
_B32_CANDIDATE_RE = re.compile(rb"[A-Za-z2-7]{32,}={0,6}")
_B32HEX_CANDIDATE_RE = re.compile(rb"[0-9A-Va-v]{32,}={0,6}")
_B32_WRAPPED_RE = re.compile(
    rb"(?<![A-Za-z2-7=])(?:[A-Za-z2-7]{16,}={0,6}[ \t]*\r?\n"
    rb"[ \t]*){1,}[A-Za-z2-7]{8,}={0,6}(?![A-Za-z2-7=])"
)
_B85_CANDIDATE_RE = re.compile(
    rb"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]{40,}"
)
_A85_CANDIDATE_RE = re.compile(rb"[!-u]{40,}")
_B58_CANDIDATE_RE = re.compile(rb"[1-9A-HJ-NP-Za-km-z]{32,}")
_CROCKFORD_CANDIDATE_RES = (
    re.compile(rb"[0-9A-HJKMNP-TV-Z]{32,}"),
    re.compile(rb"[0-9a-hjkmnp-tv-z]{32,}"),
    re.compile(
        rb"(?<![0-9A-HJKMNP-TV-Z-])"
        rb"(?:[0-9A-HJKMNP-TV-Z]{2,}-){3,}"
        rb"[0-9A-HJKMNP-TV-Z]{2,}(?![0-9A-HJKMNP-TV-Z-])"
    ),
    re.compile(
        rb"(?<![0-9a-hjkmnp-tv-z-])"
        rb"(?:[0-9a-hjkmnp-tv-z]{2,}-){3,}"
        rb"[0-9a-hjkmnp-tv-z]{2,}(?![0-9a-hjkmnp-tv-z-])"
    ),
)
_Z85_CANDIDATE_RE = re.compile(
    rb"[0-9A-Za-z.\-:+=^!/*?&<>()\[\]{}@%$#]{40,}"
)
# 20 bytes — the shortest credential above — is 30 base45
# characters. The space is an alphabet character, so a run
# can span the words of an uppercase line; decoding such a
# run is cheap and only a decoded match is a finding.
_B45_CANDIDATE_RE = re.compile(rb"[0-9A-Z $%*+\-./:]{30,}")
_BASE58_ALPHABET = (
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)
_CROCKFORD_ALPHABET = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_Z85_ALPHABET = (
    b"0123456789abcdefghijklmnopqrstuvwxyz"
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#"
)
_B45_ALPHABET = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
# The BinHex 4.0 alphabet, in value order. The candidate
# class spells the same set as ranges: no ``7``, ``O`` or
# ``W``, and no lowercase past ``r`` (``g``, ``n`` and ``o``
# missing too), which is what keeps ordinary prose and code
# from forming long candidate runs. 20 bytes — the shortest
# credential above — packs into 27 characters; a real body
# also carries the header, so it is longer. The body wraps
# at 64 characters, so a candidate may span lines whose
# whole content is alphabet characters.
_BINHEX_ALPHABET = (
    b"!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`"
    b"abcdefhijklmpqr"
)
_BINHEX_CLASS = rb"[!\"#$%&'()*+,\-0-689@A-NP-VXYZ\[`a-fh-mpqr]"
_BINHEX_CANDIDATE_RE = re.compile(
    _BINHEX_CLASS + rb"{27,}"
    rb"(?:[ \t]*\r?\n[ \t]*" + _BINHEX_CLASS + rb"+)*"
)
# Translating the alphabet onto base64's lets the standard
# decoder do the 6-bit unpacking.
_BINHEX_TRANSLATION = bytes.maketrans(
    _BINHEX_ALPHABET,
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    b"0123456789+/",
)
# Run-length expansion cap: a marker and count expand to at
# most 255 bytes, so an uncapped repetitive body could grow
# ~85x in memory before it is searched.
_BINHEX_MAX_DECODED = 4 * 1024 * 1024
_PRINTABLE_BYTES = bytes(range(32, 127)) + b"\t\r\n"


def _mostly_printable(data: bytes) -> bool:
    nonprintable = len(data.translate(None, delete=_PRINTABLE_BYTES))
    return nonprintable <= max(2, len(data) // 10)


def _decode_base64_candidate(candidate: bytes) -> bytes | None:
    body = candidate.rstrip(b"=")
    # A real encoding uses one alphabet: standard (+/) or
    # urlsafe (-_). A run mixing both is prose or a path.
    if (b"+" in body or b"/" in body) and (
        b"-" in body or b"_" in body
    ):
        return None
    if len(body) % 4 == 1:
        return None
    try:
        return base64.b64decode(
            body.translate(bytes.maketrans(b"-_", b"+/"))
            + b"=" * (-len(body) % 4),
            validate=True,
        )
    except (ValueError, binascii.Error):
        return None


def _decode_base32_candidate(
    candidate: bytes, hex_alphabet: bool = False
) -> bytes | None:
    body = candidate.rstrip(b"=")
    # Padding, when present, completes an 8-char group; an
    # unpadded body is a whole number of groups minus a valid
    # remainder. One case only: a mixed-case run is an
    # identifier, not an encoding.
    if candidate[len(body) :] and len(candidate) % 8:
        return None
    if len(body) % 8 not in (0, 2, 4, 5, 7):
        return None
    if any(97 <= char <= 122 for char in body) and any(
        65 <= char <= 90 for char in body
    ):
        return None
    decode = (
        base64.b32hexdecode if hex_alphabet else base64.b32decode
    )
    try:
        return decode(body.upper() + b"=" * (-len(body) % 8))
    except (ValueError, binascii.Error):
        return None


def _base85_decodings(candidate: bytes, ascii85: bool = False):
    """Decoded bytes of a base85/ascii85 run and its suffixes.

    ``=`` and ``:`` are alphabet characters, so a label glued
    to the value (``TOKEN=<value>``) merges into the run and
    shifts every group; the suffix after such a separator
    near the start is decoded too, as is the suffix after a
    path separator in an ascii85 run (``/`` is in its
    alphabet) and after ascii85 ``<~`` framing.
    """
    starts = [0]
    if candidate.startswith(b"<~"):
        starts.append(2)
    # A label is short, and each suffix decode costs a pattern
    # search over the whole run, so only the first few
    # separators of a not-huge run are tried.
    if len(candidate) <= 64 * 1024:
        for index, char in enumerate(candidate[:64]):
            if char in b"=:/" and index + 1 < len(candidate):
                starts.append(index + 1)
                if len(starts) >= 4:
                    break
    decode = base64.a85decode if ascii85 else base64.b85decode
    for start in starts:
        run = candidate[start:]
        if len(run) < 40:
            continue
        try:
            yield start, decode(run)
        except (ValueError, binascii.Error):
            continue


def _decode_base58_candidate(candidate: bytes) -> bytes | None:
    # The conversion is a big integer built digit by digit, so
    # a pathological run (a megabyte of alphabet characters in
    # a binary file) would cost quadratic time; no credential
    # encodes anywhere near 16 KiB of base58.
    if len(candidate) > 16 * 1024:
        return None
    values = {char: i for i, char in enumerate(_BASE58_ALPHABET)}
    number = 0
    for char in candidate:
        number = number * 58 + values[char]
    body = (
        number.to_bytes((number.bit_length() + 7) // 8, "big")
        if number
        else b""
    )
    # Each leading ``1`` is a leading zero byte.
    leading = len(candidate) - len(candidate.lstrip(b"1"))
    return b"\x00" * leading + body


def _encode_base58(data: bytes) -> bytes:
    number = int.from_bytes(data, "big")
    encoded = bytearray()
    while number:
        number, remainder = divmod(number, 58)
        encoded.append(_BASE58_ALPHABET[remainder])
    leading = len(data) - len(data.lstrip(b"\x00"))
    return b"1" * leading + bytes(reversed(encoded))


def _decode_crockford_candidate(candidate: bytes) -> bytes | None:
    body = candidate.replace(b"-", b"").upper()
    if len(body) < 32:
        return None
    values = {char: i for i, char in enumerate(_CROCKFORD_ALPHABET)}
    decoded = bytearray()
    accumulator = 0
    bits = 0
    for char in body:
        accumulator = (accumulator << 5) | values[char]
        bits += 5
        if bits >= 8:
            bits -= 8
            decoded.append((accumulator >> bits) & 0xFF)
            accumulator &= (1 << bits) - 1
    return bytes(decoded)


def _encode_crockford(data: bytes) -> bytes:
    encoded = bytearray()
    accumulator = 0
    bits = 0
    for char in data:
        accumulator = (accumulator << 8) | char
        bits += 8
        while bits >= 5:
            bits -= 5
            encoded.append(
                _CROCKFORD_ALPHABET[(accumulator >> bits) & 0x1F]
            )
        accumulator &= (1 << bits) - 1
    if bits:
        encoded.append(
            _CROCKFORD_ALPHABET[(accumulator << (5 - bits)) & 0x1F]
        )
    return bytes(encoded)


def _decode_z85_candidate(candidate: bytes) -> bytes | None:
    # Z85 encodes 4 bytes as 5 characters, so a run whose
    # length is not a multiple of 5 is not Z85, and a group
    # whose value exceeds 32 bits is not either.
    if len(candidate) % 5:
        return None
    values = {char: i for i, char in enumerate(_Z85_ALPHABET)}
    decoded = bytearray()
    for start in range(0, len(candidate), 5):
        number = 0
        for char in candidate[start : start + 5]:
            number = number * 85 + values[char]
        if number > 0xFFFFFFFF:
            return None
        decoded += number.to_bytes(4, "big")
    return bytes(decoded)


def _encode_z85(data: bytes) -> bytes:
    if len(data) % 4:
        return b""
    encoded = bytearray()
    for start in range(0, len(data), 4):
        number = int.from_bytes(data[start : start + 4], "big")
        group = bytearray(5)
        for index in range(4, -1, -1):
            group[index] = _Z85_ALPHABET[number % 85]
            number //= 85
        encoded += group
    return bytes(encoded)


def _z85_decodings(candidate: bytes):
    """Decoded bytes of a Z85 run and its label suffixes.

    ``=`` and ``:`` are alphabet characters, so a label glued
    to the value (``TOKEN=<value>``) merges into the run and
    shifts every group, exactly as with base85; the suffix
    after such a separator near the start is decoded too, as
    is the suffix after a path separator. A trailing
    extension merges the same way (``<value>.md`` — the dot
    is an alphabet character), so the longest multiple-of-5
    prefix is decoded too. Yields ``(start, end, decoded)``
    so redaction can keep whatever surrounded the run.
    """
    starts = [0]
    if len(candidate) <= 64 * 1024:
        for index, char in enumerate(candidate[:64]):
            if char in b"=:/" and index + 1 < len(candidate):
                starts.append(index + 1)
                if len(starts) >= 4:
                    break
    for start in starts:
        run = candidate[start:]
        ends = {len(run), len(run) - len(run) % 5}
        for end in sorted(ends):
            if end < 40:
                continue
            decoded = _decode_z85_candidate(run[:end])
            if decoded is not None:
                yield start, start + end, decoded


def _decode_base45_candidate(candidate: bytes) -> bytes | None:
    # Base45 encodes a byte pair as three characters and a
    # trailing single byte as two, so a run whose length is
    # one more than a multiple of three is not base45, and a
    # group whose value exceeds the bytes it encodes is not
    # either.
    if len(candidate) % 3 == 1:
        return None
    values = {char: i for i, char in enumerate(_B45_ALPHABET)}
    decoded = bytearray()
    triples = len(candidate) // 3 * 3
    for start in range(0, triples, 3):
        first, second, third = candidate[start : start + 3]
        number = (
            values[first] + values[second] * 45 + values[third] * 2025
        )
        if number > 0xFFFF:
            return None
        decoded += number.to_bytes(2, "big")
    if len(candidate) > triples:
        first, second = candidate[triples:]
        number = values[first] + values[second] * 45
        if number > 0xFF:
            return None
        decoded.append(number)
    return bytes(decoded)


def _encode_base45(data: bytes) -> bytes:
    encoded = bytearray()
    pairs = len(data) // 2 * 2
    for start in range(0, pairs, 2):
        number = int.from_bytes(data[start : start + 2], "big")
        encoded += bytes(
            (
                _B45_ALPHABET[number % 45],
                _B45_ALPHABET[number // 45 % 45],
                _B45_ALPHABET[number // 2025],
            )
        )
    if len(data) > pairs:
        number = data[pairs]
        encoded += bytes(
            (_B45_ALPHABET[number % 45], _B45_ALPHABET[number // 45])
        )
    return bytes(encoded)


def _base45_decodings(candidate: bytes):
    """Decoded bytes of a base45 run and its label suffixes.

    ``:``, ``/`` and the space are alphabet characters, so a
    label glued to the value (``TOKEN:<value>``, an uppercase
    path segment, ``TOKEN <value>``) merges into the run and
    shifts every group; the suffix after such a separator
    near the start is decoded too. A trailing extension or
    sentence period merges the same way (``<value>.md`` —
    the dot is an alphabet character), so the run trimmed
    back by a character or two, to a length base45 can have,
    is decoded too. Yields ``(start, end, decoded)`` so
    redaction can keep whatever surrounded the run.
    """
    starts = [0]
    if len(candidate) <= 64 * 1024:
        for index, char in enumerate(candidate[:64]):
            if char in b":/ " and index + 1 < len(candidate):
                starts.append(index + 1)
                if len(starts) >= 5:
                    break
    for start in starts:
        run = candidate[start:]
        for trim in range(3):
            end = len(run) - trim
            if end < 30 or end % 3 == 1:
                continue
            decoded = _decode_base45_candidate(run[:end])
            if decoded is not None:
                yield start, start + end, decoded


def _base45_candidates(window: bytes):
    """Decoded bytes of every base45 run in ``window``."""
    for match in _B45_CANDIDATE_RE.finditer(window):
        for _start, _end, decoded in _base45_decodings(
            match.group()
        ):
            yield decoded


def _binhex_rle_expand(data: bytes) -> bytes:
    """Expand BinHex run-length codes in ``data``.

    A ``0x90`` marker followed by a count repeats the byte
    before it to that many copies in total; a count of zero
    is a literal ``0x90`` (and a run may then repeat that).
    A marker at the very start has nothing to repeat and is
    kept literal, as is a trailing marker with no count.
    Expansion stops at the cap: what was expanded is still
    searched, the rest is the honest limit above.
    """
    if b"\x90" not in data:
        return data[:_BINHEX_MAX_DECODED]
    expanded = bytearray()
    position = 0
    for match in re.finditer(rb"\x90(.)", data, re.DOTALL):
        expanded += data[position : match.start()]
        count = match.group(1)[0]
        if count == 0 or not expanded:
            expanded.append(0x90)
        elif count > 1:
            expanded += bytes([expanded[-1]]) * (count - 1)
        position = match.end()
        if len(expanded) >= _BINHEX_MAX_DECODED:
            return bytes(expanded[:_BINHEX_MAX_DECODED])
    expanded += data[position:]
    return bytes(expanded[:_BINHEX_MAX_DECODED])


def _binhex_decodings(run: bytes):
    """Decoded bytes of a BinHex run, every group alignment.

    The colon framing is not in the alphabet, so the run is
    the body itself; a label glued on with alphabet
    characters, or a window that starts mid-body, shifts
    the 6-bit groups, and dropping up to three characters
    realigns them (the label's bytes decode as a few garbage
    bytes before the body, which the search ignores). A
    trailing character that leaves a length no packing can
    have is trimmed, as decoders ignore it.
    """
    text = re.sub(rb"[ \t\r\n]+", b"", run)
    for offset in range(4):
        body = text[offset:]
        if len(body) < 27:
            break
        if len(body) % 4 == 1:
            body = body[:-1]
        try:
            decoded = base64.b64decode(
                body.translate(_BINHEX_TRANSLATION)
                + b"=" * (-len(body) % 4)
            )
        except binascii.Error:
            continue
        expanded = _binhex_rle_expand(decoded)
        if len(expanded) >= 20:
            yield expanded
            yield from _binhex_forks(expanded)


def _binhex_forks(stream: bytes):
    """Filename and forks of a decoded BinHex stream.

    The header (name length, name, a NUL, type, creator,
    flags, fork lengths, header CRC) sits directly before
    the data fork, so a credential at the fork's start is
    glued to the header CRC bytes and the token patterns'
    boundary lookbehinds can refuse it — the same reason
    the filename is yielded on its own. A stream whose
    header does not parse (a fragment, a misaligned
    decoding) yields nothing; the whole stream is searched
    regardless.
    """
    if not stream:
        return
    name_length = stream[0]
    header_end = 1 + name_length + 1 + 4 + 4 + 2 + 4 + 4 + 2
    if not 1 <= name_length <= 63 or len(stream) < header_end:
        return
    name = stream[1 : 1 + name_length]
    if stream[1 + name_length] != 0 or b"\x00" in name:
        return
    lengths_at = 1 + name_length + 1 + 4 + 4 + 2
    data_length = int.from_bytes(
        stream[lengths_at : lengths_at + 4], "big"
    )
    resource_length = int.from_bytes(
        stream[lengths_at + 4 : lengths_at + 8], "big"
    )
    data_end = header_end + data_length
    resource_start = data_end + 2
    resource_end = resource_start + resource_length
    if resource_end + 2 > len(stream):
        return
    yield name
    if data_length:
        yield stream[header_end:data_end]
    if resource_length:
        yield stream[resource_start:resource_end]


def _binhex_candidates(window: bytes):
    """Decoded bytes of every BinHex run in ``window``."""
    for match in _BINHEX_CANDIDATE_RE.finditer(window):
        yield from _binhex_decodings(match.group())


# A byte value as a dump writes it: ``0x`` hex, ``0o`` octal or
# ``0b`` binary literals, a bare decimal, or a bare hex pair
# (tried last, so a three-digit decimal wins over its first two
# digits). Values are separated by commas/semicolons with any
# surrounding whitespace, or by whitespace alone.
_BYTE_VALUE = (
    rb"(?:0[xX][0-9a-fA-F]{1,2}|0[oO][0-7]{1,3}"
    rb"|0[bB][01]{1,8}|[0-9]{1,3}|[0-9a-fA-F]{2})"
)
_BYTE_ARRAY_RE = re.compile(
    rb"(?<![0-9A-Za-z_])" + _BYTE_VALUE
    + rb"(?:(?:[ \t]*[,;][ \t\r\n]*|[ \t\r\n]+)"
    + _BYTE_VALUE + rb"){19,}"
    + rb"(?:[ \t]*[,;])?(?![0-9A-Za-z_])"
)


def _byte_array_decodings(run: bytes):
    """Decoded bytes of a byte-array run, both readings.

    Prefixed literals read as written and bare decimals as
    decimals; a run whose bare values are all two hex digits
    is also read as hex pairs, since ``67, 68, 70, 5f`` does
    not say which it is. A value over 255 becomes a space: it
    is not a byte of the credential, and a space cannot join
    the halves either side of it.
    """
    # Split on the separators rather than finding tokens: a
    # bare hex pair like ``5f`` would otherwise tokenize as
    # the decimal ``5`` with the ``f`` left over.
    tokens = [
        token
        for token in re.split(rb"[ \t\r\n,;]+", run)
        if token
    ]
    if len(tokens) < 20:
        return

    def decode(hex_pairs: bool) -> bytes:
        values = []
        for token in tokens:
            lowered = token.lower()
            # A prefix needs digits after it: a bare ``0b``
            # is the hex pair for byte 11, not a binary
            # literal with no digits — reading it as one
            # crashed the scan on an innocent hex dump.
            if len(token) > 2 and lowered.startswith(b"0x"):
                value = int(token[2:], 16)
            elif len(token) > 2 and lowered.startswith(b"0o"):
                value = int(token[2:], 8)
            elif len(token) > 2 and lowered.startswith(b"0b"):
                value = int(token[2:], 2)
            elif hex_pairs or not token.isdigit():
                value = int(token, 16)
            else:
                value = int(token, 10)
            values.append(value if value <= 255 else 32)
        return bytes(values)

    yield decode(False)
    if all(len(token) == 2 for token in tokens):
        yield decode(True)


def _byte_array_candidates(window: bytes):
    """Decoded bytes of every byte-array run in ``window``."""
    # A run needs separators; most windows have none to spare.
    if b"," not in window and b";" not in window:
        if sum(window.count(sep) for sep in b" \t\r\n") < 19:
            return
    for match in _BYTE_ARRAY_RE.finditer(window):
        yield from _byte_array_decodings(match.group())


# A uu/xx line: a length character (1-45 bytes follow) and
# the encoded characters, at a line start — or after a slash,
# so a block named into a path is found in its segment. The
# uu alphabet is space to underscore (backtick for zero in
# some encoders); the xx alphabet is ``+-0-9A-Za-z``, whose
# length characters run ``+`` to ``h``.
_UU_LINE_RE = re.compile(rb"(?m)(?:^|(?<=/))[!-M][ -`]{4,60}")
_XX_LINE_RE = re.compile(
    rb"(?m)(?:^|(?<=/))[+\-0-9A-Za-h][+\-0-9A-Za-z]{4,60}"
)
_XX_ALPHABET = (
    b"+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    b"abcdefghijklmnopqrstuvwxyz"
)
_XX_VALUES = {char: index for index, char in enumerate(_XX_ALPHABET)}


def _uu_xx_line_decoding(
    line: bytes, xx: bool
) -> tuple[bytes, int] | None:
    """Decoded bytes and consumed length of one uu/xx line.

    ``None`` if the line is not one. The consumed length
    stops at the declared encoded length, so characters
    past it (a ``.md`` after a block named into a path, a
    trailing comment) are not part of the block.
    """
    if xx:
        count = _XX_VALUES[line[0]]
    else:
        count = line[0] - 32
    if not 1 <= count <= 45:
        return None
    expected = (count + 2) // 3 * 4
    rest = line[1:]
    if xx:
        # No trailing character is strippable in xxencode, so
        # a short line is not one; characters past the
        # declared length are ignored, as decoders ignore them.
        if len(rest) < expected:
            return None
        values = [_XX_VALUES[char] for char in rest[:expected]]
    else:
        # A mailer strips trailing spaces, which encode zero;
        # a short line is padded with the zeros it lost.
        values = [(char - 32) & 63 for char in rest[:expected]]
        values += [0] * (expected - len(values))
    decoded = bytearray()
    for index in range(0, expected, 4):
        first, second, third, fourth = values[index : index + 4]
        decoded += bytes(
            (
                (first << 2 | second >> 4) & 255,
                (second << 4 | third >> 2) & 255,
                (third << 6 | fourth) & 255,
            )
        )
    return bytes(decoded[:count]), 1 + min(len(rest), expected)


def _uu_xx_blocks(window: bytes):
    """``(start, end, decoded)`` of every uu/xx block.

    A block is consecutive lines (a credential longer than
    one line's 45 bytes spans them, so the lines decode
    together); a block decoding to fewer than 20 bytes is
    under the shortest credential and is not yielded.
    """
    for pattern, xx in ((_UU_LINE_RE, False), (_XX_LINE_RE, True)):
        block: list[tuple[int, int, bytes]] = []

        def flush():
            if block and sum(len(part) for _, _, part in block) >= 20:
                yield (
                    block[0][0],
                    block[-1][1],
                    b"".join(part for _, _, part in block),
                )

        for match in pattern.finditer(window):
            line = _uu_xx_line_decoding(match.group(), xx)
            if line is None:
                yield from flush()
                block = []
                continue
            decoded, consumed = line
            if block:
                newline = window.find(b"\n", block[-1][0])
                if newline == -1 or match.start() != newline + 1:
                    yield from flush()
                    block = []
            block.append(
                (match.start(), match.start() + consumed, decoded)
            )
        yield from flush()


def _uu_xx_candidates(window: bytes):
    """Decoded bytes of every uu/xx block in ``window``."""
    for _start, _end, decoded in _uu_xx_blocks(window):
        yield decoded


# A yEnc frame header/footer line. The body between them is
# each byte shifted by 42, with ``=`` escaping the shifted
# values that would be NUL, LF, CR or ``=`` itself.
_YENC_BEGIN_RE = re.compile(rb"(?m)^=ybegin(?:[ \t][^\r\n]*)?\r?$")
_YENC_END_RE = re.compile(rb"(?m)^=yend(?:[ \t][^\r\n]*)?\r?$")
_YENC_PART_RE = re.compile(rb"(?m)^=ypart(?:[ \t][^\r\n]*)?\r?\n?")


def _yenc_decode(body: bytes) -> bytes:
    """Decoded bytes of a yEnc body (line breaks removed)."""
    decoded = bytearray()
    index = 0
    while index < len(body):
        byte = body[index]
        if byte == 0x3D and index + 1 < len(body):  # '='
            decoded.append((body[index + 1] - 64 - 42) % 256)
            index += 2
        else:
            decoded.append((byte - 42) % 256)
            index += 1
    return bytes(decoded)


def _yenc_line(body: bytes) -> bool:
    """True if a line can be an unframed yEnc body line.

    A shifted credential carries no literal space (only the
    byte 246 shifts to one), no control byte and no DEL —
    the critical shifted values are escaped — and its
    letters shift into the high half of the byte range, so
    a body line is dense with bytes at or above 127 where
    ordinary prose, code and UTF-8 text are not. That gate
    keeps the decoder off every line of every file; only a
    decoded match is a finding either way.
    """
    if len(body) < 20:
        return False
    high = 0
    for byte in body:
        if byte <= 32 or byte == 127:
            return False
        if byte >= 127:
            high += 1
    return high >= 8


def _yenc_blocks(window: bytes):
    """``(start, end, decoded)`` of every yEnc block.

    Both shapes a paste takes: the framed form (``=ybegin``
    ... ``=yend``, ``=ypart`` headers of a multi-part post
    dropped, body lines joined so a credential spanning the
    128-column wrap decodes whole) and the body alone,
    framing lost — consecutive body lines joined the same
    way. A block decoding to fewer than 20 bytes is under
    the shortest credential and is not yielded.
    """
    for match in _YENC_BEGIN_RE.finditer(window):
        body_start = match.end()
        if window[body_start : body_start + 1] == b"\n":
            body_start += 1
        end_match = _YENC_END_RE.search(window, body_start)
        body_end = end_match.start() if end_match else len(window)
        body = _YENC_PART_RE.sub(b"", window[body_start:body_end])
        body = re.sub(rb"[ \t\r\n]+", b"", body)
        if len(body) < 20:
            continue
        decoded = _yenc_decode(body)
        if len(decoded) >= 20:
            span_end = end_match.end() if end_match else body_end
            yield match.start(), span_end, decoded
    block: list[tuple[int, int, bytes]] = []

    def flush():
        if block:
            decoded = _yenc_decode(b"".join(part for _, _, part in block))
            if len(decoded) >= 20:
                yield block[0][0], block[-1][1], decoded

    position = 0
    for line in window.split(b"\n"):
        start = position
        position += len(line) + 1
        body = line[:-1] if line.endswith(b"\r") else line
        # A body named into a path sits in one segment; the
        # directory and extension around it are not body.
        segment = body.rsplit(b"/", 1)[-1]
        segment_start = start + (len(body) - len(segment))
        if segment.endswith(b".md"):
            segment = segment[:-3]
        if _yenc_line(segment):
            if block and start != block[-1][1] + 1:
                yield from flush()
                block = []
            block.append(
                (segment_start, segment_start + len(segment), segment)
            )
        else:
            yield from flush()
            block = []
    yield from flush()


def _yenc_candidates(window: bytes):
    """Decoded bytes of every yEnc block in ``window``."""
    for _start, _end, decoded in _yenc_blocks(window):
        yield decoded


# A UTF-7 shifted sequence (RFC 2152): ``+`` then base64 of
# UTF-16BE text, ended by ``-`` or by any character outside
# the base64 alphabet. The ``+-`` literal-plus form is far
# under the length floor. A credential of the shortest
# pattern's length shifted whole is over 50 base64 chars;
# 24 also covers an encoder that leaves a direct-set prefix
# (``ghp``) literal and shifts only the rest.
_UTF7_SEQUENCE_RE = re.compile(rb"\+([A-Za-z0-9+/]{24,})-?")
_UTF7_SHORT_SEQUENCE_RE = re.compile(rb"\+([A-Za-z0-9+/]{4,})-?")
_UTF7_CONTEXT_BYTES = 256


def _utf7_sequences(window: bytes, short: bool = False):
    """``(start, end, decoded)`` of every UTF-7 sequence.

    Only canonical sequences count: the base64 must decode
    to valid UTF-16BE whose re-encoding is the sequence
    itself, so an ordinary ``+`` followed by a long
    identifier or a base64 value's tail is not mistaken
    for shifted text. The decoded text is UTF-8 bytes.
    ``short`` lowers the length floor for the region
    around an anchor sequence, where an encoder may have
    split a credential across a short sequence and a long
    one; alone, a short sequence is under any credential
    and ``+`` plus a few base64 chars is ordinary text.
    """
    pattern = _UTF7_SHORT_SEQUENCE_RE if short else _UTF7_SEQUENCE_RE
    for match in pattern.finditer(window):
        candidate = match.group(1)
        if len(candidate) % 4 == 1:
            continue
        padded = candidate + b"=" * (-len(candidate) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw) % 2:
            continue
        try:
            text = raw.decode("utf-16-be")
        except UnicodeDecodeError:
            continue
        if base64.b64encode(raw).rstrip(b"=") != candidate:
            continue
        yield match.start(), match.end(), text.encode("utf-8")


def _utf7_candidates(window: bytes):
    """Decoded bytes of every UTF-7 sequence in ``window``.

    Each sequence's decoded text alone, and the region
    around grouped sequences with every sequence in it
    decoded in place — an encoder may leave part of a
    credential in the direct set and shift only the rest,
    or split it across two sequences, and only the joined
    region carries the whole token. Innocent shifted
    prose decodes to innocent prose: decoding is not
    itself a finding.
    """
    sequences = list(_utf7_sequences(window))
    if not sequences:
        return
    for _start, _end, decoded in sequences:
        yield decoded
    groups: list[list[tuple[int, int, bytes]]] = [[sequences[0]]]
    for sequence in sequences[1:]:
        if sequence[0] - groups[-1][-1][1] <= _UTF7_CONTEXT_BYTES:
            groups[-1].append(sequence)
        else:
            groups.append([sequence])
    for group in groups:
        region_start = max(0, group[0][0] - _UTF7_CONTEXT_BYTES)
        region_end = min(
            len(window), group[-1][1] + _UTF7_CONTEXT_BYTES
        )
        raw_region = window[region_start:region_end]
        region = bytearray()
        position = 0
        for start, end, decoded in _utf7_sequences(
            raw_region, short=True
        ):
            region += raw_region[position:start]
            region += decoded
            position = end
        region += raw_region[position:]
        yield bytes(region)


def _encoded_candidates(window: bytes):
    """Decoded bytes of every encoded run in ``window``."""
    yield from _utf7_candidates(window)
    yield from _yenc_candidates(window)
    yield from _uu_xx_candidates(window)
    yield from _byte_array_candidates(window)
    yield from _binhex_candidates(window)
    for match in _B64_CANDIDATE_RE.finditer(window):
        decoded = _decode_base64_candidate(match.group())
        if decoded is not None:
            yield decoded
        # A slash is both a base64 character and the path
        # separator: ``docs/<encoded>.md`` and a URL path merge
        # the directory into the run, so each suffix after a
        # slash is decoded too. The whole run above still covers
        # a genuine encoding that contains slashes.
        parts = match.group().split(b"/")
        for index in range(1, len(parts)):
            suffix = b"/".join(parts[index:])
            if len(suffix.rstrip(b"=")) >= 24:
                decoded = _decode_base64_candidate(suffix)
                if decoded is not None:
                    yield decoded
    if b"\n" in window and _mostly_printable(window):
        for match in _B64_WRAPPED_RE.finditer(window):
            joined = re.sub(rb"[ \t\r\n]+", b"", match.group())
            decoded = _decode_base64_candidate(joined)
            if decoded is not None:
                yield decoded
    for match in _HEX_CANDIDATE_RE.finditer(window):
        text = match.group()
        if len(text) % 2:
            text = text[:-1]
        try:
            yield bytes.fromhex(text.decode("ascii"))
        except ValueError:
            continue
    for pattern, hex_alphabet in (
        (_B32_CANDIDATE_RE, False),
        (_B32HEX_CANDIDATE_RE, True),
    ):
        for match in pattern.finditer(window):
            decoded = _decode_base32_candidate(
                match.group(), hex_alphabet
            )
            if decoded is not None:
                yield decoded
    if b"\n" in window and _mostly_printable(window):
        for match in _B32_WRAPPED_RE.finditer(window):
            joined = re.sub(rb"[ \t\r\n]+", b"", match.group())
            for hex_alphabet in (False, True):
                decoded = _decode_base32_candidate(
                    joined, hex_alphabet
                )
                if decoded is not None:
                    yield decoded
    for pattern, ascii85 in (
        (_B85_CANDIDATE_RE, False),
        (_A85_CANDIDATE_RE, True),
    ):
        for match in pattern.finditer(window):
            for _start, decoded in _base85_decodings(
                match.group(), ascii85
            ):
                yield decoded
    for match in _B58_CANDIDATE_RE.finditer(window):
        decoded = _decode_base58_candidate(match.group())
        if decoded is not None:
            yield decoded
    for pattern in _CROCKFORD_CANDIDATE_RES:
        for match in pattern.finditer(window):
            decoded = _decode_crockford_candidate(match.group())
            if decoded is not None:
                yield decoded
    for match in _Z85_CANDIDATE_RE.finditer(window):
        for _start, _end, decoded in _z85_decodings(match.group()):
            yield decoded
    yield from _base45_candidates(window)


_PERCENT_ESCAPE_RE = re.compile(rb"%([0-9a-fA-F]{2})")
_QP_ESCAPE_RE = re.compile(rb"=([0-9a-fA-F]{2})")
_QP_SOFT_BREAK_RE = re.compile(rb"=\r?\n")
_UNICODE_ESCAPE_RE = re.compile(
    rb"\\(?:u\{([0-9a-fA-F]{1,6})\}"
    rb"|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|x([0-9a-fA-F]{2}))"
)
# The semicolon is optional: HTML parsers consume a numeric
# character reference without one (a parse error, but decoded),
# so a saved page writing the underscore ``&#95`` still renders
# the raw token.
_HTML_ENTITY_RE = re.compile(
    rb"&#(?:([0-9]{1,7})|[xX]([0-9a-fA-F]{1,6}));?"
)
_OCTAL_ESCAPE_RE = re.compile(rb"\\([0-7]{1,3})")
# A CSS escape is a backslash, 1-6 hex digits, and one optional
# whitespace terminator (CRLF counts as one) that is consumed,
# not part of the value: ``\5f `` and ``\00005f`` are both the
# underscore. It is ambiguous with the octal form (``\137`` is
# ``_`` in a C string, U+0137 in CSS), so the two are decoded
# in separate views and both are searched. The trigger that
# opens a region requires at least two hex digits, so the
# one-digit ``\f`` / ``\a`` of ordinary source does not open
# one; a credential's CSS escapes are written with two digits,
# padded, or space-terminated, all of which trigger.
_CSS_ESCAPE_RE = re.compile(
    rb"\\([0-9a-fA-F]{1,6})(?:\r\n|[ \t\n\f\r])?"
)
_CSS_TRIGGER_RE = re.compile(rb"\\[0-9a-fA-F]{2,6}")
# Named HTML entities for the ASCII punctuation a credential is
# built from: a saved page that writes the underscore as
# ``&lowbar;`` (or a dot as ``&period;``, a slash as ``&sol;``)
# breaks every prefix pattern exactly as the numeric form does.
_NAMED_ENTITIES = {
    b"Tab": b"\t",
    b"NewLine": b"\n",
    b"excl": b"!",
    b"quot": b'"',
    b"QUOT": b'"',
    b"num": b"#",
    b"dollar": b"$",
    b"percnt": b"%",
    b"amp": b"&",
    b"AMP": b"&",
    b"apos": b"'",
    b"lpar": b"(",
    b"rpar": b")",
    b"ast": b"*",
    b"midast": b"*",
    b"plus": b"+",
    b"comma": b",",
    b"period": b".",
    b"sol": b"/",
    b"colon": b":",
    b"semi": b";",
    b"lt": b"<",
    b"LT": b"<",
    b"equals": b"=",
    b"gt": b">",
    b"GT": b">",
    b"quest": b"?",
    b"commat": b"@",
    b"lsqb": b"[",
    b"lbrack": b"[",
    b"bsol": b"\\",
    b"rsqb": b"]",
    b"rbrack": b"]",
    b"Hat": b"^",
    b"lowbar": b"_",
    b"grave": b"`",
    b"DiacriticalGrave": b"`",
    b"lcub": b"{",
    b"lbrace": b"{",
    b"vert": b"|",
    b"verbar": b"|",
    b"VerticalLine": b"|",
    b"rcub": b"}",
    b"rbrace": b"}",
    b"tilde": b"~",
}
_NAMED_ENTITY_RE = re.compile(rb"&([A-Za-z][A-Za-z0-9]{1,31});")
_SEPARATOR_HEX_RE = re.compile(
    rb"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}[ :\-]){19,}"
    rb"[0-9a-fA-F]{2}(?![0-9a-fA-F])"
)


def _escape_decoded_view(
    window: bytes, css: bool = False
) -> bytes | None:
    """``window`` with escape encodings decoded, or ``None``.

    Percent-encoding, quoted-printable (soft line breaks
    included), ``\\uXXXX`` / ``\\u{...}`` / ``\\UXXXXXXXX`` /
    ``\\xXX`` escapes, numeric and named HTML entities, and —
    depending on ``css`` — octal escapes or CSS escapes (the
    two readings of a backslash followed by digits, searched
    as separate views), applied
    in one pass each so a doubly-escaped form (``%3D5F`` for
    ``_``) also resolves.
    Non-ASCII code points become a space: every credential
    pattern is ASCII, and a space cannot join two halves of a
    token the raw text kept apart. ``None`` when the window
    carries no escape at all, so plain files pay only the
    marker checks.
    """
    if not any(
        marker in window for marker in (b"%", b"=", b"\\", b"&")
    ):
        return None
    view = _PERCENT_ESCAPE_RE.sub(
        lambda match: bytes([int(match.group(1), 16)]), window
    )
    view = _QP_SOFT_BREAK_RE.sub(b"", view)
    view = _QP_ESCAPE_RE.sub(
        lambda match: bytes([int(match.group(1), 16)]), view
    )

    def unescape(match: re.Match[bytes]) -> bytes:
        value = int(next(g for g in match.groups() if g), 16)
        return bytes([value]) if value < 128 else b" "

    view = _UNICODE_ESCAPE_RE.sub(unescape, view)

    def unentity(match: re.Match[bytes]) -> bytes:
        decimal, hexadecimal = match.groups()
        value = (
            int(decimal) if decimal else int(hexadecimal, 16)
        )
        return bytes([value]) if value < 128 else b" "

    view = _HTML_ENTITY_RE.sub(unentity, view)
    view = _NAMED_ENTITY_RE.sub(
        lambda match: _NAMED_ENTITIES.get(
            match.group(1), match.group()
        ),
        view,
    )

    if css:

        def uncss(match: re.Match[bytes]) -> bytes:
            value = int(match.group(1), 16)
            return bytes([value]) if value < 128 else b" "

        view = _CSS_ESCAPE_RE.sub(uncss, view)
    else:

        def unoctal(match: re.Match[bytes]) -> bytes:
            value = int(match.group(1), 8)
            return bytes([value]) if value < 128 else b" "

        view = _OCTAL_ESCAPE_RE.sub(unoctal, view)
    return view if view != window else None


def _escape_decoded_views(window: bytes):
    """Both escape-decoded views of ``window``, deduplicated."""
    seen = set()
    for css in (False, True):
        view = _escape_decoded_view(window, css=css)
        if view is not None and view not in seen:
            seen.add(view)
            yield view


def _separator_hex_candidates(window: bytes):
    """Decoded bytes of every spaced/coloned/dashed hex run."""
    for match in _SEPARATOR_HEX_RE.finditer(window):
        digits = re.sub(rb"[ :\-]", b"", match.group())
        try:
            yield bytes.fromhex(digits.decode("ascii"))
        except ValueError:
            continue


def _decoded_carries_credential(data: bytes, depth: int) -> bool:
    if _private_key_block_search(data):
        return True
    # A base64 value that decodes to a Unicode-folded token (the
    # fullwidth form below) is one decode from raw the same way;
    # the folded view is mostly non-ASCII bytes, so this check
    # runs before the printable gates below.
    if _unicode_folded_carries_credential(data, depth):
        return True
    # A base64 value that decodes to a yEnc body is one
    # decode from raw the same way; the shifted body is
    # mostly non-printable bytes, so this check also runs
    # before the printable gates below.
    if depth < 1 and any(
        _decoded_carries_credential(decoded, depth + 1)
        for decoded in _yenc_candidates(data)
    ):
        return True
    # A base64 value that decodes to a ROT13, ROT47,
    # Atbash or keyboard-shifted token is one substitution
    # from raw the same way, and one that decodes to a
    # reversed token one reversal. A substituted
    # credential is printable text of at least the
    # shortest pattern's length, so binary decodings pay
    # nothing for the check.
    if (
        len(data) >= 20
        and _mostly_printable(data)
        and (
            _rot13_carries_credential(data, depth + 1)
            or _rot47_carries_credential(data, depth + 1)
            or _atbash_carries_credential(data, depth + 1)
            or _keyboard_shifted_carries_credential(
                data, depth + 1
            )
            or _reversed_carries_credential(data, depth + 1)
        )
    ):
        return True
    if len(data) < 192 and not _mostly_printable(data):
        return False
    if depth >= 1 or not _mostly_printable(data):
        return False
    # Double encoding: the decoded text is itself an encoded
    # credential. One extra level; each level is smaller. The
    # escape-decoded view is searched the same way, so a base64
    # value that decodes to a percent-escaped token refuses.
    if any(
        _private_key_block_search(view)
        or _unicode_folded_carries_credential(view, depth)
        or _rot13_carries_credential(view, depth + 1)
        or _rot47_carries_credential(view, depth + 1)
        or _atbash_carries_credential(view, depth + 1)
        or _keyboard_shifted_carries_credential(
            view, depth + 1
        )
        or _reversed_carries_credential(view, 2)
        or any(
            _decoded_carries_credential(decoded, depth + 1)
            for decoded in _encoded_candidates(view)
        )
        for view in _escape_decoded_views(data)
    ):
        return True
    return any(
        _decoded_carries_credential(decoded, depth + 1)
        for decoded in _encoded_candidates(data)
    )


def _encoded_carries_credential(
    window: bytes, depth: int = 0
) -> bool:
    return any(
        _decoded_carries_credential(decoded, depth)
        for decoded in _encoded_candidates(window)
    ) or any(
        _decoded_carries_credential(decoded, depth)
        for decoded in _separator_hex_candidates(window)
    )


_ESCAPE_REGION_BYTES = 4096
_PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e\t\r\n]{32,}")


def _escape_decoded_regions(window: bytes):
    """Escape-decoded slices of ``window`` around each escape.

    Searching the whole decoded view would re-run the full
    pattern set over every file that merely contains a ``%20``
    or an ``=1f`` assignment — most of them. A credential the
    escapes belong to sits around them, so only a generous
    region either side of each escape is decoded and searched
    (merged when escapes are dense, the whole window when they
    cover it). Honest limit, the same shape as the scan
    overlap: a credential whose only escape sits more than
    4 KiB from its far end could escape; a fully or partly
    escaped token carries escapes throughout or at its
    structural characters, well inside that span. A region
    with no printable run of 32 characters is not searched
    either: an escape-encoded credential is itself such a
    run, while the ``%XX`` / ``\\137`` byte coincidences
    inside a binary file (the logo alone produced regions
    covering most of a megabyte) are not a pasted token.
    """
    spans = []
    for pattern in (
        _PERCENT_ESCAPE_RE,
        _QP_ESCAPE_RE,
        _QP_SOFT_BREAK_RE,
        _UNICODE_ESCAPE_RE,
        _HTML_ENTITY_RE,
        _NAMED_ENTITY_RE,
        _OCTAL_ESCAPE_RE,
        _CSS_TRIGGER_RE,
    ):
        spans.extend(
            (match.start(), match.end())
            for match in pattern.finditer(window)
        )
    if not spans:
        return
    spans.sort()
    regions: list[list[int]] = []
    for start, end in spans:
        low = max(0, start - _ESCAPE_REGION_BYTES)
        high = min(len(window), end + _ESCAPE_REGION_BYTES)
        if regions and low <= regions[-1][1]:
            regions[-1][1] = max(regions[-1][1], high)
        else:
            regions.append([low, high])
    for low, high in regions:
        region = window[low:high]
        if not _PRINTABLE_RUN_RE.search(region):
            continue
        view = _escape_decoded_view(region)
        if view is not None:
            yield view
        # The CSS reading of the same backslashes, searched
        # beside the octal one; only where a CSS-shaped escape
        # actually sits, so ordinary regions pay for one view.
        if _CSS_TRIGGER_RE.search(region):
            css_view = _escape_decoded_view(region, css=True)
            if css_view is not None and css_view != view:
                yield css_view


def _escape_carries_credential(
    window: bytes, depth: int = 0
) -> bool:
    """True if an escape-decoded region carries a credential."""
    return any(
        _private_key_block_search(view)
        or _encoded_carries_credential(view, depth)
        # Percent-escaped UTF-8 of a fullwidth token decodes to
        # the folded form, one more mechanical step from raw.
        or _unicode_folded_carries_credential(view, depth)
        # An escaped ROT13/ROT47/Atbash or
        # keyboard-shifted token decodes to the
        # substituted form, an escaped reversed token to
        # the reversed form. The reversed check is
        # pattern-only here: searching every escape region
        # backwards with its own encoded and escape views
        # multiplied the scan cost of large text files
        # several-fold, the same limit the ROT47 view
        # states, and an escaped reversed encoding is a
        # triple obfuscation no claim here makes.
        # These substitution and reversal checks run only
        # on a top-level escape region: inside another
        # substitution's escape view the re-substituted
        # gibberish of a minified bundle matches loose
        # prefixed patterns by chance (the shipped reader
        # itself matched one through ROT13, then an escape
        # decode, then ROT47), and that triple composition
        # is not claimed. The double forms stay covered
        # both ways: an escaped rotation decodes here at
        # the top level, and a rotated escape decodes to
        # the raw token the pattern search above finds.
        or (
            depth == 0
            and (
                _rot13_carries_credential(view, depth + 1)
                or _rot47_carries_credential(view, depth + 1)
                or _atbash_carries_credential(view, depth + 1)
                or _keyboard_shifted_carries_credential(
                    view, depth + 1
                )
                or _reversed_carries_credential(view, 2)
            )
        )
        for view in _escape_decoded_regions(window)
    )


# Unicode compatibility folding: a token pasted from a rich-text
# page or a chat client can arrive in fullwidth characters
# (``ｇｈｐ＿…``), mathematical or circled letters, or with
# invisible format characters (zero-width space, soft hyphen,
# word joiner) inserted at its structural characters. No ASCII
# pattern matches, yet one NFKC normalization — the fold every
# search box and copy-paste cleanup applies — restores the raw
# credential exactly. Regions around the UTF-8 sequences of the
# blocks that fold to ASCII (fullwidth, enclosed, mathematical,
# letterlike, superscript/subscript, ligatures, small forms) and
# around the invisible characters are therefore also searched in
# their folded view: NFKC, format/variation-selector characters
# removed, anything still non-ASCII become a space so it cannot
# join two halves the raw text kept apart. Homoglyphs with no
# compatibility decomposition (small caps, accented letters) do
# not fold and are not claimed. A region that is not text-like
# (control bytes throughout, as in a binary file where the
# trigger sequences occur by chance) is not folded, the same
# honest limit as the escape regions; a credential whose only
# folded character sits more than 4 KiB from its far end could
# likewise escape.
_FOLDED_TRIGGER_RE = re.compile(
    rb"\xef[\xbc\xbd\xac\xb9\xba]"  # fullwidth, ligatures, small forms
    rb"|\xe2[\x84\x85\x91\x92\x93]"  # letterlike, roman, enclosed
    rb"|\xe2\x81[\xa0\xb0-\xbc]"  # word joiner, super/subscripts
    rb"|\xf0\x9d"  # mathematical alphanumerics
    rb"|\xf0\x9f[\x84\x85]"  # enclosed alphanumeric supplement
    rb"|\xe3\x80\x80"  # ideographic space
    rb"|\xe2\x80[\x8b-\x8f]"  # zero-width and bidi format chars
    rb"|\xc2[\xa0\xad\xb2\xb3\xb9]"  # NBSP, soft hyphen, superscripts
    rb"|\xef\xbb\xbf"  # byte-order mark / zero-width no-break space
    rb"|\xef\xb8[\x80-\x8f]"  # variation selectors
    rb"|\xe1\xa0\x8e"  # Mongolian vowel separator
    rb"|\xf3\xa0[\x80\x84]"  # tag characters, variation selectors
)
_FOLDED_REGION_BYTES = 4096
# Bytes a text region is made of: printable ASCII, tab/newline,
# and the bytes of UTF-8 sequences. Anything else is a control
# byte; a region carrying many of them is binary, not a note.
_TEXT_BYTES = bytes(range(32, 127)) + b"\t\r\n" + bytes(
    range(128, 256)
)


def _fold_unicode(data: bytes) -> bytes:
    text = unicodedata.normalize(
        "NFKC", data.decode("utf-8", "replace")
    )
    return bytes(
        ord(char) if ord(char) < 128 else 32
        for char in text
        if unicodedata.category(char) != "Cf"
        and not 0xFE00 <= ord(char) <= 0xFE0F
        and not 0xE0100 <= ord(char) <= 0xE01EF
    )


def _unicode_folded_regions(window: bytes):
    """Folded slices of ``window`` around each folded character."""
    spans = [
        (match.start(), match.end())
        for match in _FOLDED_TRIGGER_RE.finditer(window)
    ]
    if not spans:
        return
    regions: list[list[int]] = []
    for start, end in spans:
        low = max(0, start - _FOLDED_REGION_BYTES)
        high = min(len(window), end + _FOLDED_REGION_BYTES)
        if regions and low <= regions[-1][1]:
            regions[-1][1] = max(regions[-1][1], high)
        else:
            regions.append([low, high])
    for low, high in regions:
        region = window[low:high]
        control = len(region.translate(None, delete=_TEXT_BYTES))
        if control > max(8, len(region) // 50):
            continue
        yield _fold_unicode(region)


def _unicode_folded_carries_credential(
    window: bytes, depth: int = 0
) -> bool:
    """True if a Unicode-folded region carries a credential.

    The folded view's encoded and escape-encoded runs decode in
    turn (a fullwidth base64 value, a folded percent-escape),
    bounded by ``depth`` so nested encodings terminate.
    """
    for view in _unicode_folded_regions(window):
        if _private_key_block_search(view):
            return True
        # A fullwidth ROT13/ROT47/Atbash or
        # keyboard-shifted token folds to the substituted
        # form, a fullwidth reversed token to the reversed
        # form (pattern-only, as in the escape regions).
        if (
            _rot13_carries_credential(view, depth + 1)
            or _rot47_carries_credential(view, depth + 1)
            or _atbash_carries_credential(view, depth + 1)
            or _keyboard_shifted_carries_credential(
                view, depth + 1
            )
            or _reversed_carries_credential(view, 2)
        ):
            return True
        if depth < 2 and _mostly_printable(view) and (
            _encoded_carries_credential(view, depth + 1)
            or _escape_carries_credential(view, depth + 1)
        ):
            return True
    return False


def _rot13_carries_credential(
    window: bytes, depth: int = 0
) -> bool:
    """True if the ROT13 view of ``window`` carries a credential."""
    return _rotated_carries_credential(
        window, depth, _ROT13_TABLE
    )


def _rot47_carries_credential(
    window: bytes, depth: int = 0
) -> bool:
    """True if the ROT47 view of ``window`` carries a credential."""
    return _rotated_carries_credential(
        window, depth, _ROT47_TABLE, escape=False
    )


def _atbash_carries_credential(
    window: bytes, depth: int = 0
) -> bool:
    """True if the Atbash view of ``window`` carries a credential."""
    return _rotated_carries_credential(
        window, depth, _ATBASH_TABLE
    )


def _keyboard_shifted_carries_credential(
    window: bytes, depth: int = 0
) -> bool:
    """True if a keyboard-shifted view of ``window`` carries one.

    Both directions are searched: typed with the hands
    one key right, decoded by the left-neighbor table,
    and one key left, decoded by the right-neighbor
    table (see the keyboard-shifted note above).
    """
    return _rotated_carries_credential(
        window, depth, _KEYBOARD_DECODE_RIGHT_SHIFTED_TABLE
    ) or _rotated_carries_credential(
        window, depth, _KEYBOARD_DECODE_LEFT_SHIFTED_TABLE
    )


def _reversed_carries_credential(
    window: bytes, depth: int = 0
) -> bool:
    """True if the reversed view of ``window`` carries a credential.

    A credential written backwards — the form a forum post,
    a chat log or a backup note uses to slip past secret
    scanners, one ``rev`` from raw — arrives with its
    distinctive prefix at the wrong end and matches no
    pattern, so each window is also searched backwards.
    The reversed view's encoded and escape-encoded runs
    decode in turn (a reversed base64 value, a reversed
    percent-escape), and its substituted views are
    pattern-searched, so a reversed ROT13/ROT47/Atbash
    or keyboard-shifted token refuses too; ``depth``
    bounds the nesting the same way as the substituted
    views, reversal being its own inverse. In a binary
    window only the printable
    runs are pattern-searched, as with the substituted
    views: a reversed credential is itself such a run.
    """
    view = window[::-1]
    if not _mostly_printable(view):
        return any(
            _private_key_block_search(run)
            for run in _ROTATED_RUN_RE.findall(view)
        )
    if _private_key_block_search(view):
        return True
    if depth >= 2:
        return False
    return (
        _encoded_carries_credential(view, depth + 1)
        or _escape_carries_credential(view, depth + 1)
        or _rot13_carries_credential(view, 2)
        or _rot47_carries_credential(view, 2)
        or _atbash_carries_credential(view, 2)
        or _keyboard_shifted_carries_credential(view, 2)
    )


def _rotated_carries_credential(
    window: bytes,
    depth: int,
    table: bytes,
    escape: bool = True,
) -> bool:
    """True if a rotated view of ``window`` carries a credential.

    The substituted view's encoded runs decode in turn (a
    substituted base64 value), and for ROT13, Atbash and
    the keyboard-shifted views its escape-encoded runs
    too (a substituted percent-escape; the ROT47 view
    skips that search — see the ROT47 note above),
    bounded by ``depth``: ROT13, ROT47 and Atbash are
    each their own inverse and a keyboard unshift can be
    applied again to its own view, so without the bound
    the view of the view would be searched forever. Past
    the bound only the pattern search runs, which is the
    substituted token itself.
    """
    view = window.translate(table)
    if not _mostly_printable(view):
        # A substituted credential is itself a printable run, so
        # in a binary window (the logo, a bundle) only those
        # runs are pattern-searched: searching the whole
        # rotated soup cost as much as the raw search for no
        # possible match outside a run. Encoded and escaped
        # rotated forms in binary were already not searched
        # (the mostly-printable gate below).
        return any(
            _private_key_block_search(run)
            for run in _ROTATED_RUN_RE.findall(view)
        )
    if _private_key_block_search(view):
        return True
    if depth >= 2:
        return False
    return _encoded_carries_credential(
        view, depth + 1
    ) or (
        escape
        and _escape_carries_credential(view, depth + 1)
    )


# A printable run at least as long as the shortest
# credential, spaces included (a substituted private-key
# header carries them): where a substituted credential can
# sit inside a binary window.
_ROTATED_RUN_RE = re.compile(rb"[\x20-\x7e\t\r\n]{20,}")
# A run of printable non-slash characters: one path segment's
# worth of text a substituted credential can sit in.
_ROT13_RUN_RE = re.compile(rb"[!-.0-~]{16,}")


def _redact_rot13_credentials(data: bytes) -> bytes:
    """Replace ROT13 runs that rotate to a credential."""
    return _redact_rotated_credentials(
        data, _rot13_carries_credential
    )


def _redact_rot47_credentials(data: bytes) -> bytes:
    """Replace ROT47 runs that rotate to a credential."""
    return _redact_rotated_credentials(
        data, _rot47_carries_credential
    )


def _redact_atbash_credentials(data: bytes) -> bytes:
    """Replace Atbash runs that substitute to a credential."""
    return _redact_rotated_credentials(
        data, _atbash_carries_credential
    )


def _redact_keyboard_shifted_credentials(
    data: bytes,
) -> bytes:
    """Replace keyboard-shifted runs that unshift to one."""
    return _redact_rotated_credentials(
        data, _keyboard_shifted_carries_credential
    )


def _redact_reversed_credentials(data: bytes) -> bytes:
    """Replace reversed runs that reverse to a credential."""
    return _redact_rotated_credentials(
        data, _reversed_carries_credential
    )


def _redact_rotated_credentials(data: bytes, carries) -> bytes:
    """Replace rotated runs that rotate to a credential.

    The ROT13/ROT47/Atbash/keyboard-shifted/reversed
    counterpart of ``_redact_encoded_credentials``: a
    path named with a substituted, keyboard-shifted or
    reversed token must not be re-published in the
    refusal report one step away from raw. Only a run
    whose view actually carries a credential is replaced,
    so an innocent substituted, keyboard-shifted or
    reversed name still prints as itself.
    """

    def replace_run(match: re.Match[bytes]) -> bytes:
        run = match.group()
        if carries(run):
            return b"<redacted-private-key>"
        return run

    return _ROT13_RUN_RE.sub(replace_run, data)


def _redact_utf7_credentials(data: bytes) -> bytes:
    """Replace UTF-7 sequences that decode to a credential.

    The UTF-7 counterpart of ``_redact_yenc_credentials``:
    a path named with a shifted sequence must not be
    re-published in the refusal report one decode away
    from raw. A sequence is replaced when its decoded
    text carries a credential, or when the joined region
    around it does (part of the token left in the direct
    set), so an innocent shifted name still prints as
    itself.
    """
    sequences = list(_utf7_sequences(data))
    if not sequences:
        return data
    joined_carries = any(
        _decoded_carries_credential(decoded, 0)
        for decoded in _utf7_candidates(data)
    )
    if joined_carries:
        # A credential split across a short sequence and
        # an anchor: neither half is re-published.
        sequences = list(_utf7_sequences(data, short=True))
    pieces = []
    position = 0
    for start, end, decoded in sequences:
        if joined_carries or _decoded_carries_credential(
            decoded, 0
        ):
            pieces.append(data[position:start])
            pieces.append(b"<redacted-private-key>")
            position = end
    if not pieces:
        return data
    pieces.append(data[position:])
    return b"".join(pieces)


def _redact_yenc_credentials(data: bytes) -> bytes:
    """Replace yEnc blocks that decode to a credential.

    The yEnc counterpart of ``_redact_uu_xx_credentials``:
    a path named with a yEnc body must not be re-published
    in the refusal report one decode away from raw. Only a
    block whose decoding actually carries a credential is
    replaced, so an innocent yEnc name still prints as
    itself.
    """
    spans = [
        (start, end)
        for start, end, decoded in _yenc_blocks(data)
        if _decoded_carries_credential(decoded, 0)
    ]
    if not spans:
        return data
    spans.sort()
    merged: list[list[int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    pieces = []
    position = 0
    for start, end in merged:
        pieces.append(data[position:start])
        pieces.append(b"<redacted-private-key>")
        position = end
    pieces.append(data[position:])
    return b"".join(pieces)


def _redact_uu_xx_credentials(data: bytes) -> bytes:
    """Replace uu/xx blocks that decode to a credential.

    The uu/xx counterpart of ``_redact_encoded_credentials``:
    a path named with a uuencoded token must not be
    re-published in the refusal report one decode away from
    raw. Only a block whose decoding actually carries a
    credential is replaced, so an innocent uuencoded name
    still prints as itself.
    """
    spans = [
        (start, end)
        for start, end, decoded in _uu_xx_blocks(data)
        if _decoded_carries_credential(decoded, 0)
    ]
    if not spans:
        return data
    spans.sort()
    merged: list[list[int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    pieces = []
    position = 0
    for start, end in merged:
        pieces.append(data[position:start])
        pieces.append(b"<redacted-private-key>")
        position = end
    pieces.append(data[position:])
    return b"".join(pieces)


def _redact_encoded_credentials(data: bytes) -> bytes:
    """Replace encoded runs that decode to a credential.

    Reporting a refused path must not re-publish the key in a
    form one decode away from raw, so a path carrying a
    encoded credential is redacted at the encoded run, the
    same way a raw token in a path is redacted at the match.
    """

    def replace(match: re.Match[bytes]) -> bytes:
        run = match.group()
        decoded = _decode_base64_candidate(run)
        if decoded is not None and _decoded_carries_credential(
            decoded, 0
        ):
            return b"<redacted-private-key>"
        parts = run.split(b"/")
        for index in range(1, len(parts)):
            suffix = b"/".join(parts[index:])
            if len(suffix.rstrip(b"=")) < 24:
                continue
            decoded = _decode_base64_candidate(suffix)
            if decoded is not None and _decoded_carries_credential(
                decoded, 0
            ):
                return (
                    b"/".join(parts[:index])
                    + b"/<redacted-private-key>"
                )
        return run

    def replace_hex(match: re.Match[bytes]) -> bytes:
        text = match.group()
        if len(text) % 2:
            text = text[:-1]
        try:
            decoded = bytes.fromhex(text.decode("ascii"))
        except ValueError:
            return match.group()
        if _decoded_carries_credential(decoded, 0):
            return b"<redacted-private-key>"
        return match.group()

    def replace_base32(hex_alphabet: bool):
        def substitute(match: re.Match[bytes]) -> bytes:
            decoded = _decode_base32_candidate(
                match.group(), hex_alphabet
            )
            if decoded is not None and _decoded_carries_credential(
                decoded, 0
            ):
                return b"<redacted-private-key>"
            return match.group()

        return substitute

    def replace_base85(ascii85: bool):
        def substitute(match: re.Match[bytes]) -> bytes:
            run = match.group()
            for start, decoded in _base85_decodings(run, ascii85):
                if _decoded_carries_credential(decoded, 0):
                    return run[:start] + b"<redacted-private-key>"
            return run

        return substitute

    def replace_base58(match: re.Match[bytes]) -> bytes:
        decoded = _decode_base58_candidate(match.group())
        if decoded is not None and _decoded_carries_credential(
            decoded, 0
        ):
            return b"<redacted-private-key>"
        return match.group()

    def replace_crockford(match: re.Match[bytes]) -> bytes:
        decoded = _decode_crockford_candidate(match.group())
        if decoded is not None and _decoded_carries_credential(
            decoded, 0
        ):
            return b"<redacted-private-key>"
        return match.group()

    def replace_z85(match: re.Match[bytes]) -> bytes:
        run = match.group()
        for start, end, decoded in _z85_decodings(run):
            if _decoded_carries_credential(decoded, 0):
                return (
                    run[:start]
                    + b"<redacted-private-key>"
                    + run[end:]
                )
        return run

    def replace_base45(match: re.Match[bytes]) -> bytes:
        run = match.group()
        for start, end, decoded in _base45_decodings(run):
            if _decoded_carries_credential(decoded, 0):
                return (
                    run[:start]
                    + b"<redacted-private-key>"
                    + run[end:]
                )
        return run

    def replace_binhex(match: re.Match[bytes]) -> bytes:
        if any(
            _decoded_carries_credential(decoded, 0)
            for decoded in _binhex_decodings(match.group())
        ):
            return b"<redacted-private-key>"
        return match.group()

    def replace_byte_array(match: re.Match[bytes]) -> bytes:
        if any(
            _decoded_carries_credential(decoded, 0)
            for decoded in _byte_array_decodings(match.group())
        ):
            return b"<redacted-private-key>"
        return match.group()

    # Base45 and byte-array runs go first: a base45 run is
    # mostly uppercase, digits and spaces, and a bare-hex-pair
    # run is also a candidate in older alphabets once its
    # commas are read as separators, and redacting the run
    # that actually decodes to the credential keeps the
    # report from re-publishing it in the form it was planted
    # in. The Z85/base58/Crockford
    # runs follow for the same reason: each is also a candidate
    # run in an older alphabet (a base58 run is alphanumeric, a
    # Z85 run is mostly ascii85 characters).
    # ROT13/ROT47/Atbash first for the same reason: a
    # substituted token is also a candidate run in the
    # older alphabets, and the report must not re-publish
    # it in the planted form.
    # UTF-7 before the older alphabets for the same
    # reason: a shifted sequence is a ``+`` and a base64
    # run, and the report must not re-publish it in the
    # planted form. Reversed first of all: a reversed
    # token is also a candidate run in every older
    # alphabet, substituted and keyboard-shifted views
    # included. Keyboard-shifted next, before UTF-7: a
    # right-shifted token carries ``+`` where the raw
    # token carries ``_``, so it is also a UTF-7-shaped
    # run, and the report must not re-publish it in the
    # planted form either.
    redacted = _redact_atbash_credentials(
        _redact_rot47_credentials(
            _redact_rot13_credentials(
                _redact_uu_xx_credentials(
                    _redact_yenc_credentials(
                        _redact_utf7_credentials(
                            _redact_keyboard_shifted_credentials(
                                _redact_reversed_credentials(data)
                            )
                        )
                    )
                )
            )
        )
    )
    # BinHex before the older alphabets for the same reason:
    # its run is also a candidate in several of them, and the
    # report must not re-publish it in the planted form.
    redacted = _BINHEX_CANDIDATE_RE.sub(replace_binhex, redacted)
    redacted = _B45_CANDIDATE_RE.sub(replace_base45, redacted)
    redacted = _BYTE_ARRAY_RE.sub(replace_byte_array, redacted)
    redacted = _Z85_CANDIDATE_RE.sub(replace_z85, redacted)
    redacted = _B58_CANDIDATE_RE.sub(replace_base58, redacted)
    for pattern in _CROCKFORD_CANDIDATE_RES:
        redacted = pattern.sub(replace_crockford, redacted)
    redacted = _HEX_CANDIDATE_RE.sub(
        replace_hex, _B64_CANDIDATE_RE.sub(replace, redacted)
    )
    redacted = _B32HEX_CANDIDATE_RE.sub(
        replace_base32(True),
        _B32_CANDIDATE_RE.sub(replace_base32(False), redacted),
    )
    redacted = _A85_CANDIDATE_RE.sub(
        replace_base85(True),
        _B85_CANDIDATE_RE.sub(replace_base85(False), redacted),
    )
    return _redact_escape_credentials(redacted)


_ESCAPE_RUN_RE = re.compile(
    rb"(?:%[0-9a-fA-F]{2}|=[0-9a-fA-F]{2}"
    # A CSS escape, its consumed space terminator included, so
    # a run named ``ghp\5f A1...`` is one run, not two halves
    # neither of which decodes to the credential alone. It is
    # tried before the octal alternative, which would match
    # the ``\5`` and leave the space to break the run; the
    # run is checked in both views either way.
    rb"|\\[0-9a-fA-F]{2,6}(?:\r\n|[ \t\n\f\r])?"
    rb"|\\(?:u\{[0-9a-fA-F]{1,6}\}"
    rb"|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|x[0-9a-fA-F]{2}"
    rb"|[0-7]{1,3})"
    rb"|&#(?:[0-9]{1,7}|[xX][0-9a-fA-F]{1,6});?"
    rb"|&[A-Za-z][A-Za-z0-9]{1,31};"
    rb"|[A-Za-z0-9_-])+"
)


def _redact_escape_credentials(data: bytes) -> bytes:
    """Replace escape-encoded runs that decode to a credential.

    The escape counterpart of ``_redact_encoded_credentials``:
    a path named with a percent-escaped token must not be
    re-published in the refusal report one decode away from
    raw. A run is a maximal stretch of escapes and token
    characters; only a run whose decoding actually carries a
    credential is replaced, so an innocent escaped name (a
    ``%20`` in a file name) still prints as itself.
    """

    def replace_run(match: re.Match[bytes]) -> bytes:
        run = match.group()
        if not any(
            marker in run for marker in (b"%", b"=", b"\\", b"&")
        ):
            return run
        if any(
            _private_key_block_search(view)
            or _encoded_carries_credential(view)
            for view in _escape_decoded_views(run)
        ):
            return b"<redacted-private-key>"
        return run

    def replace_separator_hex(match: re.Match[bytes]) -> bytes:
        digits = re.sub(rb"[ :\-]", b"", match.group())
        try:
            decoded = bytes.fromhex(digits.decode("ascii"))
        except ValueError:
            return match.group()
        if _decoded_carries_credential(decoded, 0):
            return b"<redacted-private-key>"
        return match.group()

    return _redact_unicode_folded_credentials(
        _SEPARATOR_HEX_RE.sub(
            replace_separator_hex,
            _ESCAPE_RUN_RE.sub(replace_run, data),
        )
    )


_FOLDED_RUN_RE = re.compile(
    rb"(?:[\x20-\x2e\x30-\x7e]"  # printable ASCII except the slash
    rb"|[\xc2-\xdf][\x80-\xbf]"
    rb"|[\xe0-\xef][\x80-\xbf]{2}"
    rb"|[\xf0-\xf4][\x80-\xbf]{3}){16,}"
)


def _redact_unicode_folded_credentials(data: bytes) -> bytes:
    """Replace Unicode-folded runs that fold to a credential.

    The folded counterpart of ``_redact_escape_credentials``: a
    path named with a fullwidth token must not be re-published
    in the refusal report one normalization away from raw. A
    run is a maximal stretch of printable and UTF-8 characters
    within one path segment; only a run whose folded view
    actually carries a credential is replaced, so an innocent
    fullwidth name still prints as itself.
    """

    def replace_run(match: re.Match[bytes]) -> bytes:
        run = match.group()
        if run.isascii():
            return run
        if _unicode_folded_carries_credential(run):
            return b"<redacted-private-key>"
        return run

    return _FOLDED_RUN_RE.sub(replace_run, data)


# The content scan reads in chunks and carries an overlap tail
# into the next window. Most patterns match as soon as their
# minimum length is present, so a long token starting well
# before a boundary already matches in the first window; the
# exceptions are the patterns whose structure completes only
# after a long variable segment — a JSON Web Token (the
# signature segment follows a payload that can run to
# kilobytes of claims) and a database URL (the ``@`` follows
# the password). With a 512-byte tail both escaped when that
# segment crossed the boundary: the first window held no
# complete match and the tail had already dropped the start.
# A 128 KiB overlap keeps any credential up to that length
# whole in one window. Honest limit: a single credential
# whose structure completes only more than 128 KiB after it
# starts could still escape if it crosses a boundary in that
# span; no issuer mints one anywhere near that size.
#
# The same window is also searched in its UTF-16/UTF-32 views:
# a credential pasted into a note saved by a Windows editor
# (Notepad's "Unicode", PowerShell 5.1 ``Out-File``) is UTF-16LE
# on disk, every ASCII byte followed by a NUL, so no pattern
# above matches the raw bytes and the token shipped. ASCII text
# in UTF-16/UTF-32 is exactly the stride-2/stride-4
# de-interleavings of the window (both parities / all four
# phases, since the note need not start at offset 0), so those
# views are searched too — but only when the window actually
# carries the NUL padding such text has and the view holds a
# printable run of 32 characters (the credential itself is
# one), so plain source files pay for one search and binaries
# are not de-interleaved into phantom text at pattern-search
# cost over every stride.
_SCAN_CHUNK_BYTES = 1024 * 1024
_SCAN_OVERLAP_BYTES = 128 * 1024
# Verdicts by content hash, for this process only. Cutting a
# release scans the same tree three times in one process —
# building the manifest, preflighting the source against it,
# and verifying the assembled copy — and each substituted
# view added to the scan is paid on every pass. The verdict
# is a pure function of the window bytes, so the second and
# third passes answer from the hash (the same SHA-256 the
# manifest itself trusts) instead of re-searching every
# view. No content is retained, only its hash and verdict;
# the cache is cleared rather than grown without bound.
_WINDOW_VERDICT_CACHE: dict[bytes, bool] = {}
_WINDOW_VERDICT_CACHE_LIMIT = 8192


def _window_carries_credential(window: bytes) -> bool:
    digest = hashlib.sha256(window).digest()
    verdict = _WINDOW_VERDICT_CACHE.get(digest)
    if verdict is None:
        verdict = _window_carries_credential_uncached(window)
        if len(_WINDOW_VERDICT_CACHE) >= _WINDOW_VERDICT_CACHE_LIMIT:
            _WINDOW_VERDICT_CACHE.clear()
        _WINDOW_VERDICT_CACHE[digest] = verdict
    return verdict


def _window_carries_credential_uncached(window: bytes) -> bool:
    if _private_key_block_search(window):
        return True
    if _encoded_carries_credential(window):
        return True
    if _escape_carries_credential(window):
        return True
    if _unicode_folded_carries_credential(window):
        return True
    if _rot13_carries_credential(window):
        return True
    if _rot47_carries_credential(window):
        return True
    if _atbash_carries_credential(window):
        return True
    if _keyboard_shifted_carries_credential(window):
        return True
    if _reversed_carries_credential(window):
        return True
    if window.count(b"\x00") < 16:
        return False
    return any(
        _PRINTABLE_RUN_RE.search(view)
        and (
            _private_key_block_search(view)
            or _rot13_carries_credential(view)
            or _rot47_carries_credential(view)
            or _atbash_carries_credential(view)
            or _keyboard_shifted_carries_credential(view)
            or _reversed_carries_credential(view)
            or (
                _mostly_printable(view)
                and (
                    _encoded_carries_credential(view)
                    or _escape_carries_credential(view)
                )
            )
        )
        for stride in (2, 4)
        for start in range(stride)
        for view in (window[start::stride],)
    )


def _carries_private_key_block(path: Path) -> bool:
    """True if ``path`` contains recognizable private-key/credential material.

    Streamed with an overlap tail (see ``_SCAN_OVERLAP_BYTES``),
    so a credential straddling a chunk boundary is still found
    and a large file is never loaded whole. UTF-16/UTF-32
    encoded text is searched in its de-interleaved views, and
    encoded material in its decoded views,
    escape-encoded material in its escape-decoded view,
    Unicode-folded material in its folded view,
    ROT13/ROT47/Atbash-encoded material in its substituted
    view, keyboard-shifted material in its unshifted
    views, and reversed material in its reversed view
    (see above). Raises ``OSError`` for an unreadable
    file: a file that cannot be read cannot be cleared.
    """
    tail = b""
    with open(path, "rb") as handle:
        while chunk := handle.read(_SCAN_CHUNK_BYTES):
            window = tail + chunk
            if _window_carries_credential(window):
                return True
            tail = window[-_SCAN_OVERLAP_BYTES:]
    return False


def _path_carries_private_key_material(path: str) -> bool:
    """True if the path string itself carries a recognizable key.

    The manifest and the tree listing publish every path, so a
    token named into a file or directory publishes the key even
    when the file's contents are innocent — the mirror image of
    the content scan above, and the same reason the release-key
    scan searches path names too.
    """
    encoded = _path_bytes(path)
    return (
        _private_key_block_search(encoded)
        or _encoded_carries_credential(encoded)
        or _escape_carries_credential(encoded)
        or _unicode_folded_carries_credential(encoded)
        or _rot13_carries_credential(encoded)
        or _rot47_carries_credential(encoded)
        or _atbash_carries_credential(encoded)
        or _keyboard_shifted_carries_credential(encoded)
        or _reversed_carries_credential(encoded)
    )


def _pyproject_version(text: str) -> str:
    """The ``version`` of the ``[project]`` table in pyproject text.

    Section-aware on purpose: a ``version = ...`` under some
    ``[tool.*]`` table earlier in the file is that tool's version,
    not the project's, and taking the first match in the file
    would name (and sign) the release after it.
    """
    in_project = False
    versions: list[str] = []
    malformed = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_project = stripped == "[project]"
            continue
        if not in_project or not re.match(r"version\b", stripped):
            continue
        match = re.fullmatch(
            r"""version\s*=\s*(["'])([^"']+)\1\s*(?:#.*)?""", stripped
        )
        if match is None:
            malformed = True
        else:
            versions.append(match.group(2))
    if malformed or len(versions) != 1:
        raise ValueError(
            "pyproject.toml [project] must declare exactly one "
            'version = "x.y.z" line'
        )
    return versions[0]


def read_version(root: Path) -> str:
    """Project version from ``pyproject.toml``'s ``[project]`` table."""
    text = (Path(root) / "pyproject.toml").read_text(encoding="utf-8")
    version = _pyproject_version(text)
    if not _VERSION_RE.fullmatch(version):
        raise ValueError(f"unsafe version in pyproject.toml: {version!r}")
    return version


# Files that declare the release version (or, for the lockfile, the
# frontend name/version npm generated it from). The manifest version
# comes from pyproject.toml, but the shipped tree states its version
# in all of these places; if they disagree, the signed manifest
# names a release whose own code reports a different version — the
# classic half-finished version bump. The real tree proved the
# point: package-lock.json still carried the npm-init defaults
# (name "frontend", version "1.0.0") while everything else said
# 0.1.0, and nothing noticed.
_VERSION_FILES = (
    "pyproject.toml",
    "cypherstack/__init__.py",
    "frontend/package.json",
    "frontend/package-lock.json",
)

# Version-bearing files are small; a listed one larger than this is
# not a version file this verifier will parse into memory.
_VERSION_FILE_MAX_BYTES = 4 * 1024 * 1024

# The manifest and the public-key anchor arrive with (or beside) the
# release being checked, so they are untrusted input until the
# signature verifies: neither is parsed into memory without a bound.
# A real manifest is tens of kilobytes (one short entry per file);
# 16 MiB still allows on the order of a hundred thousand files. The
# anchor is one key line plus comments; 64 KiB is generous. Without
# the bounds, a hostile multi-gigabyte manifest.json or
# RELEASE_KEY.pub exhausts the verifier's memory before any check
# runs — the tool meant to be run on an untrusted download must not
# be the thing the download can kill.
MANIFEST_MAX_BYTES = 16 * 1024 * 1024
PUBLIC_KEY_FILE_MAX_BYTES = 64 * 1024


def _read_version_file(root: Path, relative: str) -> str:
    path = root / relative
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{relative} is not a regular file")
    if path.stat().st_size > _VERSION_FILE_MAX_BYTES:
        raise ValueError(f"{relative} is too large to be a version file")
    return path.read_text(encoding="utf-8")


def _declared_version_errors(
    root: Path, version: str, only_paths: set[str] | None = None
) -> list[str]:
    """Errors where shipped files declare a version != ``version``.

    Only files in ``only_paths`` are checked when given (verify and
    assembly pass the manifest's listed paths, so a minimal manifest
    that lists none of them is still a checkable hash list; a real
    release lists all four because collection requires them).
    A listed version file that cannot be parsed is an error, never
    a skip: it ships inside the signed tree stating something this
    verifier could not read.
    """
    root = Path(root)
    errors: list[str] = []
    declared: dict[str, str] = {}
    frontend_name: str | None = None
    for relative in _VERSION_FILES:
        if only_paths is not None and relative not in only_paths:
            continue
        try:
            text = _read_version_file(root, relative)
            if relative == "pyproject.toml":
                declared[relative] = _pyproject_version(text)
            elif relative == "cypherstack/__init__.py":
                assignments = [
                    line.strip()
                    for line in text.splitlines()
                    if re.match(r"__version__\b", line.strip())
                ]
                match = (
                    re.fullmatch(
                        r"""__version__\s*=\s*(["'])([^"']+)\1\s*(?:#.*)?""",
                        assignments[0],
                    )
                    if len(assignments) == 1
                    else None
                )
                if match is None:
                    raise ValueError(
                        'must declare exactly one __version__ = "x.y.z"'
                    )
                declared[relative] = match.group(2)
            else:
                data = json.loads(text, object_pairs_hook=_no_duplicate_keys)
                if not isinstance(data, dict):
                    raise ValueError("top level is not a JSON object")
                name = data.get("name")
                declared_version = data.get("version")
                if not isinstance(name, str) or not name:
                    raise ValueError("declares no package name")
                if not isinstance(declared_version, str) or not declared_version:
                    raise ValueError("declares no package version")
                declared[relative] = declared_version
                if relative == "frontend/package.json":
                    frontend_name = name
                else:
                    packages = data.get("packages")
                    root_entry = (
                        packages.get("") if isinstance(packages, dict) else None
                    )
                    if not isinstance(root_entry, dict):
                        raise ValueError('has no packages[""] root entry')
                    root_name = root_entry.get("name")
                    root_version = root_entry.get("version")
                    if root_name != name or root_version != declared_version:
                        errors.append(
                            "frontend/package-lock.json root entry "
                            f"declares {root_name!r} {root_version!r}, "
                            f"but its top level declares {name!r} "
                            f"{declared_version!r} (stale lockfile?)"
                        )
                    if frontend_name is not None and name != frontend_name:
                        errors.append(
                            "frontend/package-lock.json declares package "
                            f"name {name!r}, but frontend/package.json "
                            f"declares {frontend_name!r} (stale lockfile?)"
                        )
        except (ValueError, OSError) as exc:
            errors.append(f"cannot read declared version in {relative}: {exc}")
    for relative, declared_version in sorted(declared.items()):
        if declared_version != version:
            errors.append(
                f"{relative} declares version {declared_version!r}, "
                f"but the release version is {version!r}"
            )
    return errors


def build_manifest(
    root: Path, version: str, source_date_epoch: int
) -> dict:
    """Build the unsigned manifest for the tree at ``root``.

    The manifest is plain data: format, name, version, epoch, and one
    entry per file (relative POSIX path, SHA-256, byte size). Entries
    are sorted by path, so the canonical bytes are deterministic.
    """
    if not isinstance(version, str) or not _VERSION_RE.fullmatch(version):
        raise ValueError(f"unsafe release version: {version!r}")
    if (
        not isinstance(source_date_epoch, int)
        or isinstance(source_date_epoch, bool)
        or source_date_epoch < 0
    ):
        raise ValueError(f"invalid source_date_epoch: {source_date_epoch!r}")
    root = Path(root)
    collected = collect_release_files(root)
    # One version, stated everywhere: refuse to hash (and then sign)
    # a tree whose shipped files disagree about which release they
    # are, instead of blessing a half-finished version bump.
    version_errors = _declared_version_errors(
        root, version, {path.as_posix() for path in collected}
    )
    if version_errors:
        raise ValueError(
            "refusing to assemble a release with incoherent versions: "
            + "; ".join(version_errors)
            + ". Bump every version-bearing file together."
        )
    entries = []
    key_blocks: list[str] = []
    for relative in collected:
        full = root / relative
        try:
            size = full.stat().st_size
            digest = sha256_file(full)
            # Contents, not just names: recognizable
            # private-key/credential material pasted into an innocent file must refuse the
            # cut here, signed or not — the signing-side scan
            # knows only the release key, so another key would
            # otherwise ship inside the signed release.
            if _carries_private_key_block(full) or (
                _path_carries_private_key_material(relative.as_posix())
            ):
                # Redacted: when the path itself is the leak,
                # naming it verbatim would re-publish the key.
                key_blocks.append(_display_path(relative.as_posix()))
        except OSError as exc:
            # An unreadable collected file (mode 000, a race with
            # another process) refuses by name: hashing it used to
            # crash the cut with a traceback instead of the
            # refusal every other bad tree gets.
            raise ValueError(
                "refusing to assemble a release with an unreadable "
                f"file: {_display_path(relative.as_posix())} "
                f"({exc.strerror or exc}). Make it readable or "
                "remove it, then cut the release again."
            ) from exc
        entries.append(
            {
                "bytes": size,
                "path": relative.as_posix(),
                "sha256": digest,
            }
        )
    if key_blocks:
        raise ValueError(
            "refusing to assemble a release containing "
            "recognizable private-key/credential material in: "
            + ", ".join(sorted(key_blocks))
            + ". A private key pasted into a shipped file or "
            "named into its path is "
            "published by the release; remove it, treat that key "
            "as exposed and rotate it, then cut the release again."
        )
    return {
        "files": entries,
        "format": RELEASE_FORMAT,
        "name": RELEASE_NAME,
        "source_date_epoch": int(source_date_epoch),
        "version": version,
    }


def canonical_manifest_bytes(manifest: dict) -> bytes:
    """The exact bytes that get signed: canonical JSON, no signature."""
    unsigned = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(
        unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sign_manifest(manifest: dict, identity: Identity) -> dict:
    """Return a copy of ``manifest`` with an Ed25519 signature added.

    The signature covers the canonical bytes of the manifest without
    the signature field, and the signer's public key is recorded so
    a verifier can check the signature without trusting the file
    that carries it.
    """
    signed = dict(manifest)
    signed["signature"] = {
        "public_key": identity.public_key_hex,
        "value": identity.sign(canonical_manifest_bytes(manifest)).hex(),
    }
    return signed


def private_key_leak_paths(
    root: Path, relative_paths: list[str], private_key_hex: str
) -> list[str]:
    """Listed paths whose name or contents carry the private key.

    Collection refuses secret-looking *names*, symlinks, and hard
    links, and signing refuses a key file inside the repository —
    but none of that sees the key's *contents* copied into an
    innocent file: ``docs/notes.md`` with the 64 hex chars pasted
    as a backup note hashed, signed, assembled, and verified clean,
    shipping the one secret the ceremony exists to protect inside
    the signed release itself. The signing side knows the key, so
    it can look for exactly it — never printed, only the offending
    paths are returned.

    Encodings searched: the raw 32 bytes, hex in any case with
    optional whitespace/colon/dash/comma/dot/underscore separators
    between bytes and an optional ``0x`` per byte (the copy-paste,
    wrapped-line, and C/JS byte-array forms), a byte array of
    the raw bytes or of the hex char codes (decimal, ``0x`` /
    ``0o`` / ``0b`` literals, or bare hex pairs — the
    ``bytes([...])`` / ``Uint8Array`` printout form), base64
    (standard and URL-safe, padded or not, line-wrapped or not), base32 and
    base32hex (padded or not), base85 and ascii85, base58,
    Crockford base32, Z85, uuencode/xxencode (the raw
    bytes or the hex, length-prefixed lines), base45
    (the raw bytes or the hex, line-wrapped or not), and
    BinHex 4.0 (the raw bytes or the hex in the data fork
    of a ``.hqx`` body), yEnc (the raw bytes or the hex in
    a framed or bare Usenet body), ROT13 (the hex, or an
    encoding of it, letter-rotated to slip past scanners),
    ROT47 (the same over the printable range), Atbash (the
    hex, or an encoding of it, in the reversed alphabet),
    UTF-7 (the hex, or an encoding of it, in a shifted
    sequence from an old mail archive), reversed (the hex,
    or an encoding of it, written backwards),
    keyboard-shifted (the hex, or an encoding of it,
    typed with the hands one key right or left on a
    QWERTY keyboard), UTF-16 hex,
    and the escape-decoded view of each window
    (percent-encoding, quoted-printable, ``\\uXXXX`` /
    ``\\u{...}`` / ``\\xXX`` and octal or CSS escapes, numeric
    and named HTML entities — the
    forms the hex takes in a URL, a mail archive, a JSON dump
    or a saved web page), and the Unicode-folded view of each
    window (the hex in fullwidth characters, or with invisible
    format characters inserted — the form it takes pasted from
    a rich-text page). The
    path itself is
    searched too: a file *named* with the key ships it in the
    manifest. Files are streamed with an overlap, so a match
    straddling a chunk boundary is still found and a large file
    is never loaded whole. Honest limit: this finds this key in
    these encodings; it is not a general secret scanner, and an
    unsigned cut (which never sees the key) cannot run it.
    """
    if not re.fullmatch(r"[0-9a-fA-F]{64}", private_key_hex):
        # Never echo the value: a malformed "key" may still be one.
        raise ValueError("private key must be exactly 64 hex chars")
    lowered = private_key_hex.lower()
    raw = bytes.fromhex(lowered)
    pairs = [lowered[i : i + 2].encode() for i in range(0, 64, 2)]
    # Separators a copy-paste actually produces between hex bytes:
    # whitespace/colons/dashes (wrapped lines, fingerprints) and
    # commas/dots/underscores with an optional 0x per byte (the
    # C/JS byte-array literal someone pastes as a backup). The
    # sequence is 32 specific bytes, so the wider net has no
    # realistic false positive.
    hex_pattern = re.compile(
        rb"(?i)"
        + rb"[\s:\-,._]{0,4}".join(rb"(?:0x)?" + pair for pair in pairs)
    )
    # Base64/base32 survive line-wrapping (PEM-style 64-column, or
    # a wrapped paste) — exact-substring matching missed the
    # wrapped form entirely, so allow whitespace between chars.
    wrapped_patterns = [
        re.compile(
            rb"\s{0,4}".join(
                re.escape(bytes([char])) for char in encoded
            )
        )
        for encoded in {
            base64.b64encode(raw),
            base64.b64encode(raw).rstrip(b"="),
            base64.urlsafe_b64encode(raw),
            base64.urlsafe_b64encode(raw).rstrip(b"="),
            base64.b32encode(raw),
            base64.b32encode(raw).rstrip(b"="),
            base64.b32hexencode(raw),
            base64.b32hexencode(raw).rstrip(b"="),
            base64.b85encode(raw),
            base64.a85encode(raw),
            _encode_base58(raw),
            _encode_crockford(raw),
            _encode_crockford(raw).lower(),
            _encode_z85(raw),
            _encode_base45(raw),
        }
    ]
    exact = {
        raw,
        lowered.encode("utf-16-le"),
        lowered.encode("utf-16-be"),
        lowered.upper().encode("utf-16-le"),
        lowered.upper().encode("utf-16-be"),
    }

    # Verdicts by content hash and chain state, for this
    # scan only: the views of a window overlap (an escape
    # region inside a substituted view is searched again
    # from the other side), and the verdict is a pure
    # function of the bytes and the state, so repeats
    # answer from the hash instead of re-searching.
    carries_cache: dict[
        tuple[
            bytes, int, bool, bool, bool, bool, bool, bool
        ],
        bool,
    ] = {}

    def carries(
        data: bytes,
        depth: int = 0,
        rotated13: bool = False,
        rotated47: bool = False,
        atbashed: bool = False,
        reversed_: bool = False,
        shifted_right: bool = False,
        shifted_left: bool = False,
    ) -> bool:
        key = (
            hashlib.sha256(data).digest(),
            depth,
            rotated13,
            rotated47,
            atbashed,
            reversed_,
            shifted_right,
            shifted_left,
        )
        verdict = carries_cache.get(key)
        if verdict is None:
            verdict = carries_uncached(
                data, depth, rotated13, rotated47, atbashed,
                reversed_, shifted_right, shifted_left,
            )
            if len(carries_cache) >= 8192:
                carries_cache.clear()
            carries_cache[key] = verdict
        return verdict

    def carries_uncached(
        data: bytes,
        depth: int = 0,
        rotated13: bool = False,
        rotated47: bool = False,
        atbashed: bool = False,
        reversed_: bool = False,
        shifted_right: bool = False,
        shifted_left: bool = False,
    ) -> bool:
        if (
            hex_pattern.search(data) is not None
            or any(
                pattern.search(data) is not None
                for pattern in wrapped_patterns
            )
            or any(needle in data for needle in exact)
        ):
            return True
        if depth >= 2:
            return False
        # The escape-decoded and Unicode-folded views search in
        # turn, so a percent-escaped fullwidth hex and a
        # fullwidth percent-escape both resolve, and a byte
        # array's, uu/xx block's, base45 run's or BinHex
        # body's decoding is searched the same way (the raw
        # bytes as decimals, the hex as char codes); depth
        # bounds the nesting. The ROT13 and Atbash views
        # search too — the hex letter-substituted, or a
        # substituted encoding of it — but only once per
        # chain each: both are their own inverse, so a
        # second substitution would search the original
        # window again. The reversed view searches the
        # same way, once per chain: the hex written
        # backwards, or a reversed encoding of it. The
        # keyboard-shifted views search the same way, once
        # per chain per direction: the hex typed with the
        # hands one key right or left, or a
        # keyboard-shifted encoding of it. The ROT47 view searches
        # the direct forms only (the hex, or an encoding of
        # the raw bytes, rotated): recursing into the soup
        # that view makes of ordinary text is the same
        # several-fold cost the content scan declines, and
        # an escaped or folded ROT47 hex still resolves
        # from those views' side.
        return (
            any(
                carries(
                    view, depth + 1, rotated13, rotated47,
                    atbashed, reversed_, shifted_right,
                    shifted_left,
                )
                for view in _escape_decoded_regions(data)
            )
            or any(
                carries(
                    view, depth + 1, rotated13, rotated47,
                    atbashed, reversed_, shifted_right,
                    shifted_left,
                )
                for view in _unicode_folded_regions(data)
            )
            or any(
                carries(
                    decoded, depth + 1, rotated13, rotated47,
                    atbashed, reversed_, shifted_right,
                    shifted_left,
                )
                for decoded in _byte_array_candidates(data)
            )
            or any(
                carries(
                    decoded, depth + 1, rotated13, rotated47,
                    atbashed, reversed_, shifted_right,
                    shifted_left,
                )
                for decoded in _uu_xx_candidates(data)
            )
            or any(
                carries(
                    decoded, depth + 1, rotated13, rotated47,
                    atbashed, reversed_, shifted_right,
                    shifted_left,
                )
                for decoded in _base45_candidates(data)
            )
            or any(
                carries(
                    decoded, depth + 1, rotated13, rotated47,
                    atbashed, reversed_, shifted_right,
                    shifted_left,
                )
                for decoded in _binhex_candidates(data)
            )
            or any(
                carries(
                    decoded, depth + 1, rotated13, rotated47,
                    atbashed, reversed_, shifted_right,
                    shifted_left,
                )
                for decoded in _yenc_candidates(data)
            )
            or any(
                carries(
                    decoded, depth + 1, rotated13, rotated47,
                    atbashed, reversed_, shifted_right,
                    shifted_left,
                )
                for decoded in _utf7_candidates(data)
            )
            or (
                not rotated13
                and carries(
                    data.translate(_ROT13_TABLE),
                    depth + 1,
                    True,
                    rotated47,
                    atbashed,
                    reversed_,
                    shifted_right,
                    shifted_left,
                )
            )
            or (
                not rotated47
                and carries(
                    data.translate(_ROT47_TABLE),
                    2,
                    rotated13,
                    True,
                    atbashed,
                    reversed_,
                    shifted_right,
                    shifted_left,
                )
            )
            or (
                not atbashed
                and carries(
                    data.translate(_ATBASH_TABLE),
                    depth + 1,
                    rotated13,
                    rotated47,
                    True,
                    reversed_,
                    shifted_right,
                    shifted_left,
                )
            )
            or (
                not reversed_
                and carries(
                    data[::-1],
                    depth + 1,
                    rotated13,
                    rotated47,
                    atbashed,
                    True,
                    shifted_right,
                    shifted_left,
                )
            )
            or (
                not shifted_right
                and carries(
                    data.translate(
                        _KEYBOARD_DECODE_RIGHT_SHIFTED_TABLE
                    ),
                    depth + 1,
                    rotated13,
                    rotated47,
                    atbashed,
                    reversed_,
                    True,
                    shifted_left,
                )
            )
            or (
                not shifted_left
                and carries(
                    data.translate(
                        _KEYBOARD_DECODE_LEFT_SHIFTED_TABLE
                    ),
                    depth + 1,
                    rotated13,
                    rotated47,
                    atbashed,
                    reversed_,
                    shifted_right,
                    True,
                )
            )
        )

    root = Path(root)
    leaks: list[str] = []
    for relative in relative_paths:
        if carries(_path_bytes(relative)):
            leaks.append(relative)
            continue
        full = root / relative
        if full.is_symlink() or not full.is_file():
            continue
        tail = b""
        try:
            with open(full, "rb") as handle:
                while chunk := handle.read(1024 * 1024):
                    window = tail + chunk
                    if carries(window):
                        leaks.append(relative)
                        break
                    # Longer than any searched encoding, so a match
                    # split across chunks is whole in the next window.
                    tail = window[-512:]
        except OSError as exc:
            # A file that cannot be read cannot be cleared: the
            # scan must refuse by name, never crash mid-ceremony
            # and never sign a tree it could not fully scan.
            raise ValueError(
                f"cannot scan {_display_path(relative)} for the private release "
                f"key ({exc.strerror or exc}); refusing to sign a "
                "tree that could not be fully scanned"
            ) from exc
    return sorted(leaks)


def verify_manifest_signature(manifest: dict) -> bool:
    """True if the manifest carries a valid signature for its contents."""
    signature = manifest.get("signature")
    if not isinstance(signature, dict):
        return False
    try:
        public_key = bytes.fromhex(signature["public_key"])
        value = bytes.fromhex(signature["value"])
        canonical = canonical_manifest_bytes(manifest)
    except (KeyError, TypeError, ValueError):
        # ValueError covers UnicodeEncodeError: a manifest carrying
        # a lone surrogate (hostile JSON, e.g. "\udcff" in a path)
        # cannot be encoded into canonical bytes at all, so no
        # signature over it can be valid — report that, never
        # crash the verifier on the download it exists to check.
        return False
    return Identity.verify(public_key, canonical, value)


_MANIFEST_KEYS = {
    "files",
    "format",
    "name",
    "source_date_epoch",
    "version",
    "signature",
}


def _manifest_header_errors(manifest: dict) -> list[str]:
    """Validate everything in the manifest except the file list.

    The schema is exact: unknown top-level keys, unknown keys
    inside ``signature``, and wrong-typed values (``format: true``
    or ``1.0`` — both equal 1 in Python, neither is the integer 1)
    are errors, not decoration. A signed manifest carrying fields
    this verifier ignores could mean something else to another
    tool reading the same bytes; a release manifest must mean one
    thing. A bad signature is an error here too, so assembly can
    refuse it before wiping anything.
    """
    if not isinstance(manifest, dict):
        return ["manifest is not an object"]
    errors: list[str] = []
    unknown = sorted(set(manifest) - _MANIFEST_KEYS)
    if unknown:
        errors.append(
            # repr: a field name is untrusted text and must not carry
            # terminal escapes or bidi overrides into the report.
            "manifest has unknown field(s): "
            + ", ".join(repr(field) for field in unknown)
        )
    fmt = manifest.get("format")
    if not isinstance(fmt, int) or isinstance(fmt, bool) or fmt != RELEASE_FORMAT:
        errors.append(
            f"unsupported manifest format: {fmt!r} "
            f"(expected {RELEASE_FORMAT})"
        )
    if manifest.get("name") != RELEASE_NAME:
        errors.append(
            f"manifest name is {manifest.get('name')!r} "
            f"(expected {RELEASE_NAME!r})"
        )
    version = manifest.get("version")
    if not isinstance(version, str) or not _VERSION_RE.fullmatch(version):
        errors.append(f"manifest version is invalid: {version!r}")
    epoch = manifest.get("source_date_epoch")
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
        errors.append(f"manifest source_date_epoch is invalid: {epoch!r}")
    if "signature" in manifest:
        signature = manifest["signature"]
        if not isinstance(signature, dict) or set(signature) != {
            "public_key",
            "value",
        }:
            errors.append(
                "manifest signature must be an object with exactly "
                "public_key and value"
            )
        elif not verify_manifest_signature(manifest):
            errors.append("manifest signature is invalid")
    return errors


def _manifest_entry_errors(manifest: dict) -> tuple[list[dict], list[str]]:
    """Validate the manifest's file list; returns (entries, errors).

    The manifest arrives with the release being checked, so it is
    hostile input until its signature verifies: a malformed entry
    must produce a verification error, never a crash, and a path
    must never point outside the release tree (``../``, absolute)
    or at the manifest itself.
    """
    if not isinstance(manifest, dict):
        return [], ["manifest is not an object"]
    files = manifest.get("files")
    if not isinstance(files, list):
        return [], ["manifest 'files' is not a list"]
    if not files:
        # A signed manifest listing nothing would "verify" a tree
        # containing only itself — a blessing with no contents.
        return [], ["manifest lists no files"]
    entries: list[dict] = []
    errors: list[str] = []
    seen: set[str] = set()
    for entry in files:
        if not isinstance(entry, dict):
            errors.append(f"manifest entry is not an object: {entry!r}")
            continue
        path = entry.get("path")
        if set(entry) != {"path", "bytes", "sha256"}:
            # Exact schema, same reason as the header: a field
            # this verifier ignores (an "executable" flag, say)
            # could mean something to another tool. The entry is
            # still validated below so one schema error does not
            # cascade into missing/unexpected-file noise.
            errors.append(
                "manifest entry must have exactly path, bytes and "
                f"sha256: {_display_path(path) if isinstance(path, str) else path!r}"
            )
        size = entry.get("bytes")
        digest = entry.get("sha256")
        if (
            not isinstance(path, str)
            or not path
            or path.startswith("/")
            or "\\" in path
            or any(part in ("", ".", "..") for part in path.split("/"))
        ):
            errors.append(
                "manifest entry has an unsafe path: "
                f"{_display_path(path) if isinstance(path, str) else path!r}"
            )
            continue
        if path == MANIFEST_FILENAME:
            errors.append("manifest lists itself as a release file")
            continue
        if path in seen:
            errors.append(
                f"manifest lists a file twice: {_display_path(path)}"
            )
            continue
        seen.add(path)
        # Portable and collision-free, exactly as collection
        # requires: a manifest cut any other way must not bless a
        # tree extraction would merge or rename (docs/Readme.md
        # over docs/README.md). The entry is still validated and
        # hash-checked below so one refusal does not cascade.
        reason = _portable_path_error(path)
        if reason is not None:
            errors.append(
                f"manifest entry path {reason}: {_display_path(path)!r}"
            )
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            errors.append(
                "manifest entry has an invalid size: "
                f"{_display_path(path)}"
            )
            continue
        if not isinstance(digest, str) or not re.fullmatch(
            r"[0-9a-fA-F]{64}", digest
        ):
            errors.append(
                "manifest entry has an invalid sha256: "
                f"{_display_path(path)}"
            )
            continue
        entries.append(entry)
    errors.extend(_path_collision_errors(sorted(seen)))
    return entries, errors


# Permission bits a verified tree must never carry. The manifest
# attests bytes, not modes, so without this check a tree could
# verify clean while its code is world-writable (any local user
# rewrites the verified bytes afterwards) or setuid/setgid (running
# it carries the owner's privilege, which no signed byte asked
# for). Assembly pins 0644/0755, so nothing a real release
# contains is refused. Group-write and the execute bit stay
# allowed: extraction under a 002 umask produces the first, and
# chmod +x on a script is the second; neither lets a stranger
# mutate the tree nor elevates privilege.
_UNSAFE_MODE_BITS = 0o6002


def _unsafe_mode_error(path: Path, label: str) -> str | None:
    """Error string if ``path`` carries setuid/setgid/world-write."""
    if os.name != "posix":
        return None
    try:
        mode = path.stat().st_mode & 0o7777
    except OSError:
        return None
    if not mode & _UNSAFE_MODE_BITS:
        return None
    return (
        f"unsafe permissions in release tree: {label} is mode "
        f"{mode:04o} (setuid/setgid or world-writable); the "
        f"manifest attests bytes, not modes, so a verified tree "
        f"must not be mutable by strangers or run with its "
        f"owner's privilege"
    )


def _foreign_owner_error(path: Path, label: str) -> str | None:
    """Error string if ``path`` is owned by neither you nor root.

    Modes are not the whole story: a ``0644`` file owned by another
    local user verified clean, and its owner could rewrite the
    verified bytes afterwards — the owner needs no write bit for
    anyone else. The same goes for a directory in the tree, the
    release directory itself, and every ancestor holding it (an
    ancestor's owner can rename the whole tree away and put another
    in its place, whatever the modes say). A tree you extracted
    yourself, or a root-owned system copy, is unaffected; a tree
    someone else owns must be copied or re-extracted as yourself
    before its verification means anything. POSIX only.
    """
    if os.name != "posix":
        return None
    try:
        owner = os.lstat(path).st_uid
    except OSError:
        return None
    if owner in (os.geteuid(), 0):
        return None
    return (
        f"foreign-owned entry in release tree: {label} is owned "
        f"by uid {owner}, not by you or root; its owner can "
        f"rewrite or replace it after verification, so the tree "
        f"checked is not the tree that stays checked. Copy or "
        f"re-extract the release as yourself, then verify again"
    )


def _ancestor_errors(root: Path, noun: str) -> list[str]:
    """Errors for directories holding ``root`` that allow a swap.

    A world-writable ancestor without the sticky bit lets any
    local user rename the verified tree away and replace it, even
    when every byte inside it is ``0644`` and yours; a
    foreign-owned ancestor lets its owner do the same. A sticky
    directory (``/tmp``, mode ``1777``) is the exception: there
    only an entry's owner may rename it. Group-write stays
    allowed, exactly as inside the tree. ``root`` must already be
    resolved, so the ancestors checked are the ones that actually
    hold the tree, not the ones a symlinked path spells. Missing
    ancestors are skipped: assembly creates them pinned ``0755``,
    and a verification root that does not exist fails on its
    missing files anyway.
    """
    if os.name != "posix":
        return []
    errors: list[str] = []
    for parent in root.parents:
        owner_error = _foreign_owner_error(
            parent, _display_path(parent.as_posix())
        )
        if owner_error is not None:
            errors.append(owner_error)
        try:
            mode = parent.stat().st_mode & 0o7777
        except OSError:
            continue
        if mode & 0o002 and not mode & 0o1000:
            errors.append(
                f"{noun} sits in a world-writable directory: "
                f"{_display_path(parent.as_posix())} is mode "
                f"{mode:04o} without the sticky bit, so another "
                f"local user can rename or replace it. Move it "
                f"into a directory only you (or root) can write "
                f"to, then verify again"
            )
    return errors


def verify_release_tree(root: Path, manifest: dict) -> list[str]:
    """Check a release tree against its manifest; returns error strings.

    Checks, in order: manifest format, signature (when present),
    every listed file exists with the recorded size and hash, and no
    unexpected file sits in the tree. An empty list means the tree
    matches the manifest exactly. An unsigned manifest is not an
    error here — callers that require a signature must check
    ``verify_manifest_signature`` themselves — but a *bad* signature
    is.
    """
    # Resolved, so the ownership and ancestor checks below judge
    # the directories that actually hold the tree, not the ones a
    # symlinked or ``..``-carrying path spells.
    root = Path(root).expanduser().resolve()
    errors = _manifest_header_errors(manifest)
    fmt = manifest.get("format") if isinstance(manifest, dict) else None
    if not isinstance(fmt, int) or isinstance(fmt, bool) or fmt != RELEASE_FORMAT:
        # A format this verifier does not speak: report the header
        # problems and stop, rather than guessing at the rest.
        return errors
    # A release ships its own RELEASE_KEY.pub, and that embedded
    # anchor must name the signer: a tree whose embedded anchor
    # names a different key than its manifest would tell the next
    # verifier to trust a key that did not sign these bytes (the
    # signing side already refuses to cut such a release; verify
    # must refuse to bless one cut any other way). A malformed
    # embedded anchor fails too, signed or not. A symlinked one is
    # already refused by the tree walk below, so it is not read.
    embedded_pub = root / "RELEASE_KEY.pub"
    if embedded_pub.exists() and not embedded_pub.is_file() \
            and not embedded_pub.is_symlink():
        # A directory or FIFO carrying the anchor's name is not an
        # absent anchor: the tree appears to carry a trust anchor
        # it does not, and the plain tree walk does not flag an
        # empty directory. Fail by name instead of skipping it.
        errors.append(
            "embedded RELEASE_KEY.pub is not a regular file"
        )
    elif embedded_pub.is_file() and not embedded_pub.is_symlink():
        try:
            embedded_key = read_public_key_file(embedded_pub)
        except (ValueError, OSError) as exc:
            errors.append(f"embedded RELEASE_KEY.pub is malformed: {exc}")
        else:
            signature = manifest.get("signature")
            signer = (
                signature.get("public_key")
                if isinstance(signature, dict)
                else None
            )
            if isinstance(signer, str) and embedded_key != signer.lower():
                errors.append(
                    "embedded RELEASE_KEY.pub names a different key "
                    f"than the manifest signer (embedded "
                    f"{embedded_key}, signed by "
                    f"{_display_signer(signer)})"
                )
    entries, entry_errors = _manifest_entry_errors(manifest)
    errors.extend(entry_errors)
    listed = {entry["path"] for entry in entries}
    # The manifest's version must be the version the shipped files
    # declare: a signed manifest naming 9.9.9 over code reporting
    # 0.1.0 (a half-finished bump, or a lockfile still carrying
    # npm-init defaults) must not verify clean. Only listed files
    # are read, and never through a symlink.
    manifest_version = manifest.get("version")
    if isinstance(manifest_version, str) and _VERSION_RE.fullmatch(
        manifest_version
    ):
        errors.extend(
            _declared_version_errors(root, manifest_version, listed)
        )
    for entry in entries:
        path = entry["path"]
        full = root / path
        if any(_looks_like_secret(part) for part in path.split("/")):
            # Collection refuses secret-looking names, but a tree
            # cut any other way could list one in its manifest —
            # docs/.env or docs/id_rsa with matching hashes
            # verified clean, blessing exactly the publication
            # assembly exists to prevent. Verification holds the
            # same line, directory components included, whether
            # or not the file is present: the manifest naming it
            # is already the leak. Nothing a real release lists
            # is secret-looking, by construction of collection.
            errors.append(
                "secret-looking file in release tree: "
                f"{_display_path(path)}; treat its contents as "
                "exposed and rotate anything it held"
            )
        if _path_carries_private_key_material(path):
            # The manifest itself publishes this path, whatever
            # the file holds or whether it exists: a key named
            # into a path must not verify clean. Reported
            # redacted, so the report does not re-publish it.
            errors.append(
                "private-key/credential material in release tree: "
                f"{_display_path(path)} carries recognizable "
                "private-key/credential material in its path; treat that key "
                "as exposed and rotate it"
            )
        if full.is_symlink() or not full.is_file():
            errors.append(f"missing file: {_display_path(path)}")
            continue
        try:
            size = full.stat().st_size
            # Already refused on size; do not hash it. Hashing a
            # file whose size alone condemns it lets a planted
            # huge file (a sparse terabyte, say) hang the verifier
            # on a tree it has already decided to reject.
            digest = (
                sha256_file(full) if size == entry["bytes"] else None
            )
            key_block = (
                _carries_private_key_block(full)
                if size == entry["bytes"]
                else False
            )
        except OSError as exc:
            # A listed file the verifier cannot read (mode 000 in
            # a hostile tarball, say) is a verification error
            # naming the path, never a traceback: this tool runs
            # on an untrusted download.
            errors.append(
                f"unreadable file: {_display_path(path)} "
                f"({exc.strerror or exc})"
            )
            continue
        if size != entry["bytes"]:
            errors.append(
                f"size mismatch: {_display_path(path)} "
                f"(manifest {entry['bytes']}, disk {size})"
            )
        elif digest != entry["sha256"].lower():
            errors.append(f"hash mismatch: {_display_path(path)}")
        elif key_block:
            # A tree cut any other way must not verify clean while
            # carrying recognizable private-key/credential material: whoever cut
            # it has published that key, and blessing the tree
            # would hide exactly that. Scanned only at the
            # manifest's size, like hashing, so a planted huge
            # file is not read for a tree already rejected.
            errors.append(
                "private-key/credential material in release tree: "
                f"{_display_path(path)} carries recognizable "
                "private-key/credential material; treat that key as exposed and "
                "rotate it"
            )
    # Every file in the tree must be listed, not just files matching
    # the include patterns: an extra file the patterns would never
    # collect (a stray script at the root, a cached .pyc) is exactly
    # what a signed manifest must not silently bless. The manifest
    # itself is the only exemption. Verify a pristine copy, before
    # running anything from it — caches count as extra files.
    # Symlinks fail outright, listed or not: a listed file that is a
    # symlink verifies against its target's bytes today and runs
    # whatever the target holds tomorrow, and a symlinked directory
    # hides every file under it from a plain tree walk. Hard links
    # fail the same way, manifest included: a write through the
    # other name changes the verified file after verification, so
    # the tree checked is not the tree that stays checked. A
    # release assembled by make_release.py contains only regular,
    # singly-linked files, so nothing legitimate is refused.
    # Non-regular entries (FIFOs, sockets, devices) fail the same way.
    # So do unsafe permission bits (see _UNSAFE_MODE_BITS), on the
    # release directory itself as well as everything in it: a
    # world-writable root lets a stranger replace verified files
    # wholesale. And a directory the manifest does not imply — an
    # empty planted directory, say — is an extra entry the signed
    # bytes never named, exactly like an extra file; assembly only
    # ever creates directories that hold listed files.
    root_mode_error = _unsafe_mode_error(root, "the release directory itself")
    if root_mode_error is not None:
        errors.append(root_mode_error)
    # Ownership, for the same reason as modes: a foreign-owned
    # file, directory, or release directory can be rewritten by
    # its owner after the check, and a foreign-owned or
    # world-writable (non-sticky) ancestor lets a stranger rename
    # the whole verified tree away and replace it.
    root_owner_error = _foreign_owner_error(
        root, "the release directory itself"
    )
    if root_owner_error is not None:
        errors.append(root_owner_error)
    errors.extend(_ancestor_errors(root, "the release directory"))
    actual_files: set[str] = set()
    actual_dirs: set[str] = set()

    def _walk_error(exc: OSError) -> None:
        # An unreadable directory hides whatever it holds from
        # the walk; name it instead of letting the extra-file
        # check pass over contents nobody could see.
        where = (
            Path(exc.filename).relative_to(root).as_posix()
            if exc.filename
            else "."
        )
        errors.append(
            "unreadable directory in release tree: "
            f"{_display_path(where)}"
        )

    for dirpath, dirnames, filenames in os.walk(
        root, followlinks=False, onerror=_walk_error
    ):
        for name in dirnames + filenames:
            candidate = Path(dirpath) / name
            relative = candidate.relative_to(root).as_posix()
            if candidate.is_symlink():
                errors.append(
                    "symlink not allowed in release tree: "
                    f"{_display_path(relative)}"
                )
                continue
            mode_error = _unsafe_mode_error(
                candidate, _display_path(relative)
            )
            if mode_error is not None:
                errors.append(mode_error)
            owner_error = _foreign_owner_error(
                candidate, _display_path(relative)
            )
            if owner_error is not None:
                errors.append(owner_error)
            if candidate.is_file():
                if _link_count(candidate) > 1:
                    errors.append(
                        f"hard link not allowed in release tree: "
                        f"{_display_path(relative)} "
                        f"({_link_count(candidate)} links)"
                    )
                if relative != MANIFEST_FILENAME:
                    actual_files.add(relative)
            elif candidate.is_dir():
                actual_dirs.add(relative)
            else:
                errors.append(
                    "non-regular file not allowed in release tree: "
                    f"{_display_path(relative)}"
                )
    for path in sorted(actual_files - listed):
        errors.append(
            f"unexpected file not in manifest: {_display_path(path)}"
        )
    expected_dirs = {
        "/".join(path.split("/")[:i])
        for path in listed
        for i in range(1, len(path.split("/")))
    }
    for path in sorted(actual_dirs - expected_dirs):
        errors.append(
            "unexpected directory not in manifest: "
            f"{_display_path(path)}"
        )
    return errors


def read_public_key_file(path: Path) -> str:
    """Read a ``RELEASE_KEY.pub`` file: exactly one key line, hex.

    Blank lines and ``#`` comment lines are allowed; the one
    remaining line must be the key. A second non-comment line —
    another key, or garbage — is refused rather than silently
    ignored: the file is the trust anchor for every release, so it
    must mean one thing to a human reader and to this parser alike.
    A symlink (or any non-regular file) is refused too: the anchor
    must be the file the verifier named, not whatever a link in a
    copied tree points at today. A hard link is refused for the
    same reason: another name for the same file can rewrite the
    anchor after it was read, and so is a file owned by another
    local user, who could have planted it naming their key. A
    world-writable anchor is refused too, and so is one sitting
    under a foreign-owned ancestor or in a world-writable
    non-sticky directory: the tree checks refuse exactly those
    shapes because a stranger can rewrite or swap what was
    verified, and the anchor — the trust root the whole check
    stands on — was the one input exempt from them, so a
    ``0666 RELEASE_KEY.pub`` (or a ``0644`` one in a ``0777``
    directory) naming a stranger's key verified clean. Group-write
    stays allowed, exactly as inside the tree.
    """
    if Path(path).is_symlink() or not Path(path).is_file():
        raise ValueError(
            f"public key file must be a regular file, not a symlink "
            f"or special file: {path}"
        )
    if _link_count(Path(path)) > 1:
        raise ValueError(
            f"public key file must not be a hard link "
            f"({_link_count(Path(path))} links): {path}. Replace it "
            f"with a regular copy."
        )
    owner_error = _foreign_owner_error(Path(path), str(path))
    if owner_error is not None:
        # The anchor is the trust root for the whole check: one
        # another local user owns is one they could have planted,
        # naming their key instead of the maintainer's.
        raise ValueError(
            f"public key file is not yours to trust: {owner_error}"
        )
    if os.name == "posix":
        mode = Path(path).stat().st_mode & 0o7777
        if mode & 0o002:
            raise ValueError(
                f"public key file is world-writable: {path} is "
                f"mode {mode:04o}, so any local user could have "
                f"rewritten it to name their key instead of the "
                f"maintainer's. Run: chmod o-w {path}, and check "
                f"the key it names against the announced "
                f"fingerprint before trusting it."
            )
        # The directories holding the anchor count too: their
        # owner, or anyone who can write to a non-sticky one, can
        # swap the whole file for one naming another key.
        ancestor_errors = _ancestor_errors(
            Path(path).expanduser().resolve(), "the public key file"
        )
        if ancestor_errors:
            raise ValueError(
                "public key file is not yours to trust: "
                + "; ".join(ancestor_errors)
            )
    if Path(path).stat().st_size > PUBLIC_KEY_FILE_MAX_BYTES:
        raise ValueError(
            f"public key file is too large to be a key file: {path} "
            f"(over {PUBLIC_KEY_FILE_MAX_BYTES} bytes; the anchor is "
            f"one 64-hex key line plus comments)"
        )
    keys = [
        stripped
        for line in Path(path).read_text(encoding="utf-8").splitlines()
        if (stripped := line.strip()) and not stripped.startswith("#")
    ]
    if not keys:
        raise ValueError(f"no public key found in {path}")
    if len(keys) > 1:
        raise ValueError(
            f"{path} must contain exactly one public key line; "
            f"found {len(keys)} non-comment lines"
        )
    # Exactly 64 hex chars, nothing else: bytes.fromhex would
    # silently accept embedded spaces, and the spaced string
    # would then never match a manifest signer, failing with
    # a misleading "different key". Normalize case so the
    # return value always compares equal to a signer hex.
    if not re.fullmatch(r"[0-9a-fA-F]{64}", keys[0]):
        raise ValueError(
            "public key must be exactly 64 hex chars (32 bytes)"
        )
    return keys[0].lower()


def check_release_dest(source_root: Path, dest_root: Path) -> None:
    """Refuse a release destination that assembly would wipe unsafely.

    Assembly deletes the destination tree first, so the destination
    must never be the source tree, an ancestor of it, or a directory
    the release is collected from (or inside one): ``--out .`` or
    ``--out docs`` would otherwise delete the repository or its docs
    before copying anything. The default ``release/<version>/``
    inside the source tree, and any directory outside it, are fine.
    Raises ``ValueError`` with the reason.
    """
    source = Path(source_root).resolve()
    dest = Path(dest_root).expanduser()
    dest = (dest if dest.is_absolute() else Path.cwd() / dest).resolve()
    if dest == source or dest in source.parents:
        raise ValueError(
            f"refusing to assemble a release into {dest}: it is the "
            f"source tree or contains it, and assembly wipes the "
            f"destination first"
        )
    for name in INCLUDE_DIRS + INCLUDE_FILES:
        collected = (source / name).resolve()
        # Inside a collected directory, equal to one, or an ancestor
        # of a collected path (e.g. frontend/, which contains
        # frontend/dist and frontend/src).
        if dest == collected or collected in dest.parents or dest in collected.parents:
            raise ValueError(
                f"refusing to assemble a release into {dest}: it "
                f"overlaps {name}, which the release is collected "
                f"from, and assembly wipes the destination first"
            )


def check_release_dest_wipe_safe(dest_root: Path) -> None:
    """Refuse to wipe a destination that is not a previous release.

    Assembly deletes the destination tree first. The overlap check
    protects the source tree, but a mistyped ``--out`` pointing at
    any other non-empty directory (another project, a documents
    folder) would delete it just as thoroughly. An existing
    destination may be wiped only when it is empty or is exactly a
    previous CypherStack release: its ``manifest.json`` names this
    project and format *and* the tree verifies against that
    manifest — every listed file present with its recorded hash,
    nothing extra. A manifest merely naming the project is not
    enough: one planted (or left over) in a folder of unrelated
    files would otherwise bless wiping files the manifest never
    listed, and a listed file edited since the release would be
    destroyed with its edits. Anything else is refused with its
    contents untouched; the maintainer moves or deletes it
    themselves if the wipe is really intended.

    The directories holding the destination are checked too, for
    a destination that does not exist yet or is empty (a previous
    release is judged by ``verify_release_tree``, ancestors
    included): assembling into a world-writable non-sticky or
    foreign-owned directory would produce a tree a stranger can
    rename away and replace, and the post-assembly verification
    would only discover that after the wipe. Refuse before
    anything is built or deleted instead.
    """
    dest = Path(dest_root)
    if dest.is_symlink():
        raise ValueError(
            f"refusing to assemble a release into a symlinked "
            f"destination: {dest}"
        )
    if not dest.exists():
        ancestor_errors = _ancestor_errors(
            dest.expanduser().resolve(), "the release destination"
        )
        if ancestor_errors:
            raise ValueError(
                "refusing to assemble a release there: "
                + "; ".join(ancestor_errors)
            )
        return
    if not dest.is_dir():
        raise ValueError(
            f"refusing to assemble a release over a non-directory: {dest}"
        )
    try:
        empty = not any(dest.iterdir())
    except OSError as exc:
        # An unreadable destination cannot be shown empty or a
        # previous release, so it cannot be wiped: refuse by
        # name instead of crashing the cut.
        raise ValueError(
            f"refusing to wipe {dest}: cannot list it "
            f"({exc.strerror or exc}), so it cannot be shown to "
            f"be empty or a previous CypherStack release"
        ) from exc
    if empty:
        ancestor_errors = _ancestor_errors(
            dest.expanduser().resolve(), "the release destination"
        )
        if ancestor_errors:
            raise ValueError(
                "refusing to assemble a release there: "
                + "; ".join(ancestor_errors)
            )
        return
    manifest_path = dest / MANIFEST_FILENAME
    problems: list[str] = []
    if manifest_path.is_file() and not manifest_path.is_symlink():
        try:
            previous = load_manifest(manifest_path)
        except (ValueError, OSError) as exc:
            problems.append(f"unreadable {MANIFEST_FILENAME}: {exc}")
        else:
            if (
                previous.get("name") == RELEASE_NAME
                and previous.get("format") == RELEASE_FORMAT
            ):
                problems = verify_release_tree(dest, previous)
                if not problems:
                    return
            else:
                problems.append(
                    f"{MANIFEST_FILENAME} does not name {RELEASE_NAME!r} "
                    f"format {RELEASE_FORMAT}"
                )
    else:
        problems.append(f"no regular {MANIFEST_FILENAME}")
    shown = "; ".join(problems[:3])
    if len(problems) > 3:
        shown += f"; and {len(problems) - 3} more problem(s)"
    raise ValueError(
        f"refusing to wipe {dest}: it is not empty and does not "
        f"verify as a previous CypherStack release ({shown}). "
        f"Choose an empty or new destination, or move its contents "
        f"away yourself."
    )


def assemble_release_tree(
    source_root: Path, dest_root: Path, manifest: dict
) -> None:
    """Copy every manifest file from ``source_root`` into ``dest_root``.

    The destination is wiped first, so a stale file from an older
    release can never survive into a new one. ``check_release_dest``
    refuses destinations that wipe would destroy the source.
    """
    source_root = Path(source_root)
    dest_root = Path(dest_root)
    check_release_dest(source_root, dest_root)
    # Validate the manifest before wiping anything: an entry path
    # like "../outside" must never be copied to, and a malformed
    # manifest must not destroy a previous release directory. The
    # whole header is checked, not just the entries — a wrong
    # format/name/version/epoch, an unknown field, or a bad
    # signature used to be discovered only by the post-copy
    # verification, after the previous release had been wiped and
    # the assembled tree removed, leaving nothing.
    entries, entry_errors = _manifest_entry_errors(manifest)
    manifest_errors = _manifest_header_errors(manifest) + entry_errors
    if manifest_errors:
        raise ValueError(
            "refusing to assemble from a malformed manifest: "
            + "; ".join(manifest_errors)
        )
    # Preflight the source against the manifest, still before
    # wiping: a source file changed or deleted since the manifest
    # was hashed and signed must refuse with the previous release
    # untouched, not wipe it and then fail (or traceback) mid-copy.
    # The post-copy verification below stays as the guard against
    # a source that changes *during* assembly.
    problems: list[str] = []
    for entry in entries:
        path = entry["path"]
        full = source_root / path
        if _path_carries_private_key_material(path):
            # Preflight, redacted: assembling would publish the
            # key in the destination tree and its manifest even
            # with innocent contents.
            problems.append(
                "private-key/credential material in source path: "
                f"{_display_path(path)}"
            )
        if full.is_symlink() or not full.is_file():
            problems.append(f"missing source file: {_display_path(path)}")
            continue
        if _link_count(full) > 1:
            problems.append(
                f"source file is a hard link: {_display_path(path)} "
                f"({_link_count(full)} links)"
            )
            continue
        try:
            size = full.stat().st_size
            # As in verification: a size mismatch already refuses,
            # so a huge changed source file is not hashed either.
            digest = (
                sha256_file(full) if size == entry["bytes"] else None
            )
            key_block = (
                _carries_private_key_block(full)
                if size == entry["bytes"]
                else False
            )
        except OSError as exc:
            problems.append(
                f"unreadable source file: {_display_path(path)} "
                f"({exc.strerror or exc})"
            )
            continue
        if size != entry["bytes"]:
            problems.append(
                f"size mismatch: {_display_path(path)} "
                f"(manifest {entry['bytes']}, disk {size})"
            )
        elif digest != entry["sha256"].lower():
            problems.append(f"hash mismatch: {_display_path(path)}")
        elif key_block:
            # Preflight, like the rest: a hand-built manifest over
            # a tree carrying recognizable private-key/credential material refuses
            # here, with the previous release untouched, instead
            # of after the wipe.
            problems.append(
                "private-key/credential material in source file: "
                f"{_display_path(path)}"
            )
    if any(entry["path"] == "RELEASE_KEY.pub" for entry in entries):
        embedded = source_root / "RELEASE_KEY.pub"
        if embedded.is_file() and not embedded.is_symlink() \
                and _link_count(embedded) == 1:
            try:
                embedded_key = read_public_key_file(embedded)
            except (ValueError, OSError) as exc:
                problems.append(
                    f"embedded RELEASE_KEY.pub is malformed: {exc}"
                )
            else:
                signature = manifest.get("signature")
                signer = (
                    signature.get("public_key")
                    if isinstance(signature, dict)
                    else None
                )
                if isinstance(signer, str) and embedded_key != signer.lower():
                    problems.append(
                        "embedded RELEASE_KEY.pub names a different "
                        "key than the manifest signer"
                    )
    # Version coherence is preflight too: a hand-built manifest
    # naming a version the shipped files do not declare must refuse
    # here, not after the previous release has been wiped and the
    # post-copy verification removes the new tree.
    manifest_version = manifest.get("version")
    if isinstance(manifest_version, str):
        problems.extend(
            _declared_version_errors(
                source_root,
                manifest_version,
                {entry["path"] for entry in entries},
            )
        )
    if problems:
        raise ValueError(
            "refusing to assemble: source does not match its "
            "manifest (" + "; ".join(problems) + "); nothing was wiped"
        )
    check_release_dest_wipe_safe(dest_root)
    try:
        if dest_root.exists():
            shutil.rmtree(dest_root)
        # Pin modes instead of inheriting the umask: under umask 0 the
        # copies would be world-writable — a signed release any local
        # user could rewrite — and under any umask two maintainers
        # would assemble trees differing in everything but bytes.
        # 0644 files in 0755 directories, whatever the shell said.
        # The missing parents assembly creates are pinned too:
        # ``mkdir(parents=True)`` would leave them at the umask's
        # mercy, and a world-writable parent lets a stranger rename
        # the finished tree away and replace it.
        missing_parents: list[Path] = []
        cursor = dest_root.parent
        while not cursor.exists():
            missing_parents.append(cursor)
            if cursor.parent == cursor:
                break
            cursor = cursor.parent
        for parent in reversed(missing_parents):
            parent.mkdir(mode=0o755)
            if os.name == "posix":
                os.chmod(parent, 0o755)
        dest_root.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(dest_root, 0o755)
        for entry in manifest["files"]:
            relative = Path(entry["path"])
            target = dest_root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                parent = target.parent
                while parent != dest_root:
                    os.chmod(parent, 0o755)
                    parent = parent.parent
            shutil.copyfile(source_root / relative, target)
            if os.name == "posix":
                os.chmod(target, 0o644)
        (dest_root / MANIFEST_FILENAME).write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        if os.name == "posix":
            os.chmod(dest_root / MANIFEST_FILENAME, 0o644)
    except OSError as exc:
        # A copy that fails midway (source turned unreadable
        # after preflight, disk full, destination unwritable)
        # must not leave a partial tree behind for someone to
        # publish by mistake, nor crash with a traceback after
        # the previous release was wiped: remove the partial
        # tree and refuse by name, like a mismatch below.
        shutil.rmtree(dest_root, ignore_errors=True)
        raise ValueError(
            f"assembling the release failed ({exc}); the "
            "partial tree was removed"
        ) from exc
    # The manifest was hashed (and possibly signed) before copying,
    # so a source file that changed in between — or a copy that went
    # wrong — would leave a signed manifest that does not describe
    # the assembled bytes, while the tool reported success. Verify
    # the assembled tree against the manifest as written to disk,
    # and remove the tree rather than leave a bad release behind
    # for someone to publish by mistake.
    try:
        errors = verify_release_tree(
            dest_root, load_manifest(dest_root / MANIFEST_FILENAME)
        )
    except OSError as exc:
        shutil.rmtree(dest_root, ignore_errors=True)
        raise ValueError(
            f"assembled release could not be re-read for "
            f"verification ({exc}); the tree was removed"
        ) from exc
    if errors:
        shutil.rmtree(dest_root, ignore_errors=True)
        raise ValueError(
            "assembled release does not match its manifest "
            "(source changed during assembly?): " + "; ".join(errors)
        )


def _no_duplicate_keys(pairs: list) -> dict:
    """``object_pairs_hook`` rejecting duplicate JSON object keys.

    Plain ``json.loads`` silently keeps the last value, so a
    manifest carrying two ``files`` (or two ``signature``) keys
    would verify against one of them while a human or another tool
    reading the same bytes might see the other. A release manifest
    must mean one thing.
    """
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key in manifest JSON: {key!r}")
        obj[key] = value
    return obj


def load_manifest(path: Path) -> dict:
    """Load and minimally validate a ``manifest.json`` file."""
    if (
        Path(path).is_file()
        and Path(path).stat().st_size > MANIFEST_MAX_BYTES
    ):
        raise ValueError(
            f"manifest is too large to be a release manifest: {path} "
            f"(over {MANIFEST_MAX_BYTES} bytes)"
        )
    try:
        manifest = json.loads(
            Path(path).read_text(encoding="utf-8"),
            object_pairs_hook=_no_duplicate_keys,
        )
    except RecursionError as exc:
        raise ValueError(f"manifest JSON nested too deeply: {path}") from exc
    if not isinstance(manifest, dict) or "files" not in manifest:
        raise ValueError(f"not a release manifest: {path}")
    return manifest


def environment_epoch(default: int) -> int:
    """``SOURCE_DATE_EPOCH`` from the environment, or ``default``.

    A malformed or negative value raises instead of silently falling
    back to ``default``: the epoch is the reproducibility input, so
    quietly substituting "now" would produce a release that claims
    one build input while the maintainer asked for another.
    """
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if raw is None:
        return int(default)
    try:
        epoch = int(raw)
    except ValueError:
        raise ValueError(
            f"SOURCE_DATE_EPOCH is not an integer: {raw!r}"
        ) from None
    if epoch < 0:
        raise ValueError(f"SOURCE_DATE_EPOCH is negative: {raw!r}")
    return epoch
