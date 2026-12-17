# CypherStack on Windows: installer, package and single file

The Windows build follows the pattern proven by the sister apps
LIV and VOX: a Portuguese step-by-step installer, per-user (no
administrator), desktop and Start Menu shortcuts with the
program's own icon, its own application window (never a black
terminal, never a common browser tab), and an uninstaller that
preserves the person's data. The one difference that matters:
CypherStack is not standard-library only. Ed25519 and SecretBox
are native (PyNaCl), and native code cannot be imported from
inside a zip archive — so the native libraries travel unpacked
beside the app, and nothing is installed by pip on the person's
machine.

## The one command

```sh
python scripts/build_windows_installer.py            # source=. out=dist
python scripts/build_windows_installer.py . dist --web-dist frontend/dist
```

Produces `dist/CypherStack-Setup-<version>.exe`, the same app as
`dist/cypherstack.pyz`, a `.sha256` beside each, and prints
version, bytes and SHA-256 for both. The version is read from
`pyproject.toml` (`[project] version`, numeric `x.y.z`) and is
written down nowhere in the packaging code: a release bump is one
edit. (Bump `cypherstack/__init__.py`'s `__version__` in the same
commit — the packaged `--version` reads the pyproject value
stamped at build time, but the running app may show its own.)

Requirements on the build machine: Python 3.10+, NSIS 3.x
(`makensis`), and either a ready `frontend/dist` or npm (the
builder runs `npm ci` + `npm run build` only when no dist exists;
`--no-frontend-build` refuses instead). First build downloads the
pinned third-party bytes into `~/.cache/cypherstack`
(`CYPHERSTACK_PACKAGE_CACHE` moves it,
`CYPHERSTACK_PYTHON_EMBED_ZIP` names a local interpreter zip);
every byte is verified against its pinned SHA-256 and refused on
any mismatch.

Also available: `scripts/build_windows_package.py build|verify`
(the same payload as a deterministic `.zip` folder) and
`scripts/build_zipapp.py` (the `.pyz` alone).

## What ships inside

| Piece | What it is |
| --- | --- |
| `cypherstack.pyz` | The app: the `cypherstack` package plus the built reader as `cypherstack/web/` |
| `web/` | The same built reader as real files; the launcher names it via `CYPHERSTACK_WEB_DIR` |
| `vendor/` | PyNaCl, cffi, pycparser wheels unpacked (native code as real files, licenses included) |
| `python/` | Official embeddable CPython, Windows amd64, `._pth` naming the .pyz and vendor |
| `cypherstack_launcher.pyw` | Windowless shortcut target |
| `CypherStack.cmd` | Diagnostic console path, same launcher with visible output |
| `manifest.json` | Version, app SHA-256, and every third-party pin (version, URL, SHA-256) |

Pins at this writing: CPython 3.12.10 embeddable amd64, PyNaCl
1.6.2 (`cp38-abi3`), cffi 2.1.1 (`cp312` — it must match the
bundled interpreter; bump them together), pycparser 3.12. The
exact hashes live in `cypherstack/winpackage.py`, not here, so
this page cannot drift from the code.

The reader travels twice on purpose: inside the .pyz (the
desktop's package lookup, and the .pyz entry point extracts it to
a real folder when running from the zip) and as `web/` beside it,
because a static file server should never have to walk a zip
member on a person's machine.

## How it runs on the person's machine

- Program: `%LOCALAPPDATA%\Programs\CypherStack`. Data —
  identity, texts, follows: `%LOCALAPPDATA%\CypherStack`
  (`CYPHERSTACK_DATA` overrides). Updating or uninstalling the
  program never touches the data, and the uninstaller's first
  page says so in Portuguese.
- The shortcut runs the bundled `pythonw.exe` (no console) on the
  launcher, which starts `python -m cypherstack.desktop --data …
  --host 127.0.0.1 --ready-file …` — no `--port`: the desktop owns
  the **stable per-folder origin** (`app-origin.json`, chosen once,
  reused forever, refused in plain Portuguese rather than moved
  when another program holds it), because identity, draft and
  caches live in browser storage scoped to that origin. The
  launcher waits for the
  ready-file and for real HTTP, then opens the app's own window
  (Edge `--app`, dedicated profile in `cypherstack-janela` inside
  the data folder). **That profile is identity, not cache**: the
  private key, drafts and follows live in its local storage,
  scoped to the stable origin. Deleting it deletes the person;
  backups of the data folder must include it, and the key backup
  the reader offers is the other copy. Without Edge it falls back
  to the default browser and logs that fallback — the browser is
  the exception, never the product.
- One instance per data folder: a second click finds the running
  app and just opens its window, but only when the address proves
  itself this folder's own (stable port + instance id, state file
  or not) — a foreign program, or another folder's app, is never
  adopted, and `--stop` kills nothing on weaker proof.
- The program folder may never overlap the data folder: the
  installer refuses `%LOCALAPPDATA%\CypherStack`, anything inside
  it, and anything containing it (silent installs included), and
  the uninstaller, meeting an old overlapped install, removes
  only the program's known files one by one — never the folder.
- Tor in the installed app: set `CYPHERSTACK_TOR_PROXY`
  (`127.0.0.1:9050`) and the launcher passes `--tor-proxy` to the
  desktop, so `.onion` peers can be added and are reached only
  through that SOCKS5 port. Tor itself stays outside the app; the
  person runs it. Without the variable, `.onion` peers are refused
  at the door and clearnet peers see the person's IP.
- Closing the window stops the local app and cleans the state
  file. Honest exception: if the window was handed to an
  already-running profile process (the spawned process exits
  almost immediately), the app keeps serving that window instead
  of killing the server under it; the next click reuses it,
  `--stop` ends it, and the installer/uninstaller close it before
  touching files. In the browser fallback the app likewise stays
  up until stopped.
- Every failure is a Portuguese message box in simple words plus
  `cypherstack-erro.log` in the data folder — never a traceback
  in the person's face, never silence.
- Installing over a running copy closes it first (only processes
  whose executable is inside the install folder — never another
  Python of the person's), the fix for the real locked-file
  failure the sister apps hit.

## Honest limits

- **Unsigned**, by maintainer decision. SmartScreen may warn that
  it prevented an unrecognized app from starting; the download
  page must show the SHA-256 and a clear Portuguese explanation.
  Only continue with a copy from a trusted source, checked
  against the published hash.
- Windows 64-bit (amd64) only. No auto-update: a new version is a
  new download, and data survives the swap.
- The standalone `.pyz` needs Python 3.10+ **and** PyNaCl for that
  interpreter (`pip install pynacl`); `--version` needs neither,
  and the missing-dependency error says so in Portuguese. The
  installer is the no-prerequisites path.
- Deterministic for the same inputs (sorted entries, zip-epoch
  timestamps, fixed modes, allowlist, symlinks refused). The npm
  frontend build is the one input whose bytes this builder does
  not control; pass a ready dist to pin it. The NSIS `.exe`
  container itself is not claimed byte-reproducible across NSIS
  versions.
- The window's title and taskbar icon come from the reader page
  (its `<title>` and favicon); the shortcuts and installer carry
  `packaging/windows/cypherstack.ico`, generated from
  `assets/logo.png` by `packaging/windows/make_icon.py` (full
  scorpion emblem large, tighter neon-plate crop small, so 16 px
  still reads).

## Verification record

2026-12-17, packaging front, **with a temporary stub desktop**
(same fixed contract, real PyNaCl import and signature, real
built reader; the stub was never committed): installer, zip and
.pyz built for real; `.pyz --version` with no PyNaCl present, the
Portuguese missing-PyNaCl error, and a full Linux run serving the
reader; under Wine, silent install to the per-user folder,
desktop/Start Menu shortcuts pointing at `pythonw.exe` + launcher
+ icon, the installed program started through the launcher
(ephemeral loopback port, ready/state files, reader served from
`web\`, native PyNaCl signature), a second click reusing the
running app, uninstall removing program and shortcuts while
preserving the data folder. Wine has no Edge, so the browser
fallback is what Wine exercised; `pythonw.exe` itself hit a Wine
handle quirk (`WinError 6`) and the run used the same code under
`python.exe`. The own-window Edge path, the real desktop, and a
real Windows 11 machine remain to be verified at integration and
by the maintainer's retest — that retest is the final proof, as
with LIV and VOX.

2026-12-17, integration, **with the real desktop and reader**
(no stub): frontend built fresh, installer and .pyz built at
0.2.0, the integrated app walked in headless Chromium (guided
opening, identity, write/publish, read, local search, network off
by default, on with a real second process, a post synced both
ways through the panel, close and reopen on the same stable
origin with identity and draft intact), the three-process proof
rerun green, and under Wine the real installer installed silently
to the per-user folder with its desktop shortcut, the launcher
started the real app (ready file, HTTP 200, network off, stable
origin persisted), a reopening reused exactly the same port, and
the uninstaller removed the program while preserving the data
folder. Wine limits, plainly: no Edge (the logged browser
fallback is what ran, `python.exe` stood in for `pythonw.exe`),
no SmartScreen. The own-window Edge path on real Windows 11
remains the maintainer's retest, which is the final proof.
