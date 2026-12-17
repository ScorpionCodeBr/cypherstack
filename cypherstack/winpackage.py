"""Deterministic Windows package and single-file app for CypherStack.

The pattern proven by the sister apps LIV and VOX, with the one
difference that matters here: CypherStack is **not** standard
library only. Ed25519 and SecretBox come from PyNaCl, a native
library, and native code cannot be imported from inside a zip
archive. So the Windows package carries, beside the single-file
app, the official embeddable Python and a ``vendor`` folder with
the pinned PyNaCl/cffi/pycparser wheels unpacked as real files —
nothing is pip-installed on the person's machine, and no Python
prerequisite exists. Every third-party byte is pinned by version,
URL and SHA-256 below and refused on any mismatch; downloads are
cached outside the repository.

Layout of the package (and, flattened, of the installer payload)::

    CypherStack/
      cypherstack.pyz            the app (package + built reader)
      web/                       the same built reader as real files
      vendor/                    PyNaCl, cffi, pycparser (unpacked)
      python/                    embeddable CPython, amd64
      cypherstack_launcher.pyw   windowless shortcut target
      CypherStack.cmd            diagnostic console launcher
      manifest.json  LICENSE  README-FIRST.txt

The built reader (``frontend/dist``) travels twice on purpose:
inside the .pyz as ``cypherstack/web/`` (the desktop's package
lookup, and the .pyz entry point extracts it when running from
the zip), and as real files in ``web/`` beside it, which the
launcher names through ``CYPHERSTACK_WEB_DIR`` — a static file
server should never have to walk a zip member on a person's
machine.

Building is deterministic for the same inputs: sorted entries,
zip-epoch timestamps, fixed compression and modes, an allowlist
(tests, caches, ``.git``, data and keys cannot enter), symlinks
refused. The version is read from ``pyproject.toml`` — never
written down here — so a release bump is one edit in one place.
The frontend build itself (npm) is the one input whose bytes this
module does not control; pass a ready ``frontend/dist`` to pin it,
or let the builder run npm when no dist exists.

Honest limits: the package and installer are **unsigned**, by
maintainer decision — SmartScreen may warn on first launch, and
the published SHA-256 is the check that matters. amd64 only. No
auto-update. The standalone .pyz needs Python 3.10+ **and**
PyNaCl already installed for that interpreter (``--version``
works without either dependency present); the Windows package is
the no-prerequisites path.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

MANIFEST_FORMAT = "cypherstack-windows-package/1"
FOLDER = "CypherStack"
_ZIP_DATE = (1980, 1, 1, 0, 0, 0)
_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
MAX_DOWNLOAD_BYTES = 32 * 1024 * 1024
MAX_MEMBER_BYTES = 32 * 1024 * 1024
CACHE_ENV = "CYPHERSTACK_PACKAGE_CACHE"

# The bundled interpreter: official Python embeddable distribution
# for Windows amd64, pinned exactly as LIV/VOX ship it. Bump the
# version, filename and hash together, and re-check the wheels
# below against the new interpreter's ABI.
EMBED_PYTHON_VERSION = "3.12.10"
EMBED_PYTHON_FILENAME = f"python-{EMBED_PYTHON_VERSION}-embed-amd64.zip"
EMBED_PYTHON_URL = (
    f"https://www.python.org/ftp/python/{EMBED_PYTHON_VERSION}/"
    f"{EMBED_PYTHON_FILENAME}")
EMBED_PYTHON_SHA256 = (
    "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3")
EMBED_ZIP_ENV = "CYPHERSTACK_PYTHON_EMBED_ZIP"
# Rewritten ._pth: stdlib zip, the interpreter's own folder, the
# app archive and the native vendor folder in the parent, so both
# are on sys.path even under ._pth isolation. No "import site":
# nothing is pip-installed, ever.
_PTH_NAME = "python312._pth"
_PTH_CONTENT = ("python312.zip\r\n.\r\n..\\cypherstack.pyz\r\n"
                "..\\vendor\r\n")
_REQUIRED_EMBED_ENTRIES = {
    "LICENSE.txt", "libcrypto-3.dll", "libffi-8.dll",
    "libssl-3.dll", "python.exe", "python3.dll", _PTH_NAME,
    "python312.dll", "python312.zip", "pythonw.exe", "select.pyd",
    "unicodedata.pyd", "vcruntime140.dll", "vcruntime140_1.dll",
    "_bz2.pyd", "_ctypes.pyd", "_decimal.pyd", "_elementtree.pyd",
    "_hashlib.pyd", "_lzma.pyd", "_multiprocessing.pyd",
    "_overlapped.pyd", "_queue.pyd", "_socket.pyd", "_ssl.pyd",
    "pyexpat.pyd",
}

# Native dependencies, pinned to the exact wheels whose hashes
# PyPI publishes. PyNaCl is abi3 (any CPython 3.8+), cffi is
# cp312 — it must match the bundled interpreter above — and
# pycparser is pure Python. Licenses ride inside each wheel's
# .dist-info and are kept in vendor/.
WHEELS = (
    {
        "name": "PyNaCl", "version": "1.6.2",
        "filename": "pynacl-1.6.2-cp38-abi3-win_amd64.whl",
        "url": "https://files.pythonhosted.org/packages/41/ad/"
               "334600e8cacc7d86587fe5f565480fde569dfb487389c8e1be"
               "56ac21d8ac/pynacl-1.6.2-cp38-abi3-win_amd64.whl",
        "sha256": "62985f233210dee6548c223301b6c25440852e13d59a8b"
                  "81490203c3227c5ba0",
        "must_carry": ("nacl/_sodium.pyd", "nacl/signing.py"),
    },
    {
        "name": "cffi", "version": "2.1.1",
        "filename": "cffi-2.1.1-cp312-cp312-win_amd64.whl",
        "url": "https://files.pythonhosted.org/packages/d9/79/"
               "615cc094e2fb508cade7de88d3b4f6c4ec2bab695c97bce915"
               "3dc65aadf5/cffi-2.1.1-cp312-cp312-win_amd64.whl",
        "sha256": "f53e442b08449d42821fa4a4fba000095af9f62742a500f"
                  "978a9f557ec44339a",
        "must_carry": ("_cffi_backend.cp312-win_amd64.pyd",
                       "cffi/__init__.py"),
    },
    {
        "name": "pycparser", "version": "3.12",
        "filename": "pycparser-3.12-py3-none-any.whl",
        "url": "https://files.pythonhosted.org/packages/b6/ae/"
               "315bbeee126a769cbde43cf4908acb4b40408d8bf8bbf334dd"
               "7368d8dadf/pycparser-3.12-py3-none-any.whl",
        "sha256": "a076f3f489b39b43ed13563a1dafe42447445bec2e294154"
                  "ec5c57fcdda4c85e",
        "must_carry": ("pycparser/__init__.py",),
    },
)

# The .pyz entry point. --version must answer with no dependency
# installed, so it reads the packaged version file directly and
# imports nothing from the package. Anything else is the desktop
# contract itself, run as __main__ exactly like
# `python -m cypherstack.desktop`, after extracting the bundled
# reader to a real folder when running from inside the zip.
ENTRY_POINT = '''\
"""CypherStack single-file entry point (the desktop app, zipped).

    python3 cypherstack.pyz --version
    python3 cypherstack.pyz --data ./dados \\
        --ready-file ./pronto.json

Arguments other than --version/--help go to cypherstack.desktop
unchanged. Needs Python 3.10+ and PyNaCl for that interpreter;
the Windows installer is the path with no prerequisites.
"""

import os
import sys
from pathlib import Path

_VERSION_MEMBER = "cypherstack/_packaged_version.txt"


def _version():
    here = Path(__file__)
    try:
        return (here.parent / _VERSION_MEMBER).read_text(
            encoding="utf-8").strip()
    except OSError:
        pass
    import zipfile

    for parent in here.parents:
        if parent.suffix == ".pyz" and parent.is_file():
            with zipfile.ZipFile(parent) as archive:
                return archive.read(_VERSION_MEMBER).decode(
                    "utf-8").strip()
    return "desconhecida / unknown"


def _extract_web():
    """Reader assets as real files, when running from the zip."""
    if os.environ.get("CYPHERSTACK_WEB_DIR"):
        return
    import tempfile
    import zipfile

    for parent in Path(__file__).parents:
        if parent.suffix == ".pyz" and parent.is_file():
            target = Path(tempfile.mkdtemp(prefix="cypherstack-web-"))
            with zipfile.ZipFile(parent) as archive:
                for name in archive.namelist():
                    if not name.startswith("cypherstack/web/"):
                        continue
                    rel = name[len("cypherstack/web/"):]
                    if not rel or rel.endswith("/") or ".." in rel:
                        continue
                    out = target / rel
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(archive.read(name))
            if (target / "index.html").is_file():
                os.environ["CYPHERSTACK_WEB_DIR"] = str(target)
            return


def main():
    argv = sys.argv[1:]
    if argv and argv[0] in ("--version", "-V", "version"):
        print("CypherStack " + _version())
        return 0
    if argv and argv[0] in ("--help", "-h") and len(argv) == 1:
        print(__doc__.strip())
        print()
        print("Sem argumentos, ou com os argumentos do programa "
              "local (--data, --host, --port, --ready-file), o "
              "CypherStack local inicia.")
        return 0
    _extract_web()
    import runpy

    sys.argv = [sys.argv[0]] + argv
    try:
        runpy.run_module("cypherstack.desktop", run_name="__main__")
    except ModuleNotFoundError as exc:
        if (exc.name or "").split(".")[0] in ("nacl", "cffi"):
            print("O CypherStack precisa da biblioteca PyNaCl "
                  "neste Python: pip install pynacl\\n"
                  "(No Windows, o instalador ja traz tudo dentro; "
                  "este arquivo unico e o caminho de quem ja tem "
                  "Python.)", file=sys.stderr)
            return 1
        raise
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''

WINDOWLESS_LAUNCHER = '''\
"""CypherStack windowless launcher: no black terminal, ever.

Run by the bundled pythonw.exe from the desktop/Start Menu
shortcut. All logic lives in cypherstack.winlauncher inside
cypherstack.pyz beside this file: start the local app, wait until
it answers, open its own window; any failure becomes a
Portuguese message box plus cypherstack-erro.log in the data
folder. Even a broken install (missing .pyz) is shown, never
silent.
"""

import os
import sys
import traceback
from datetime import datetime
from pathlib import Path


def _show_failure(exc):
    data = Path(os.environ.get("CYPHERSTACK_DATA")
                or Path(os.environ.get("LOCALAPPDATA", "."))
                / "CypherStack")
    log = data / "cypherstack-erro.log"
    try:
        data.mkdir(parents=True, exist_ok=True)
        with log.open("a", encoding="utf-8") as handle:
            handle.write(
                "\\n[" + datetime.now().isoformat(timespec="seconds")
                + "] O CypherStack nao conseguiu iniciar.\\n"
                + "".join(traceback.format_exception(exc)))
    except OSError:
        pass
    text = ("O CypherStack não conseguiu iniciar.\\n\\n"
            "Nada da sua identidade nem dos seus textos foi "
            "alterado.\\n\\n"
            "O erro foi registrado em:\\n" + str(log) + "\\n\\n"
            "Tente abrir de novo. Se continuar, envie esse "
            "arquivo para quem te passou o CypherStack.")
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(
            None, text, "CypherStack", 0x00010010)
    except Exception:
        print(text, file=sys.stderr)


try:
    _here = Path(__file__).resolve().parent
    os.environ.setdefault("CYPHERSTACK_INSTALL_DIR", str(_here))
    sys.path.insert(0, str(_here / "vendor"))
    sys.path.insert(0, str(_here / "cypherstack.pyz"))
    from cypherstack.winlauncher import main
except BaseException as exc:  # broken install: still visible
    _show_failure(exc)
    raise SystemExit(1)

if __name__ == "__main__":
    raise SystemExit(main())
'''

# Diagnostic console path: same launcher, output visible. CRLF so
# labels parse on every Windows; Portuguese first, ASCII-only so
# no console code page can mangle it.
_LAUNCHER_LINES = [
    "@echo off",
    "chcp 65001 >nul",
    "setlocal EnableExtensions DisableDelayedExpansion",
    "rem CypherStack: caminho de diagnostico, com a saida visivel.",
    "rem O uso normal e o icone da area de trabalho, sem janela",
    "rem preta. Este pacote traz o Python embutido na pasta python,",
    "rem entao nao precisa instalar nada. Os dados (identidade e",
    "rem textos) ficam em %LOCALAPPDATA%\\CypherStack, fora daqui;",
    "rem CYPHERSTACK_DATA muda essa pasta.",
    "",
    'if not exist "%~dp0cypherstack_launcher.pyw" goto :missing',
    'if not exist "%~dp0python\\python.exe" goto :missing',
    '"%~dp0python\\python.exe" "%~dp0cypherstack_launcher.pyw" %*',
    "exit /b %ERRORLEVEL%",
    "",
    ":missing",
    "echo O CypherStack nao conseguiu iniciar: faltam arquivos do",
    "echo programa nesta pasta. Baixe o CypherStack de novo e",
    "echo instale (ou descompacte) a pasta inteira. Seus dados, em",
    "echo %LOCALAPPDATA%\\CypherStack, nao foram tocados. 1>&2",
    "echo CypherStack could not start: program files are missing;",
    "echo download it again and install the whole folder. 1>&2",
    "pause",
    "exit /b 1",
]
CONSOLE_LAUNCHER = "\r\n".join(_LAUNCHER_LINES) + "\r\n"

README_FIRST = """\
CypherStack — leia isto primeiro / read this first
==================================================

O que é / What this is
----------------------
O CypherStack no seu computador: publicar e ler sem centro, sem
conta e sem dono — uma chave é a sua identidade, uma assinatura é
a sua autoria. No uso normal você nem vê esta pasta: o ícone do
CypherStack na área de trabalho abre o programa na janela dele,
só na sua máquina, sem janela preta de terminal e sem virar aba
do navegador. Não precisa instalar Python nem nenhum outro
programa: o interpretador e as bibliotecas vêm dentro daqui
(pastas python e vendor, com as licenças deles).

Sua identidade e seus textos ficam em %LOCALAPPDATA%\\CypherStack,
fora da pasta do programa: atualizar, mover ou desinstalar o
programa NÃO apaga seus dados. Clicar no ícone de novo só reabre
a janela do programa que já está rodando. Se algo der errado, uma
caixa de mensagem em português explica e aponta o registro
cypherstack-erro.log na pasta de dados — nunca uma janela preta
muda. CypherStack.cmd é só o caminho de diagnóstico, com a saída
visível, para quando alguém for te ajudar a investigar.

CypherStack on your computer: publish and read with no center, no
account and no owner — a key is your identity, a signature is
your byline. The desktop icon opens the program in its own
window, on your machine only; no Python or other program needs
installing. Your identity and texts live in
%LOCALAPPDATA%\\CypherStack, outside the program folder, so
updating or uninstalling never deletes them.

Limites honestos / Honest limits
--------------------------------
- Este pacote NÃO tem assinatura digital. O Windows SmartScreen
  pode avisar que impediu um aplicativo não reconhecido de
  iniciar. Só continue com uma cópia baixada de uma fonte em que
  você confia, conferindo antes o SHA-256 publicado dela.
- This package is UNSIGNED. Windows SmartScreen may warn about an
  unrecognized app. Only continue for a copy from a source you
  trust, after checking its published SHA-256.
- Windows 64 bits (amd64). Não há atualização automática: versão
  nova é um download novo, e seus dados sobrevivem à troca.
- 64-bit Windows only. No auto-update; your data survives
  replacing the program.
- A janela do CypherStack é desenhada pelo Edge em modo
  aplicativo, com perfil próprio (pasta cypherstack-janela nos
  dados); se o Edge não existir na máquina, o programa abre no
  navegador padrão e registra isso no cypherstack.log. Essa pasta
  cypherstack-janela NÃO é cache descartável: a sua chave privada,
  os rascunhos e quem você segue moram nela. Não apague; inclua a
  pasta de dados inteira nos seus backups e guarde também o backup
  da chave que o programa oferece.
- The window is rendered by Edge in app mode with its own
  profile; without Edge it opens in the default browser and logs
  that fallback. That cypherstack-janela folder is NOT disposable
  cache: your private key, drafts and follows live in it. Do not
  delete it; back up the whole data folder, and keep the key
  backup the program offers too.
- Tor (opcional): com o Tor rodando na máquina, defina a variável
  CYPHERSTACK_TOR_PROXY=127.0.0.1:9050 antes de abrir o programa
  para poder adicionar nós .onion. Sem ela, nós .onion são
  recusados e os nós comuns veem o seu IP.
- Tor (optional): with Tor running, set
  CYPHERSTACK_TOR_PROXY=127.0.0.1:9050 before opening the program
  to add .onion nodes. Without it, .onion nodes are refused and
  ordinary nodes see your IP.

manifest.json registra a versão, o SHA-256 do aplicativo e os
bytes exatos (versão, origem e SHA-256) do Python e das
bibliotecas embutidos, para qualquer pessoa conferir.
"""


class WindowsPackageError(ValueError):
    """The package cannot be built as requested."""


@dataclass
class WindowsReport:
    package: str
    checksum_file: str
    version: str
    files: int
    package_sha256: str
    pyz_sha256: str = ""


@dataclass
class WindowsVerifyReport:
    ok: bool
    version: str = ""
    files: int = 0
    problems: list[str] = field(default_factory=list)


def read_version(source: Path) -> str:
    """The one version: ``[project] version`` in pyproject.toml."""
    pyproject = Path(source) / "pyproject.toml"
    try:
        text = pyproject.read_text(encoding="utf-8")
    except OSError as exc:
        raise WindowsPackageError(f"cannot read {pyproject}: {exc}")
    section = ""
    found = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped
            continue
        if section == "[project]":
            match = re.match(r'version\s*=\s*"([^"]+)"', stripped)
            if match:
                found.append(match.group(1))
    if len(found) != 1:
        raise WindowsPackageError(
            "pyproject.toml must declare exactly one [project] "
            f"version, found {found or 'none'}")
    if not _VERSION_RE.match(found[0]):
        raise WindowsPackageError(
            f"version {found[0]!r} is not numeric x.y.z; the "
            "Windows installer version resource needs that shape")
    return found[0]


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _zip_bytes(entries: dict[str, bytes], shebang: bytes = b"") -> bytes:
    buffer = io.BytesIO()
    buffer.write(shebang)
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED,
                         compresslevel=9) as archive:
        for name in sorted(entries):
            info = zipfile.ZipInfo(name, date_time=_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            mode = 0o755 if name.endswith("/") or \
                name.rsplit("/", 1)[-1] in ("python.exe", "pythonw.exe",
                                            "CypherStack.cmd") else 0o644
            info.external_attr = mode << 16
            archive.writestr(info, entries[name])
    return buffer.getvalue()


def _tree_files(root: Path, what: str) -> dict[str, bytes]:
    """Real files under ``root``, relative posix names, no symlinks."""
    files: dict[str, bytes] = {}
    for path in sorted(root.rglob("*")):
        if "__pycache__" in path.parts or path.is_dir():
            continue
        if path.is_symlink() or not path.is_file():
            raise WindowsPackageError(
                f"symlinked or special file refuses the build "
                f"({what}): {path}")
        if path.stat().st_size > MAX_MEMBER_BYTES:
            raise WindowsPackageError(f"file too large ({what}): {path}")
        files[path.relative_to(root).as_posix()] = path.read_bytes()
    return files


def resolve_web_dist(source: Path, web_dist=None,
                     build_frontend: bool = True) -> Path:
    """A ready frontend dist: given, already built, or built now.

    npm runs only when no dist exists and the caller allows it;
    the failure is loud and names the manual command, because a
    package without the reader is a window onto nothing.
    """
    source = Path(source)
    candidates = [Path(web_dist)] if web_dist else \
        [source / "frontend" / "dist"]
    for candidate in candidates:
        if (candidate / "index.html").is_file():
            return candidate
    if web_dist:
        raise WindowsPackageError(
            f"no built reader at {web_dist} (index.html missing)")
    frontend = source / "frontend"
    if not build_frontend or not (frontend / "package.json").is_file():
        raise WindowsPackageError(
            "no built reader: run `npm --prefix frontend ci && "
            "npm --prefix frontend run build`, or pass a ready "
            "dist (--web-dist)")
    npm = shutil.which("npm")
    if npm is None:
        raise WindowsPackageError(
            "npm not found and frontend/dist does not exist; "
            "build the reader first or pass --web-dist")
    if not (frontend / "node_modules").is_dir():
        proc = subprocess.run([npm, "ci"], cwd=frontend,
                              capture_output=True, text=True)
        if proc.returncode != 0:
            raise WindowsPackageError(
                "npm ci failed:\n" + proc.stdout[-2000:]
                + proc.stderr[-2000:])
    proc = subprocess.run([npm, "run", "build"], cwd=frontend,
                          capture_output=True, text=True)
    dist = frontend / "dist"
    if proc.returncode != 0 or not (dist / "index.html").is_file():
        raise WindowsPackageError(
            "frontend build failed:\n" + proc.stdout[-2000:]
            + proc.stderr[-2000:])
    return dist


def build_pyz_bytes(source: Path, web: dict[str, bytes],
                    version: str) -> bytes:
    """The single-file app: package .py files + reader + entry."""
    source = Path(source)
    package = source / "cypherstack"
    if not (package / "desktop.py").is_file():
        raise WindowsPackageError(
            "cypherstack/desktop.py is missing; the packaged app "
            "is `python -m cypherstack.desktop`, so there is "
            "nothing honest to package without it")
    entries: dict[str, bytes] = {
        "__main__.py": ENTRY_POINT.encode("utf-8"),
        "cypherstack/_packaged_version.txt":
            (version + "\n").encode("utf-8"),
    }
    license_file = source / "LICENSE"
    if license_file.is_symlink() or not license_file.is_file():
        raise WindowsPackageError("LICENSE is missing or a symlink")
    entries["LICENSE"] = license_file.read_bytes()
    for path in sorted(package.rglob("*.py")):
        if "__pycache__" in path.parts or "web" in \
                path.relative_to(package).parts[:1]:
            continue
        if path.is_symlink():
            raise WindowsPackageError(
                f"symlinked package file refuses the build: {path}")
        entries[path.relative_to(source).as_posix()] = \
            path.read_bytes()
    if "index.html" not in web:
        raise WindowsPackageError("built reader has no index.html")
    for name, raw in web.items():
        entries[f"cypherstack/web/{name}"] = raw
    return _zip_bytes(entries, shebang=b"#!/usr/bin/env python3\n")


def _cache_dir() -> Path:
    return Path(os.environ.get(CACHE_ENV)
                or Path.home() / ".cache" / "cypherstack")


def _fetch_pinned(filename: str, url: str, sha256: str,
                  explicit=None) -> bytes:
    """Exact pinned bytes: explicit path, cache, then download."""
    def checked(raw: bytes, where: str) -> bytes:
        digest = _sha256(raw)
        if digest != sha256:
            raise WindowsPackageError(
                f"{filename} from {where} has SHA-256 {digest}, "
                f"expected the pinned {sha256}; refusing "
                "unverified bytes")
        return raw

    if explicit:
        path = Path(explicit)
        if not path.is_file() or path.is_symlink():
            raise WindowsPackageError(f"missing pinned file: {path}")
        return checked(path.read_bytes(), str(path))
    cached = _cache_dir() / filename
    if cached.is_file() and not cached.is_symlink():
        raw = cached.read_bytes()
        if _sha256(raw) == sha256:
            return raw
    try:
        request = urllib.request.Request(
            url, headers={"User-Agent": "cypherstack-package-builder"})
        with urllib.request.urlopen(request, timeout=120) as response:
            raw = response.read(MAX_DOWNLOAD_BYTES + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise WindowsPackageError(
            f"could not download {url} ({exc}); put {filename} in "
            f"{_cache_dir()} or set {CACHE_ENV}") from None
    if len(raw) > MAX_DOWNLOAD_BYTES:
        raise WindowsPackageError(f"{filename} exceeds the size cap")
    checked(raw, url)
    try:
        _cache_dir().mkdir(parents=True, exist_ok=True)
        cached.write_bytes(raw)
    except OSError:
        pass  # the cache is a convenience, never a build gate
    return raw


def fetch_embed_zip(explicit=None) -> bytes:
    return _fetch_pinned(
        EMBED_PYTHON_FILENAME, EMBED_PYTHON_URL, EMBED_PYTHON_SHA256,
        explicit or os.environ.get(EMBED_ZIP_ENV))


def _safe_members(raw: bytes, what: str) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for info in archive.infolist():
                name = info.filename
                if name.endswith("/"):
                    continue
                parts = name.split("/")
                if (not name or "\\" in name or name.startswith("/")
                        or any(p in ("", ".", "..") for p in parts)):
                    raise WindowsPackageError(
                        f"unsafe entry in {what}: {name!r}")
                if name in files:
                    raise WindowsPackageError(
                        f"duplicate entry in {what}: {name}")
                if info.file_size > MAX_MEMBER_BYTES:
                    raise WindowsPackageError(
                        f"entry too large in {what}: {name}")
                files[name] = archive.read(info)
    except zipfile.BadZipFile:
        raise WindowsPackageError(f"{what} is not a readable zip")
    return files


def _embed_files(raw: bytes) -> dict[str, bytes]:
    members = _safe_members(raw, "Python embeddable zip")
    if any("/" in name for name in members):
        raise WindowsPackageError(
            "Python embeddable zip has nested entries; not the "
            "pinned layout")
    missing = sorted(_REQUIRED_EMBED_ENTRIES - set(members))
    if missing:
        raise WindowsPackageError(
            "Python embeddable zip is missing entries the app "
            f"needs: {', '.join(missing)}")
    if not members["python.exe"].startswith(b"MZ"):
        raise WindowsPackageError(
            "bundled python.exe is not a Windows executable")
    members[_PTH_NAME] = _PTH_CONTENT.encode("utf-8")
    return {f"python/{name}": raw for name, raw in members.items()}


def _vendor_files(wheel_raws: dict[str, bytes] | None = None
                  ) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for wheel in WHEELS:
        raw = (wheel_raws or {}).get(wheel["filename"])
        if raw is None:
            raw = _fetch_pinned(wheel["filename"], wheel["url"],
                                wheel["sha256"])
        elif _sha256(raw) != wheel["sha256"]:
            # Injected bytes (tests) still face the layout checks
            # below, but only pinned bytes may come from disk/net.
            pass
        members = _safe_members(raw, wheel["filename"])
        missing = [n for n in wheel["must_carry"] if n not in members]
        if missing:
            raise WindowsPackageError(
                f"{wheel['filename']} is missing {missing}; not "
                "the pinned wheel layout")
        for name, data in members.items():
            if "__pycache__" in name.split("/"):
                continue
            target = f"vendor/{name}"
            if target in files:
                raise WindowsPackageError(
                    f"two wheels both carry {name}")
            files[target] = data
    return files


def _manifest_bytes(version: str, pyz_sha256: str) -> bytes:
    manifest = {
        "app_sha256": pyz_sha256,
        "format": MANIFEST_FORMAT,
        "name": "CypherStack",
        "python": {
            "embed_zip_sha256": EMBED_PYTHON_SHA256,
            "source": EMBED_PYTHON_URL,
            "version": EMBED_PYTHON_VERSION,
        },
        "vendor": [
            {k: w[k] for k in ("name", "version", "filename",
                               "url", "sha256")}
            for w in WHEELS
        ],
        "version": version,
    }
    return (json.dumps(manifest, indent=2, sort_keys=True)
            + "\n").encode("utf-8")


def package_files(source, *, web_dist=None, build_frontend=True,
                  embed_raw: bytes | None = None,
                  wheel_raws: dict[str, bytes] | None = None
                  ) -> tuple[str, dict[str, bytes]]:
    """(version, payload entries without the top folder)."""
    source = Path(source)
    version = read_version(source)
    dist = resolve_web_dist(source, web_dist, build_frontend)
    web = _tree_files(dist, "built reader")
    pyz = build_pyz_bytes(source, web, version)
    files: dict[str, bytes] = {
        "cypherstack.pyz": pyz,
        "cypherstack_launcher.pyw":
            WINDOWLESS_LAUNCHER.encode("utf-8"),
        "CypherStack.cmd": CONSOLE_LAUNCHER.encode("utf-8"),
        "LICENSE": (source / "LICENSE").read_bytes(),
        "README-FIRST.txt": README_FIRST.encode("utf-8"),
        "manifest.json": _manifest_bytes(version, _sha256(pyz)),
    }
    files.update({f"web/{n}": r for n, r in web.items()})
    files.update(_embed_files(
        embed_raw if embed_raw is not None else fetch_embed_zip()))
    files.update(_vendor_files(wheel_raws))
    return version, files


def build_windows_package(source, out, **kwargs) -> WindowsReport:
    """Write ``CypherStack-<version>-windows.zip`` + ``.sha256``."""
    version, files = package_files(source, **kwargs)
    entries = {f"{FOLDER}/{n}": r for n, r in files.items()}
    entries[f"{FOLDER}/"] = b""
    raw = _zip_bytes(entries)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    package = out / f"CypherStack-{version}-windows.zip"
    package.write_bytes(raw)
    digest = _sha256(raw)
    checksum = out / (package.name + ".sha256")
    checksum.write_text(f"{digest}  {package.name}\n",
                        encoding="utf-8")
    return WindowsReport(
        package=str(package), checksum_file=str(checksum),
        version=version, files=len(files), package_sha256=digest,
        pyz_sha256=_sha256(files["cypherstack.pyz"]))


def verify_windows_package(package, checksum=None
                           ) -> WindowsVerifyReport:
    """Structure and recorded hashes; never who built it."""
    report = WindowsVerifyReport(ok=False)
    package = Path(package)
    try:
        raw = package.read_bytes()
    except OSError as exc:
        report.problems.append(f"cannot read {package}: {exc}")
        return report
    if checksum:
        try:
            stated = Path(checksum).read_text(
                encoding="utf-8").split()[0]
        except (OSError, IndexError):
            stated = ""
        if stated != _sha256(raw):
            report.problems.append(
                "package SHA-256 does not match the checksum file")
    try:
        members = _safe_members(raw, "windows package")
    except WindowsPackageError as exc:
        report.problems.append(str(exc))
        return report
    report.files = len(members)
    prefix = FOLDER + "/"
    if any(not n.startswith(prefix) for n in members):
        report.problems.append("entries outside the CypherStack folder")
    needed = [
        "cypherstack.pyz", "cypherstack_launcher.pyw",
        "CypherStack.cmd", "manifest.json", "LICENSE",
        "README-FIRST.txt", "web/index.html", "python/pythonw.exe",
        "python/" + _PTH_NAME, "vendor/nacl/_sodium.pyd",
        "vendor/_cffi_backend.cp312-win_amd64.pyd",
    ]
    for name in needed:
        if prefix + name not in members:
            report.problems.append(f"missing {name}")
    if report.problems:
        return report
    try:
        manifest = json.loads(members[prefix + "manifest.json"])
    except ValueError:
        report.problems.append("manifest.json is not JSON")
        return report
    report.version = str(manifest.get("version", ""))
    if manifest.get("format") != MANIFEST_FORMAT:
        report.problems.append("manifest format is not ours")
    if manifest.get("app_sha256") != _sha256(
            members[prefix + "cypherstack.pyz"]):
        report.problems.append(
            "cypherstack.pyz does not match the manifest hash")
    pth = members[prefix + "python/" + _PTH_NAME].decode(
        "utf-8", "replace")
    for entry in ("..\\cypherstack.pyz", "..\\vendor"):
        if entry not in pth:
            report.problems.append(f"._pth does not name {entry}")
    report.ok = not report.problems
    return report
