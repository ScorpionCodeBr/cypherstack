"""Windowless CypherStack launcher for Windows (no black terminal).

The desktop shortcut runs the bundled ``pythonw.exe`` on a tiny
``cypherstack_launcher.pyw`` bootstrap that calls :func:`main`
here. The happy path shows no console at all: the local app
(``python -m cypherstack.desktop``, on the stable loopback
address of that data folder — the identity in browser storage
lives under that origin, so it must never drift —
data in the person's own folder) starts as a child process, the
launcher waits for the ready-file the desktop contract promises
(``{"url": ..., "port": N}``) and for that address to actually
answer HTTP, and only then opens CypherStack in its own
application window (Edge app mode: no address bar, no tabs, its
own taskbar entry and its own profile). Only when Edge is absent
or refuses to start does the launcher fall back to the default
browser, and it records that fallback in the log — the browser is
the exception, never the product. This is the pattern proven by
the sister apps LIV and VOX, adapted to the desktop subprocess
contract instead of an in-process server.

One instance per data folder: a state file names the running
app's address, and a second click that finds that address
answering just opens a fresh app window onto it (Edge may instead
focus the window already open for the same profile; either way no
second server starts over the same identity and store). A stale
state file never counts: the address must prove itself over HTTP.
With no state file, the persisted stable origin
(``app-origin.json``) is checked too, and a running app there is
reused only when its instance id is this folder's own — another
program, or another folder's CypherStack, is never adopted. If
the stable port is held by something else the desktop refuses in
plain Portuguese through the ready file, and that reason is what
the message box shows.

Closing the window stops the app: when the app-window process
the launcher started exits after actually living (see
``_HANDOFF_GRACE``), the launcher terminates the desktop child
and removes the state file. The honest exception is the Chromium
handoff — if a process for this profile was already alive, the
spawned process exits almost immediately while the window it
asked for is still open, so an instant exit keeps the app running
(and reusable by the next click) instead of killing the server
under an open window. ``--stop`` ends a running app explicitly,
and the installer/uninstaller close it before touching files.

Every failure is visible in Portuguese: exceptions are appended
to ``cypherstack-erro.log`` in the data folder (with traceback
and timestamp) and shown in a Windows message box naming that
log, in simple words, never a traceback in the person's face.
Nothing exits silently and nothing waits forever in a black
window.

Standard library only. The logic is platform-neutral and
unit-tested on Linux with injected process / browser /
message-box factories; only the message box itself is
Windows-specific (ctypes ``MessageBoxW``), with a printed
fallback.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request
import webbrowser
from datetime import datetime
from pathlib import Path

APP_TITLE = "CypherStack"
STATE_NAME = "cypherstack-app.json"
READY_NAME = "cypherstack-ready.json"
ORIGIN_NAME = "app-origin.json"  # written by cypherstack.desktop
LOG_NAME = "cypherstack.log"
ERROR_LOG_NAME = "cypherstack-erro.log"
# The app window's own Edge profile, inside the data folder: it
# never mixes with the person's everyday Edge profile (history,
# extensions and signed-in accounts stay out of CypherStack), and
# a dedicated profile is what makes Edge treat the window as its
# own application instead of another tab. It is disposable cache,
# not identity or store data: deleting it loses only window state.
APP_PROFILE_NAME = "cypherstack-janela"
# Where Edge lives on a stock Windows install, relative to the
# Program Files roots. Both roots are probed: 64-bit Edge usually
# sits under "Program Files (x86)" for historical reasons.
_EDGE_RELATIVE = r"Microsoft\Edge\Application\msedge.exe"
# Only a loopback address the desktop itself announced is ever
# opened or probed; a tampered ready/state file cannot point the
# window at the network.
_LOOPBACK_RE = re.compile(r"^http://127\.0\.0\.1:(\d{1,5})(/.*)?$")
READY_TIMEOUT = 60.0
# An app-window process that dies faster than this handed the
# window to an already-running profile process; it did not close.
_HANDOFF_GRACE = 3.0


def data_dir(env: dict | None = None) -> Path:
    """Where identity and store live: explicit override, else per-user."""
    env = os.environ if env is None else env
    explicit = env.get("CYPHERSTACK_DATA")
    if explicit:
        return Path(explicit)
    local = env.get("LOCALAPPDATA")
    if local:
        return Path(local) / "CypherStack"
    return Path.home() / ".cypherstack"


def _stamp() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _append_log(path: Path, text: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(text)
    except OSError:
        pass  # logging must never become the failure


def message_box(title: str, text: str) -> None:
    """Show a Windows message box; print where there is none."""
    try:
        import ctypes

        windll = getattr(ctypes, "windll", None)
        if windll is not None:
            # MB_OK | MB_ICONERROR | MB_SETFOREGROUND
            windll.user32.MessageBoxW(None, text, title,
                                      0x00000010 | 0x00010000)
            return
    except Exception:
        pass
    print(f"{title}\n{text}", file=sys.stderr)


def _redirect_streams(data: Path) -> None:
    """pythonw has no console: sys.stdout/stderr are None there.

    Any stray print in the app would crash on None, so point both
    at the data-folder log before doing anything else.
    """
    if sys.stdout is not None and sys.stderr is not None:
        return
    try:
        data.mkdir(parents=True, exist_ok=True)
        stream = (data / LOG_NAME).open("a", encoding="utf-8",
                                        buffering=1)
    except OSError:
        import io

        stream = io.StringIO()
    if sys.stdout is None:
        sys.stdout = stream
    if sys.stderr is None:
        sys.stderr = stream


def probe_app(url: str, timeout: float = 1.5) -> bool:
    """True when ``url`` answers HTTP 200 like the local app.

    The body must also name CypherStack (the reader page title
    does), so a foreign local server that inherited a stale port
    never counts as this app.
    """
    if not _LOOPBACK_RE.match(url or ""):
        return False
    try:
        request = urllib.request.Request(
            url, headers={"User-Agent": "cypherstack-launcher"})
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            if resp.status != 200:
                return False
            body = resp.read(65536).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError):
        return False
    return "cypherstack" in body.lower()


def _read_json(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _fetch_instance(url: str, timeout: float = 1.5) -> str | None:
    """Instance id a running app reports on /app/network, if any."""
    if not _LOOPBACK_RE.match(url or ""):
        return None
    try:
        request = urllib.request.Request(
            url.rstrip("/") + "/app/network",
            headers={"User-Agent": "cypherstack-launcher"})
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read(65536).decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError):
        return None
    instance = data.get("instance") if isinstance(data, dict) else None
    return instance if isinstance(instance, str) and instance else None


def find_running_app(data: Path, probe=probe_app,
                     fetch_instance=_fetch_instance) -> str | None:
    """URL of an already-running app for this data folder, if any.

    First the state file written at startup, proved over HTTP.
    Failing that, the stable origin: an app answering there counts
    only when the instance id it reports is the one this folder
    persisted — a foreign program (or another folder's app) on
    that port is a refusal the desktop will explain, never an
    adoption.
    """
    state = _read_json(data / STATE_NAME)
    if state:
        url = str(state.get("url", ""))
        if _LOOPBACK_RE.match(url) and probe(url):
            return url
    origin = _read_json(data / ORIGIN_NAME)
    if origin:
        port, instance = origin.get("port"), origin.get("instance")
        if (isinstance(port, int) and not isinstance(port, bool)
                and 1024 <= port <= 65535
                and isinstance(instance, str) and instance):
            url = f"http://127.0.0.1:{port}/"
            if probe(url) and fetch_instance(url) == instance:
                return url
    return None


def install_root(env: dict | None = None) -> Path | None:
    """Folder the packaged app was installed into, if discoverable.

    The .pyw bootstrap sets ``CYPHERSTACK_INSTALL_DIR``; failing
    that, running from ``cypherstack.pyz`` names its own folder.
    In a source checkout there is no install root and the desktop
    finds the reader assets by its own rules.
    """
    env = os.environ if env is None else env
    explicit = env.get("CYPHERSTACK_INSTALL_DIR")
    if explicit:
        return Path(explicit)
    for parent in Path(__file__).parents:
        if parent.suffix == ".pyz":
            return parent.parent
    return None


def desktop_command(data: Path, ready: Path,
                    executable: str | None = None) -> list[str]:
    """The fixed backend contract, on the folder's stable address.

    Deliberately no ``--port``: the desktop owns the stable origin
    (chosen once, persisted in the data folder, refused rather
    than moved when held), because the identity in browser
    storage lives under exactly that origin.
    """
    return [
        executable or sys.executable,
        "-m", "cypherstack.desktop",
        "--data", str(data),
        "--host", "127.0.0.1",
        "--ready-file", str(ready),
    ]


def desktop_env(env: dict | None = None) -> dict:
    """Child environment: reader assets and import path, honestly.

    The installer ships the built reader as real files in ``web``
    beside the .pyz (a zip member is not a folder every static
    file server can walk), so ``CYPHERSTACK_WEB_DIR`` points
    there when it exists and the person set nothing themselves.
    ``PYTHONPATH`` carries this process's path for ordinary
    interpreters; the bundled embeddable Python ignores it and
    uses its ``._pth``, which already names the .pyz and vendor.
    """
    child = dict(os.environ if env is None else env)
    if not child.get("CYPHERSTACK_WEB_DIR"):
        root = install_root(child)
        if root is not None and (root / "web" / "index.html").is_file():
            child["CYPHERSTACK_WEB_DIR"] = str(root / "web")
    entries = [p for p in sys.path if p]
    if entries and not child.get("PYTHONPATH"):
        child["PYTHONPATH"] = os.pathsep.join(entries)
    return child


def wait_ready(ready: Path, child, probe=probe_app,
               timeout: float = READY_TIMEOUT,
               sleep=time.sleep) -> str:
    """Wait for the desktop's ready-file, then for real HTTP.

    Raises with a plain reason when the child dies first or the
    deadline passes; the caller turns that into the Portuguese
    box. The announced address must be loopback, or it is refused.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        info = _read_json(ready)
        if info and isinstance(info.get("error"), str) \
                and info["error"]:
            # The desktop refused for a stated reason (the stable
            # address is held, its file is damaged): that plain
            # Portuguese sentence is what the person must see.
            raise RuntimeError(info["error"])
        if child is not None and child.poll() is not None:
            raise RuntimeError(
                "o programa local encerrou antes de ficar pronto "
                f"(código {child.returncode})")
        if info:
            url = str(info.get("url", ""))
            if url and not _LOOPBACK_RE.match(url):
                raise RuntimeError(
                    f"o programa local anunciou um endereço que "
                    f"não é desta máquina: {url}")
            if url and probe(url, timeout=1.0):
                return url
        sleep(0.2)
    raise RuntimeError(
        f"o programa local não ficou pronto em {int(timeout)} "
        "segundos")


def find_edge(env: dict | None = None, exists=None) -> str | None:
    """Path of ``msedge.exe`` on this machine, or None."""
    env = os.environ if env is None else env
    exists = os.path.isfile if exists is None else exists
    roots = [
        env.get("ProgramFiles(x86)") or r"C:\Program Files (x86)",
        env.get("ProgramFiles") or r"C:\Program Files",
    ]
    for root in roots:
        candidate = root.rstrip("\\/") + "\\" + _EDGE_RELATIVE
        if exists(candidate):
            return candidate
    return None


def edge_app_command(edge: str, url: str, data: Path) -> list[str]:
    """The argv that opens the app as its own window.

    ``--app`` is the whole point: a standalone window with no
    address bar or tabs — CypherStack as software, not as a
    website. ``--user-data-dir`` gives that window a profile of
    its own. No ``--app-id``: that flag names an already-installed
    web app, and inventing an id would claim an installation that
    never happened; the window takes its title and icon from the
    reader page, which is the honest identity available.
    """
    return [
        edge,
        f"--app={url}",
        f"--user-data-dir={data / APP_PROFILE_NAME}",
        "--no-first-run",
        "--no-default-browser-check",
    ]


def _open_browser(url: str, opener, data: Path, show,
                  startfile=None) -> None:
    """Open the default browser, reliably, on Windows first.

    Evidence from the sister apps' first real Windows machine:
    ``webbrowser.open`` under the embeddable Python silently did
    nothing, leaving a running server nobody could see. So on
    Windows the primary path is ``os.startfile(url)``; webbrowser
    is the fallback, and if both fail the person gets a Portuguese
    box with the address — never silence.
    """
    opened = False
    startfile = getattr(os, "startfile", None) \
        if startfile is None else startfile
    if startfile is not None:
        try:
            startfile(url)
            opened = True
        except Exception:
            opened = False
    if not opened:
        try:
            opened = opener(url) is not False
        except Exception:
            opened = False
    if not opened:
        show(
            APP_TITLE,
            "O CypherStack está rodando, mas não consegui abrir a "
            "janela dele nem o seu navegador automaticamente.\n\n"
            f"Abra o navegador e digite este endereço:\n{url}\n\n"
            f"(Detalhes em {data / LOG_NAME})",
        )


def _open_app_window(url: str, opener, data: Path, show, *,
                     env: dict | None = None, exists=None,
                     spawn=None, startfile=None):
    """Open the CypherStack window; browser only on failure.

    Returns the window process when Edge started (so the caller
    can stop the app when that window closes), else None. The
    fallback is written to the log so a report of "it opened in
    my browser" is diagnosable after the fact.
    """
    spawn = subprocess.Popen if spawn is None else spawn
    edge = find_edge(env, exists=exists)
    if edge is not None:
        try:
            proc = spawn(edge_app_command(edge, url, data))
        except Exception as exc:  # noqa: BLE001 - fall back, logged
            _append_log(
                data / LOG_NAME,
                f"[{_stamp()}] Não consegui abrir a janela do "
                f"CypherStack ({edge}: {exc!r}); abrindo no "
                "navegador padrão como reserva.\n")
        else:
            _append_log(
                data / LOG_NAME,
                f"[{_stamp()}] Janela do CypherStack aberta "
                f"({edge} --app={url}).\n")
            return proc
    else:
        _append_log(
            data / LOG_NAME,
            f"[{_stamp()}] Edge não encontrado nesta máquina; "
            "abrindo no navegador padrão como reserva.\n")
    _open_browser(url, opener, data, show, startfile=startfile)
    return None


def _stop_child(child) -> None:
    if child is None or child.poll() is not None:
        return
    try:
        child.terminate()
        child.wait(timeout=5)
    except Exception:
        try:
            child.kill()
        except Exception:
            pass


def _fail(data: Path, exc: BaseException, show) -> int:
    log = data / ERROR_LOG_NAME
    _append_log(
        log,
        f"\n[{_stamp()}] O CypherStack não conseguiu iniciar.\n"
        + "".join(traceback.format_exception(exc)),
    )
    # RuntimeError here is always a plain Portuguese reason this
    # launcher or the desktop wrote for the person; anything else
    # stays in the log, never a traceback in their face.
    reason = (str(exc).strip() + "\n\n"
              if isinstance(exc, RuntimeError) and str(exc).strip()
              else "")
    show(
        APP_TITLE,
        "O CypherStack não conseguiu iniciar.\n\n" + reason +
        "Nada da sua identidade nem dos seus textos foi alterado.\n\n"
        f"O erro foi registrado em:\n{log}\n\n"
        "Tente abrir de novo. Se continuar, envie esse arquivo "
        "para quem te passou o CypherStack — ele diz exatamente o "
        "que aconteceu.",
    )
    return 1


def stop_running(data: Path, probe=probe_app, kill=None) -> bool:
    """``--stop``: end the app recorded for this data folder."""
    state = _read_json(data / STATE_NAME)
    if not state:
        return False
    url = str(state.get("url", ""))
    pid = state.get("pid")
    if not (_LOOPBACK_RE.match(url) and probe(url)
            and isinstance(pid, int) and pid > 0):
        return False
    (kill or _kill_pid)(pid)
    try:
        (data / STATE_NAME).unlink()
    except OSError:
        pass
    return True


def _kill_pid(pid: int) -> None:
    import signal

    os.kill(pid, getattr(signal, "SIGTERM", 15))


def main(argv: list[str] | None = None, *,
         env: dict | None = None,
         opener=None, show=None, probe=probe_app,
         spawn_child=None, exists=None, spawn=None, startfile=None,
         serve_forever: bool = True,
         handoff_grace: float = _HANDOFF_GRACE) -> int:
    """Launch CypherStack windowlessly; never raise, never hang mute.

    Returns 0 when the app window (or, only as a logged fallback,
    the browser) was pointed at a live app, new or already
    running, and — for a fresh app with ``serve_forever`` — after
    the window closes or the app stops. Returns 1 after showing
    the Portuguese error box. Dependencies are injectable.
    """
    argv = list(sys.argv[1:] if argv is None else argv)
    opener = webbrowser.open if opener is None else opener
    show = message_box if show is None else show
    data = data_dir(env)
    _redirect_streams(data)
    child = None
    try:
        data.mkdir(parents=True, exist_ok=True)
        if "--stop" in argv:
            stopped = stop_running(data, probe=probe)
            print("CypherStack parado." if stopped else
                  "Nenhum CypherStack rodando nesta pasta de dados.")
            return 0
        _append_log(data / LOG_NAME,
                    f"[{_stamp()}] CypherStack iniciando "
                    f"(dados: {data})\n")
        running = find_running_app(data, probe=probe)
        if running:
            _append_log(data / LOG_NAME,
                        f"[{_stamp()}] Já estava rodando em "
                        f"{running}; abrindo a janela.\n")
            _open_app_window(running, opener, data, show, env=env,
                             exists=exists, spawn=spawn,
                             startfile=startfile)
            return 0

        ready = data / READY_NAME
        for stale in (ready, data / STATE_NAME):
            try:
                stale.unlink()
            except OSError:
                pass
        command = desktop_command(data, ready)
        if spawn_child is None:
            log = (data / LOG_NAME).open("a", encoding="utf-8",
                                         buffering=1)
            # No console for the child either, whatever started us.
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            child = subprocess.Popen(
                command, stdout=log, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL, env=desktop_env(env),
                creationflags=flags)
        else:
            child = spawn_child(command, data, ready)
        url = wait_ready(ready, child, probe=probe)
        port = int(_LOOPBACK_RE.match(url).group(1))
        _append_log(data / LOG_NAME,
                    f"[{_stamp()}] Programa local respondendo em "
                    f"{url}\n")
        try:
            (data / STATE_NAME).write_text(
                json.dumps({"url": url, "port": port,
                            "pid": child.pid}),
                encoding="utf-8")
        except OSError:
            pass  # single-instance aid, never a launch gate
        started = time.monotonic()
        window = _open_app_window(url, opener, data, show, env=env,
                                  exists=exists, spawn=spawn,
                                  startfile=startfile)
        if not serve_forever:
            return 0
        try:
            if window is not None:
                window.wait()
                lived = time.monotonic() - started
                if lived < handoff_grace and child.poll() is None:
                    # Chromium handoff: the real window belongs to
                    # a profile process that was already alive.
                    # Keep serving it; the next click reuses this
                    # app, --stop and the installer can end it.
                    _append_log(
                        data / LOG_NAME,
                        f"[{_stamp()}] A janela foi entregue a um "
                        "processo já aberto; o programa local "
                        "continua rodando para ela.\n")
                    child.wait()
            else:
                child.wait()
        except KeyboardInterrupt:
            pass
        finally:
            _stop_child(child)
            for name in (STATE_NAME, READY_NAME):
                try:
                    (data / name).unlink()
                except OSError:
                    pass
        return 0
    except BaseException as exc:  # noqa: BLE001 - visible or nothing
        if isinstance(exc, KeyboardInterrupt):
            _stop_child(child)
            return 0
        _stop_child(child)
        return _fail(data, exc, show)


if __name__ == "__main__":
    raise SystemExit(main())
