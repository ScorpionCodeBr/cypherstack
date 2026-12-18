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
state file never counts, and neither path trusts a page that
merely says "CypherStack": state file or stable origin
(``app-origin.json``), a running app is reused only on this
folder's stable port and only when the instance id it reports is
this folder's own — a foreign program squatting the port, or
another folder's CypherStack with another identity, is never
adopted (the state path used to skip that proof; 2026-12-17
rigorous-client review). If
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

import http.client
import json
import os
import re
import subprocess
import sys
import time
import traceback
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
# own application instead of another tab. It is IDENTITY, not
# cache: the reader keeps the private key, drafts and follows in
# this profile's local storage, scoped to the stable origin.
# Deleting it deletes the person — nothing here or in the
# installer may treat it as disposable, and backups of the data
# folder must include it (the key backup the reader offers is the
# other copy).
APP_PROFILE_NAME = "cypherstack-janela"
# Where Edge lives on a stock Windows install, relative to the
# Program Files roots. Both roots are probed: 64-bit Edge usually
# sits under "Program Files (x86)" for historical reasons.
_EDGE_RELATIVE = r"Microsoft\Edge\Application\msedge.exe"
# Only a loopback address the desktop itself announced is ever
# opened or probed; a tampered ready/state file cannot point the
# window at the network.
_LOOPBACK_RE = re.compile(r"^http://127\.0\.0\.1:(\d{1,5})(/.*)?$")
# Cold start grows with the store (every held text is loaded and
# verified before the ready file appears) and a slow, busy computer
# multiplies it; 60 s could declare a large, healthy library dead.
# Waiting longer costs a person whose app is truly stuck only time,
# and a child that exits is still reported at once.
READY_TIMEOUT = 120.0
# Origin/state/ready files hold a port, an instance id and a URL:
# a few hundred bytes each. This generous cap means a giant or
# deeply nested file planted in the data folder is simply "no
# usable state", never a memory load or a crash before the app
# can start.
MAX_STATE_BYTES = 64 * 1024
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


def _get_loopback(url: str, timeout: float) -> tuple[int, bytes] | None:
    """One direct loopback GET: no environment proxy, no redirect.

    urllib would honour ``http_proxy`` (a loopback probe handed to
    a proxy, or simply broken by one) and follow a redirect from
    whatever squats the port; the launcher only ever talks to
    127.0.0.1 itself.
    """
    match = _LOOPBACK_RE.match(url or "")
    if not match:
        return None
    conn = http.client.HTTPConnection(
        "127.0.0.1", int(match.group(1)), timeout=timeout)
    try:
        conn.request("GET", match.group(2) or "/",
                     headers={"User-Agent": "cypherstack-launcher",
                              "Connection": "close"})
        resp = conn.getresponse()
        return resp.status, resp.read(65536)
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        conn.close()


def probe_app(url: str, timeout: float = 1.5) -> bool:
    """True when ``url`` answers HTTP 200 like the local app.

    The body must also name CypherStack (the reader page title
    does), so a foreign local server that inherited a stale port
    never counts as this app. This is a liveness check, not proof
    of identity — reuse additionally demands the instance id.
    """
    answer = _get_loopback(url, timeout)
    return bool(answer and answer[0] == 200
                and "cypherstack" in answer[1].decode(
                    "utf-8", "replace").lower())

def _read_json(path: Path) -> dict | None:
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_STATE_BYTES + 1)
        if len(raw) > MAX_STATE_BYTES:
            return None
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        # RecursionError: json.loads recurses, so a file nested
        # tens of thousands deep fits the byte cap; it is unusable
        # state like any other corrupt file, never a crash.
        return None
    return data if isinstance(data, dict) else None


def _fetch_instance(url: str, timeout: float = 1.5) -> str | None:
    """Instance id a running app reports on /app/network, if any."""
    if not _LOOPBACK_RE.match(url or ""):
        return None
    answer = _get_loopback(url.rstrip("/") + "/app/network", timeout)
    if not answer or answer[0] != 200:
        return None
    try:
        data = json.loads(answer[1].decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    instance = data.get("instance") if isinstance(data, dict) else None
    return instance if isinstance(instance, str) and instance else None

def _persisted_origin(data: Path) -> tuple[int, str] | None:
    """This folder's (stable port, instance id), if it has one."""
    origin = _read_json(data / ORIGIN_NAME)
    if not origin:
        return None
    port, instance = origin.get("port"), origin.get("instance")
    if (isinstance(port, int) and not isinstance(port, bool)
            and 1024 <= port <= 65535
            and isinstance(instance, str) and instance):
        return port, instance
    return None


def find_running_app(data: Path, probe=probe_app,
                     fetch_instance=_fetch_instance) -> str | None:
    """URL of an already-running app for this data folder, if any.

    Both paths demand the same proof: this folder's stable port,
    answering like the app, reporting this folder's own instance
    id. The state file is only a hint that an app may be up — it
    used to be adopted on a page merely naming CypherStack, so a
    foreign program on the port (or another folder's app, another
    identity and store) was opened as if it were this one. With no
    persisted origin there is nothing to prove against and nothing
    is adopted: the desktop starts, chooses the origin, and
    refuses in plain Portuguese if the port it needs is held.
    """
    origin = _persisted_origin(data)
    if origin is None:
        return None
    port, instance = origin
    url = f"http://127.0.0.1:{port}/"
    state = _read_json(data / STATE_NAME)
    if state:
        named = str(state.get("url", ""))
        match = _LOOPBACK_RE.match(named)
        if not match or int(match.group(1)) != port:
            state = None  # a state file naming anywhere else is stale
    # State or no state, the proof is the live instance id.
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
                    executable: str | None = None,
                    env: dict | None = None) -> list[str]:
    """The fixed backend contract, on the folder's stable address.

    Deliberately no ``--port``: the desktop owns the stable origin
    (chosen once, persisted in the data folder, refused rather
    than moved when held), because the identity in browser
    storage lives under exactly that origin.

    ``CYPHERSTACK_TOR_PROXY`` (``127.0.0.1:9050``) is the installed
    app's Tor switch: the desktop has always accepted
    ``--tor-proxy``, but a person opening a shortcut has no command
    line, so without this variable an ``.onion`` peer could never
    be added in the installed app at all. Tor itself stays outside
    the app — the person runs it; the app only dials its SOCKS5
    port, and only for ``.onion`` peers they added.
    """
    command = [
        executable or sys.executable,
        "-m", "cypherstack.desktop",
        "--data", str(data),
        "--host", "127.0.0.1",
        "--ready-file", str(ready),
    ]
    tor_proxy = (os.environ if env is None else env).get(
        "CYPHERSTACK_TOR_PROXY", "").strip()
    if tor_proxy:
        command += ["--tor-proxy", tor_proxy]
    return command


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


def stop_running(data: Path, probe=probe_app, kill=None,
                 fetch_instance=_fetch_instance) -> bool:
    """``--stop``: end the app recorded for this data folder.

    The recorded pid is killed only when the address proves itself
    this folder's own app (stable port + instance id): a stale or
    planted state file must not turn ``--stop`` into killing an
    arbitrary process that inherited a pid.
    """
    state = _read_json(data / STATE_NAME)
    origin = _persisted_origin(data)
    if not state or origin is None:
        return False
    port, instance = origin
    url = str(state.get("url", ""))
    pid = state.get("pid")
    match = _LOOPBACK_RE.match(url)
    if not (match and int(match.group(1)) == port and probe(url)
            and fetch_instance(url) == instance
            and isinstance(pid, int) and not isinstance(pid, bool)
            and pid > 0):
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
         fetch_instance=_fetch_instance,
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
            stopped = stop_running(data, probe=probe,
                                   fetch_instance=fetch_instance)
            print("CypherStack parado." if stopped else
                  "Nenhum CypherStack rodando nesta pasta de dados.")
            return 0
        _append_log(data / LOG_NAME,
                    f"[{_stamp()}] CypherStack iniciando "
                    f"(dados: {data})\n")
        running = find_running_app(data, probe=probe,
                                   fetch_instance=fetch_instance)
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
        command = desktop_command(data, ready, env=env)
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
