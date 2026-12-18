"""Windowless launcher: own window, one instance, Portuguese errors.

Platform-neutral, with injected processes and probes: the desktop
child is a fake that writes the ready-file the backend contract
promises, Edge is staged present or absent, and the message box
is a list. The real Windows run (installer, shortcut, pythonw)
is proven under Wine at build time and recorded in
docs/RELEASE_WINDOWS.md; these tests pin the logic.
"""

import json

import pytest

from cypherstack import winlauncher as wl

URL = "http://127.0.0.1:49152/"


class FakeProc:
    def __init__(self, pid=4242, exits=False):
        self.pid = pid
        self.returncode = 0 if exits else None
        self.terminated = False

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.returncode = 0
        return 0

    def terminate(self):
        self.terminated = True
        self.returncode = 0

    def kill(self):
        self.returncode = -9


def _env(tmp_path):
    return {"CYPHERSTACK_DATA": str(tmp_path / "dados"),
            "ProgramFiles(x86)": r"C:\Program Files (x86)",
            "ProgramFiles": r"C:\Program Files"}


def _spawn_child_writing_ready(url=URL, proc=None):
    def spawn(command, data, ready):
        assert command[1:3] == ["-m", "cypherstack.desktop"]
        # No --port at all: the desktop owns the stable per-folder
        # origin the browser-storage identity lives under.
        assert "--port" not in command
        assert command[command.index("--host") + 1] == "127.0.0.1"
        ready.write_text(json.dumps({"url": url, "port": 49152}),
                         encoding="utf-8")
        return proc or FakeProc()
    return spawn


def test_data_dir_is_per_user_with_override(tmp_path):
    assert wl.data_dir({"LOCALAPPDATA": r"C:\Users\a\AppData\Local"}) \
        .name == "CypherStack"
    assert wl.data_dir(_env(tmp_path)) == tmp_path / "dados"


def test_fresh_launch_opens_own_edge_window_and_records_state(tmp_path):
    windows, boxes = [], []

    def spawn_window(command):
        windows.append(command)
        return FakeProc(pid=777)

    code = wl.main(
        [], env=_env(tmp_path), probe=lambda url, timeout=1.5: True,
        spawn_child=_spawn_child_writing_ready(),
        exists=lambda path: "msedge.exe" in path,
        spawn=spawn_window, show=lambda t, x: boxes.append(x),
        opener=lambda url: pytest.fail("browser is not the product"),
        serve_forever=False)
    assert code == 0 and boxes == []
    (command,) = windows
    assert f"--app={URL}" in command
    assert any(a.startswith("--user-data-dir=")
               and a.endswith("cypherstack-janela") for a in command)
    state = json.loads((tmp_path / "dados" / wl.STATE_NAME)
                       .read_text(encoding="utf-8"))
    assert state == {"url": URL, "port": 49152, "pid": 4242}


def test_second_click_reuses_the_running_app(tmp_path):
    data = tmp_path / "dados"
    data.mkdir(parents=True)
    (data / wl.STATE_NAME).write_text(
        json.dumps({"url": URL, "port": 49152, "pid": 1}),
        encoding="utf-8")
    (data / wl.ORIGIN_NAME).write_text(
        json.dumps({"port": 49152, "instance": "mine"}),
        encoding="utf-8")
    windows = []
    code = wl.main(
        [], env=_env(tmp_path), probe=lambda url, timeout=1.5: True,
        fetch_instance=lambda url: "mine",
        spawn_child=lambda *a: pytest.fail("no second server"),
        exists=lambda path: True,
        spawn=lambda c: windows.append(c) or FakeProc(),
        show=lambda t, x: pytest.fail(x))
    assert code == 0
    assert f"--app={URL}" in windows[0]


def test_stale_state_never_counts(tmp_path):
    data = tmp_path / "dados"
    data.mkdir(parents=True)
    (data / wl.STATE_NAME).write_text(
        json.dumps({"url": URL, "port": 49152, "pid": 1}),
        encoding="utf-8")
    probes = iter([False, True, True])
    code = wl.main(
        [], env=_env(tmp_path),
        probe=lambda url, timeout=1.5: next(probes, True),
        spawn_child=_spawn_child_writing_ready(),
        exists=lambda path: True, spawn=lambda c: FakeProc(),
        show=lambda t, x: pytest.fail(x), serve_forever=False)
    assert code == 0  # a fresh app was started over the stale claim


def test_no_edge_falls_back_to_browser_and_logs_it(tmp_path):
    opened = []
    code = wl.main(
        [], env=_env(tmp_path), probe=lambda url, timeout=1.5: True,
        spawn_child=_spawn_child_writing_ready(),
        exists=lambda path: False, startfile=False,
        opener=lambda url: opened.append(url) or True,
        show=lambda t, x: pytest.fail(x), serve_forever=False)
    assert code == 0 and opened == [URL]
    log = (tmp_path / "dados" / wl.LOG_NAME).read_text(encoding="utf-8")
    assert "navegador padrão como reserva" in log


def test_dead_child_becomes_a_portuguese_box_never_a_traceback(tmp_path):
    boxes = []
    code = wl.main(
        [], env=_env(tmp_path), probe=lambda url, timeout=1.5: False,
        spawn_child=lambda c, d, r: FakeProc(exits=True),
        exists=lambda path: True, spawn=lambda c: FakeProc(),
        show=lambda t, x: boxes.append((t, x)))
    assert code == 1
    (title, text), = boxes
    assert title == "CypherStack"
    assert "não conseguiu iniciar" in text
    assert "Traceback" not in text
    log = (tmp_path / "dados" / wl.ERROR_LOG_NAME).read_text(
        encoding="utf-8")
    assert "encerrou antes de ficar pronto" in log


def test_non_loopback_ready_file_is_refused(tmp_path):
    boxes = []
    child = FakeProc()
    code = wl.main(
        [], env=_env(tmp_path), probe=lambda url, timeout=1.5: True,
        spawn_child=_spawn_child_writing_ready(
            url="http://203.0.113.9:8000/", proc=child),
        exists=lambda path: True,
        spawn=lambda c: pytest.fail("never open a network address"),
        show=lambda t, x: boxes.append(x))
    assert code == 1 and child.terminated


def test_closing_the_window_stops_the_app_and_cleans_state(tmp_path):
    child = FakeProc()
    window = FakeProc(pid=777)  # wait() returns: the window closed
    code = wl.main(
        [], env=_env(tmp_path), probe=lambda url, timeout=1.5: True,
        spawn_child=_spawn_child_writing_ready(proc=child),
        exists=lambda path: True, spawn=lambda c: window,
        show=lambda t, x: pytest.fail(x), handoff_grace=0.0)
    assert code == 0 and child.terminated
    assert not (tmp_path / "dados" / wl.STATE_NAME).exists()


def test_instant_window_exit_is_a_handoff_not_a_close(tmp_path):
    child = FakeProc()
    waited = []
    child.wait = lambda timeout=None: waited.append(True) or 0
    code = wl.main(
        [], env=_env(tmp_path), probe=lambda url, timeout=1.5: True,
        spawn_child=_spawn_child_writing_ready(proc=child),
        exists=lambda path: True, spawn=lambda c: FakeProc(),
        show=lambda t, x: pytest.fail(x), handoff_grace=3600.0)
    assert code == 0
    assert waited  # kept serving the handed-off window


def test_stop_ends_only_a_proven_running_app(tmp_path):
    data = tmp_path / "dados"
    data.mkdir(parents=True)
    (data / wl.STATE_NAME).write_text(
        json.dumps({"url": URL, "port": 49152, "pid": 4242}),
        encoding="utf-8")
    (data / wl.ORIGIN_NAME).write_text(
        json.dumps({"port": 49152, "instance": "mine"}),
        encoding="utf-8")
    killed = []
    assert wl.stop_running(data, probe=lambda u: False,
                           kill=killed.append,
                           fetch_instance=lambda u: "mine") is False
    # Answering like CypherStack is not proof: another instance
    # (or a foreign program) must never get the recorded pid killed.
    assert wl.stop_running(data, probe=lambda u: True,
                           kill=killed.append,
                           fetch_instance=lambda u: "other") is False
    assert killed == []
    assert wl.stop_running(data, probe=lambda u: True,
                           kill=killed.append,
                           fetch_instance=lambda u: "mine") is True
    assert killed == [4242]


def test_probe_refuses_non_loopback_without_touching_network():
    assert wl.probe_app("http://203.0.113.9:8000/") is False
    assert wl.probe_app("https://example.invalid/") is False


def test_web_dir_points_at_real_files_beside_the_app(tmp_path):
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "index.html").write_text("x", encoding="utf-8")
    env = wl.desktop_env({"CYPHERSTACK_INSTALL_DIR": str(tmp_path)})
    assert env["CYPHERSTACK_WEB_DIR"] == str(tmp_path / "web")
    chosen = wl.desktop_env({"CYPHERSTACK_INSTALL_DIR": str(tmp_path),
                             "CYPHERSTACK_WEB_DIR": "/meu"})
    assert chosen["CYPHERSTACK_WEB_DIR"] == "/meu"


def test_stable_origin_reuses_only_this_folders_instance(tmp_path):
    data = tmp_path / "dados"
    data.mkdir(parents=True)
    (data / wl.ORIGIN_NAME).write_text(
        json.dumps({"port": 23456, "instance": "mine"}),
        encoding="utf-8")
    assert wl.find_running_app(
        data, probe=lambda url, timeout=1.5: True,
        fetch_instance=lambda url: "mine") == "http://127.0.0.1:23456/"
    # Another program, or another folder's CypherStack, on that
    # port is never adopted.
    assert wl.find_running_app(
        data, probe=lambda url, timeout=1.5: True,
        fetch_instance=lambda url: "someone-else") is None
    assert wl.find_running_app(
        data, probe=lambda url, timeout=1.5: False,
        fetch_instance=lambda url: "mine") is None


def test_stable_port_refusal_reaches_the_person_verbatim(tmp_path):
    boxes = []
    reason = ("Outro programa está usando o endereço fixo do "
              "CypherStack neste computador (porta 23456).")

    def spawn_child(command, data, ready):
        ready.write_text(json.dumps({"error": reason}),
                         encoding="utf-8")
        return FakeProc(exits=True)

    code = wl.main(
        [], env=_env(tmp_path), probe=lambda url, timeout=1.5: False,
        spawn_child=spawn_child, exists=lambda path: True,
        spawn=lambda c: pytest.fail("no window without an app"),
        show=lambda t, x: boxes.append(x),
        opener=lambda url: pytest.fail("no browser either"))
    assert code == 1
    (text,) = boxes
    assert reason in text and "Traceback" not in text


def test_hostile_state_files_are_unusable_state_never_a_crash(tmp_path):
    # Origin/state/ready files are a few hundred bytes; a giant or
    # deeply nested file planted in the data folder must read as
    # "no usable state", bounded, never loaded whole or crashing
    # the launcher before the app can start.
    giant = tmp_path / "giant.json"
    giant.write_bytes(b'{"port": 1, "pad": "' + b"x" * (2 * 1024 * 1024) + b'"}')
    assert wl._read_json(giant) is None
    nested = tmp_path / "nested.json"
    nested.write_bytes(b'{"a":' + b"[" * 30000 + b"1"
                       + b"]" * 30000 + b"}")
    assert wl._read_json(nested) is None
    good = tmp_path / "good.json"
    good.write_text(json.dumps({"port": 23456, "instance": "mine"}),
                    encoding="utf-8")
    assert wl._read_json(good) == {"port": 23456, "instance": "mine"}
    assert wl._read_json(tmp_path / "missing.json") is None
