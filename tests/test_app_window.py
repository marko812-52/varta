"""Вікно програми: вибір браузера, вільний порт, серцебиття і зупинка сервера після закриття."""

from __future__ import annotations

import io
import socket
import sys
import threading
from pathlib import Path
from typing import Any

import httpx
import pytest

from varta import app_window, desktop
from varta.app_window import (
    FIRST_BEAT_TIMEOUT_S,
    HEARTBEAT_STALE_S,
    PROCESS_GONE_STALE_S,
    WindowWatch,
    browser_command,
    find_app_browser,
)
from varta.config import Settings
from varta.ui.server import UiOptions, create_app

EDGE_X86 = r"C:\PF86\Microsoft\Edge\Application\msedge.exe"
CHROME = r"C:\PF\Google\Chrome\Application\chrome.exe"
WIN_ENV = {"ProgramFiles(x86)": r"C:\PF86", "ProgramFiles": r"C:\PF", "LOCALAPPDATA": r"C:\LA"}


def _never(_name: str) -> str | None:
    return None


# --- вибір браузера ----------------------------------------------------------------------


@pytest.mark.skipif(sys.platform != "win32", reason="шляхи Windows — лише на Windows")
def test_windows_prefers_edge() -> None:
    found = find_app_browser(
        platform="win32", env=WIN_ENV, is_file=lambda p: p in {EDGE_X86, CHROME}, which=_never
    )
    assert found == Path(EDGE_X86)


@pytest.mark.skipif(sys.platform != "win32", reason="шляхи Windows — лише на Windows")
def test_windows_falls_back_to_chrome() -> None:
    found = find_app_browser(
        platform="win32", env=WIN_ENV, is_file=lambda p: p == CHROME, which=_never
    )
    assert found == Path(CHROME)


def test_windows_uses_path_when_not_installed_in_standard_place() -> None:
    found = find_app_browser(
        platform="win32",
        env={},
        is_file=lambda _p: False,
        which=lambda n: rf"D:\b\{n}.exe" if n == "chrome" else None,
    )
    assert found == Path(r"D:\b\chrome.exe")


def test_no_app_browser_means_default_browser() -> None:
    assert (
        find_app_browser(platform="win32", env=WIN_ENV, is_file=lambda _p: False, which=_never)
        is None
    )
    assert (
        find_app_browser(platform="linux", env={}, is_file=lambda _p: False, which=_never) is None
    )


def test_linux_and_macos_candidates() -> None:
    linux = find_app_browser(
        platform="linux",
        env={},
        is_file=lambda _p: False,
        which=lambda n: f"/usr/bin/{n}" if n == "chromium" else None,
    )
    assert linux == Path("/usr/bin/chromium")
    mac_chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    assert find_app_browser(
        platform="darwin", env={}, is_file=lambda p: p == mac_chrome, which=_never
    ) == Path(mac_chrome)


def test_command_is_app_window_with_own_profile(tmp_path: Path) -> None:
    url = "http://127.0.0.1:5000/#token=abc"
    cmd = browser_command(Path("msedge.exe"), url, tmp_path / "profile")
    assert cmd[0] == "msedge.exe"
    assert f"--app={url}" in cmd
    assert f"--user-data-dir={tmp_path / 'profile'}" in cmd
    assert "--disable-background-mode" in cmd
    assert all(isinstance(part, str) for part in cmd)  # список аргументів, без оболонки


# --- коли вікно закрите -------------------------------------------------------------------


def test_page_still_loading_is_not_closed() -> None:
    watch = WindowWatch(started=0)
    assert not watch.window_closed(100, process_alive=True)
    assert not watch.browser_failed(100, process_alive=True)


def test_browser_that_never_answered_falls_back() -> None:
    watch = WindowWatch(started=0)
    assert not watch.browser_failed(FIRST_BEAT_TIMEOUT_S - 1, process_alive=False)
    assert watch.browser_failed(FIRST_BEAT_TIMEOUT_S + 1, process_alive=False)


def test_stale_heartbeat_means_closed() -> None:
    watch = WindowWatch(started=0)
    watch.beat(10)
    assert not watch.window_closed(10 + HEARTBEAT_STALE_S - 1, process_alive=True)
    assert watch.window_closed(10 + HEARTBEAT_STALE_S + 1, process_alive=True)


def test_browser_process_exit_needs_silence_too() -> None:
    watch = WindowWatch(started=0)
    watch.beat(10)
    assert not watch.window_closed(11, process_alive=True)
    assert not watch.window_closed(12, process_alive=False)  # Edge перезапустився, сторінка жива
    assert watch.window_closed(10 + PROCESS_GONE_STALE_S + 1, process_alive=False)


def test_restarted_browser_keeps_running_while_page_beats() -> None:
    """Edge передав вікно іншому процесу й вийшов — поки є серцебиття, працюємо."""
    watch = WindowWatch(started=0)
    for t in range(5, 60, 2):
        watch.beat(t)
        assert not watch.window_closed(t + 1, process_alive=False)
    assert watch.window_closed(59 + HEARTBEAT_STALE_S + 1, process_alive=True)


# --- сервер ---------------------------------------------------------------------------------


def test_each_app_gets_its_own_free_loopback_port(settings: Settings, tmp_path: Path) -> None:
    busy = socket.socket()
    busy.bind(("127.0.0.1", 0))
    try:
        apps = [desktop.DesktopApp(settings, tmp_path / f"d{i}.json") for i in range(2)]
        ports = {a.server.port for a in apps}
        assert busy.getsockname()[1] not in ports and len(ports) == 2 and 0 not in ports
        assert all(a.server.sock.getsockname()[0] == "127.0.0.1" for a in apps)
    finally:
        busy.close()
        for a in apps:
            a.server.sock.close()


async def test_heartbeat_endpoint(settings: Settings) -> None:
    beats: list[int] = []
    for options, expected in (
        (UiOptions(on_heartbeat=lambda: beats.append(1)), 200),
        (UiOptions(), 404),
    ):
        app = create_app(settings, token="t", options=options)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8765",
            headers={"x-session-token": "t"},
        ) as client:
            assert (await client.post("/api/heartbeat")).status_code == expected
            state = (await client.get("/api/state")).json()
            assert state["heartbeat"] is (expected == 200)
            assert (
                await client.post("/api/heartbeat", headers={"x-session-token": "bad"})
            ).status_code == 401
    assert beats == [1]


class FakeBrowser:
    """Процес браузера: живий, доки тест не «закриє вікно»."""

    def __init__(self) -> None:
        self.closed = threading.Event()
        self.terminated = False

    def poll(self) -> int | None:
        return 0 if self.closed.is_set() else None

    def terminate(self) -> None:
        self.terminated = True


def test_closing_window_stops_server(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    browser = FakeBrowser()
    launched: list[list[str]] = []

    def fake_launch(cmd: list[str]) -> Any:
        launched.append(cmd)
        return browser

    monkeypatch.setattr(desktop, "launch", fake_launch)
    monkeypatch.setattr(desktop, "run_tray", lambda _app: False)
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    runtime = tmp_path / "desktop.json"
    app = desktop.DesktopApp(settings, runtime, browser=Path("msedge.exe"), profile=tmp_path / "p")
    result: list[int] = []
    runner = threading.Thread(target=lambda: result.append(app.run()), daemon=True)
    runner.start()
    for _ in range(100):
        if runtime.exists() and launched:
            break
        threading.Event().wait(0.05)
    assert launched and launched[0][1].startswith("--app=http://127.0.0.1:")
    assert app.watch is not None
    app.watch.beat()  # сторінка відкрилась
    threading.Event().wait(1.2)
    assert runner.is_alive()
    browser.closed.set()  # користувач закрив вікно: процес вийшов, серцебиття більше немає
    runner.join(15)
    assert not runner.is_alive() and result == [0]
    assert not runtime.exists()  # файл стану прибрано — наступний запуск стартує заново


def test_no_window_flag_skips_app_browser(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("VARTA_HOME", str(tmp_path))
    seen: dict[str, Any] = {}

    class FakeApp:
        def __init__(self, *_a: Any, browser: Path | None = None, **_k: Any) -> None:
            seen["browser"] = browser

        def run(self) -> int:
            return 0

    monkeypatch.setattr(desktop, "DesktopApp", FakeApp)
    monkeypatch.setattr(desktop, "find_app_browser", lambda: pytest.fail("не мав шукати браузер"))
    monkeypatch.setattr(desktop, "_setup_logging", lambda home: home / "x.log")
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)
    with pytest.raises(SystemExit) as stop:
        desktop.main(["--no-window"])
    assert stop.value.code == 0 and seen["browser"] is None


def test_resume_after_sleep_allows_a_real_heartbeat() -> None:
    watch = WindowWatch(started=0)
    watch.beat(1)
    assert not watch.poll_closed(2, True)
    assert not watch.poll_closed(3602, True)
    assert not watch.page_open(3602)  # пауза сама собою не підтверджує зв'язок
    watch.beat(3603)
    for second in range(3603, 3603 + HEARTBEAT_STALE_S):
        assert not watch.poll_closed(second, True)
    assert watch.poll_closed(3604 + HEARTBEAT_STALE_S, True)
    assert watch.poll_closed(7200, False)


def test_module_has_no_heavy_dependencies() -> None:
    source = Path(app_window.__file__).read_text(encoding="utf-8")
    assert "webview" not in source and "import PyQt" not in source


# --- другий запуск -------------------------------------------------------------------------


def test_second_launch_focuses_open_window(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Вікно відкрите й сторінка жива — другий запуск отримує pid і нового вікна не відкриває."""
    launches: list[list[str]] = []
    browser = FakeBrowser()
    browser.pid = 4242  # type: ignore[attr-defined]

    def fake_launch(cmd: list[str]) -> Any:
        launches.append(cmd)
        return browser

    monkeypatch.setattr(desktop, "launch", fake_launch)
    app = desktop.DesktopApp(
        settings, tmp_path / "d.json", browser=Path("msedge.exe"), profile=tmp_path / "p"
    )
    try:
        app.open_browser()
        assert app.watch is not None
        app.watch.beat()
        assert app.wake(False) == {"window_pid": 4242} and len(launches) == 1
        assert (
            app.wake(True) is None and len(launches) == 2
        )  # не вдалося вивести вперед — нове вікно
    finally:
        app.server.sock.close()


def test_wake_existing_asks_for_new_window_when_focus_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[bool] = []

    def fake_post(_data: Any, *, new_window: bool) -> dict[str, Any]:
        calls.append(new_window)
        return {"ok": True, "window_pid": 7}

    monkeypatch.setattr(desktop, "_post_wake", fake_post)
    path = tmp_path / "d.json"
    desktop.write_runtime(path, 1, "n")
    assert desktop.wake_existing(path, focus=lambda _pid: True) is True and calls == [False]
    calls.clear()
    assert desktop.wake_existing(path, focus=lambda _pid: False) is True and calls == [False, True]


def test_focus_window_is_harmless_without_windows() -> None:
    if sys.platform == "win32":
        assert app_window.focus_window(2**31 - 1) is False  # такого процесу немає — вікна теж
    else:
        assert app_window.focus_window(1) is False
