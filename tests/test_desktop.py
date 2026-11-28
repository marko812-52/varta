"""Пакування й запуск (етап 3): теки даних, застосунок для робочого столу, іконка, Docker-запобіжник."""

from __future__ import annotations

import io
import json
import socket
import sys
import threading
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sec_auditor import desktop, paths
from sec_auditor.cli import app as cli_app
from sec_auditor.config import Settings
from sec_auditor.ui import server as ui_server
from sec_auditor.ui.server import UiOptions, UiServer

# --- теки даних -----------------------------------------------------------------------


def test_cli_keeps_working_dir_without_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(paths.HOME_ENV, raising=False)
    assert paths.default_dir("reports") == Path("reports")
    assert paths.app_home() is None


def test_env_home_wins(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(paths.HOME_ENV, str(tmp_path))
    assert paths.default_dir("permits") == tmp_path / "permits"
    assert paths.app_home(desktop=True) == tmp_path
    assert Settings().reports_dir == tmp_path / "reports"


@pytest.mark.parametrize(
    ("platform", "env", "expected"),
    [
        (
            "win32",
            {"LOCALAPPDATA": "C:/Users/u/AppData/Local"},
            "C:/Users/u/AppData/Local/sec-auditor",
        ),
        ("linux", {"XDG_DATA_HOME": "/home/u/.data"}, "/home/u/.data/sec-auditor"),
    ],
)
def test_user_data_dir_per_platform(
    monkeypatch: pytest.MonkeyPatch, platform: str, env: dict[str, str], expected: str
) -> None:
    monkeypatch.setattr(paths.sys, "platform", platform)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert paths.user_data_dir() == Path(expected)


def test_desktop_app_uses_user_data_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(paths.HOME_ENV, raising=False)
    monkeypatch.setattr(paths, "user_data_dir", lambda: Path("/data/sec-auditor"))
    assert paths.default_dir("reports", desktop=True) == Path("/data/sec-auditor/reports")


# --- один екземпляр і файл стану ---------------------------------------------------------


def test_runtime_file_has_no_session_token(tmp_path: Path) -> None:
    path = tmp_path / "desktop.json"
    desktop.write_runtime(path, 12345, "nonce-1")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert set(data) == {"pid", "port", "nonce", "version"}  # токена сесії тут немає й не буде
    assert desktop.read_runtime(path) == data


def test_runtime_file_is_removed_only_by_its_owner(tmp_path: Path) -> None:
    path = tmp_path / "desktop.json"
    desktop.write_runtime(path, 1, "mine")
    desktop.remove_runtime(path, "someone-else")
    assert path.exists()
    desktop.remove_runtime(path, "mine")
    assert not path.exists()


@pytest.mark.parametrize("content", ["", "{", "[]", '{"port": "80", "nonce": "x"}', '{"port": 80}'])
def test_broken_runtime_file_is_ignored(tmp_path: Path, content: str) -> None:
    path = tmp_path / "desktop.json"
    path.write_text(content, encoding="utf-8")
    assert desktop.read_runtime(path) is None
    assert desktop.wake_existing(path) is False


def test_stale_runtime_file_does_not_block_start(tmp_path: Path) -> None:
    with socket.socket() as s:  # порт, на якому точно ніхто не слухає
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    path = tmp_path / "desktop.json"
    desktop.write_runtime(path, port, "nonce")
    assert desktop.wake_existing(path) is False


def test_second_launch_wakes_the_running_instance(settings: Settings, tmp_path: Path) -> None:
    """Справжній сервер у потоці, як у .exe: другий запуск лише просить відкрити вкладку."""
    woke = threading.Event()
    server = UiServer(
        settings, options=UiOptions(wake_nonce="n-1", on_wake=woke.set), quiet_logs=True
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(100):
            if server.started:
                break
            threading.Event().wait(0.05)
        assert server.started
        path = tmp_path / "desktop.json"
        desktop.write_runtime(path, server.port, "n-1")
        assert desktop.wake_existing(path) is True
        assert woke.wait(2)
        desktop.write_runtime(path, server.port, "wrong")
        assert desktop.wake_existing(path) is False
    finally:
        server.request_exit()
        thread.join(10)
    assert not thread.is_alive()


def test_windowed_exe_without_streams_does_not_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    desktop._ensure_streams()
    print("нікуди")  # у .exe без консолі це раніше падало б
    assert sys.stdout is not None and sys.stderr is not None
    sys.stdout.close()
    sys.stderr.close()


def test_console_fallback_stops_on_quit(settings: Settings, tmp_path: Path) -> None:
    app = desktop.DesktopApp(settings, tmp_path / "desktop.json")
    app.quit()
    out = io.StringIO()
    old = sys.stdout
    sys.stdout = out
    try:
        desktop.run_console(app)  # не блокує: вихід уже запитано
    finally:
        sys.stdout = old
    assert "#token=" in out.getvalue()
    app.server.sock.close()


# --- іконка ----------------------------------------------------------------------------


def test_icon_is_drawn_without_binary_files(tmp_path: Path) -> None:
    pytest.importorskip("PIL")
    from sec_auditor.icon import draw_icon, save_icons

    image = draw_icon(64)
    assert image.size == (64, 64) and image.mode == "RGBA"
    corner, shield = image.getpixel((0, 0)), image.getpixel((32, 10))
    assert isinstance(corner, tuple) and isinstance(shield, tuple)
    assert corner[3] == 0  # прозорий кут
    assert shield[:3] == (37, 99, 235)  # синій щит
    files = save_icons(tmp_path)
    assert files["ico"].stat().st_size > 1000 and files["png"].stat().st_size > 1000


# --- Docker: 0.0.0.0 лише всередині контейнера -------------------------------------------


def test_container_bind_is_refused_outside_container(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ui_server, "in_container", lambda: False)
    with pytest.raises(RuntimeError, match="контейнер"):
        UiServer(settings, options=UiOptions(container=True))


def test_cli_container_flag_is_refused_outside_container(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ui_server, "in_container", lambda: False)
    result = CliRunner().invoke(cli_app, ["ui", "--container", "--no-browser"])
    assert result.exit_code == 2
    assert "127.0.0.1" in result.output


def test_default_server_listens_on_loopback_only(settings: Settings) -> None:
    server = UiServer(settings)
    try:
        assert server.sock.getsockname()[0] == "127.0.0.1"
        assert server.url.startswith(f"http://127.0.0.1:{server.port}/#token=")
    finally:
        server.sock.close()
