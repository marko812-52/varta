"""Фіксовані сигнали Windows. Тести не змінюють і не читають систему."""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from varta.config import Settings
from varta.ui import device
from varta.ui.server import create_app


@pytest.mark.parametrize(
    ("result", "value", "expected"),
    [
        (0, 0, "good"),
        (0, 1, "unmonitored"),
        (0, 2, "poor"),
        (0, 3, "snoozed"),
        (0, -1, "unknown"),
        (0, 10, "unknown"),
        (1, 2, "unknown"),
        (-2147024891, 0, "denied"),
        (-1, 0, "unknown"),
    ],
)
def test_wsc_health(result: int, value: int, expected: str) -> None:
    assert device._health(result, value) == expected


@pytest.mark.skipif(sys.platform != "win32", reason="Потрібен Windows")
@pytest.mark.parametrize(
    ("local", "policy", "expected"),
    [
        (1, None, "off"),
        (0, 0, "on"),
        (1, 0, "unknown"),
        (2, None, "unknown"),
        (None, None, "unsupported"),
        (1, -1, "denied"),
    ],
)
def test_rdp_registry_fallback(
    monkeypatch: pytest.MonkeyPatch, local: int | None, policy: int | None, expected: str
) -> None:
    import winreg
    from contextlib import nullcontext

    def read(path: str, name: str) -> tuple[int, int]:
        assert name == "fDenyTSConnections"
        value = local if path.startswith("SYSTEM") else policy
        if value is None:
            raise FileNotFoundError
        if value == -1:
            raise PermissionError
        return value, winreg.REG_DWORD

    monkeypatch.setattr(device, "_platform", lambda: "windows")
    monkeypatch.setattr(device, "_providers", dict)
    monkeypatch.setattr(device, "_flags", lambda: {"remote": "unsupported"})
    monkeypatch.setattr(winreg, "OpenKey", lambda root, path: nullcontext(path))
    monkeypatch.setattr(winreg, "QueryValueEx", read)
    assert device.device_snapshot() == {
        "system": "windows",
        "remote": expected,
        "remote_source": "registry",
    }
    monkeypatch.setattr(device, "_flags", lambda: {"remote": "denied"})
    assert device.device_snapshot() == {"system": "windows", "remote": "denied"}


def test_only_supported_flags() -> None:
    values = device._parse_flags(
        b'{"secret":"value","remote":"on","disk":true,"realtime":"private"}'
    )
    assert values.pop("remote") == "on"
    assert set(values) == {
        "realtime",
        "disk",
        "secure_boot",
        "reboot",
        "vbs",
        "memory_integrity",
        "signature_age",
        "services_auto",
        "services_running",
    }
    assert set(values.values()) == {"unknown"}
    for invalid in [b"[1]", b"{", b"{}" + b" " * 1024]:
        with pytest.raises(ValueError):
            device._parse_flags(invalid)


@pytest.mark.parametrize(
    ("days", "expected"),
    [
        (0, "0"),
        (45, "45"),
        (65535, "never"),
        (65534, "65534"),
        (65536, "unknown"),
        (-1, "unknown"),
        (True, "unknown"),
        ("4", "unknown"),
        (None, "unknown"),
        ("denied", "denied"),
    ],
)
def test_signature_age(days: object, expected: str) -> None:
    result = device._parse_flags(json.dumps({"signature_age": days}).encode())
    assert result["signature_age"] == expected


@pytest.mark.parametrize(
    ("total", "running", "expected"),
    [
        (120, 90, ("120", "90")),
        (0, 0, ("0", "0")),
        (3, 4, ("unknown", "unknown")),
        (5, True, ("unknown", "unknown")),
        (2, -1, ("unknown", "unknown")),
        ("denied", "denied", ("denied", "denied")),
        ("denied", 3, ("unknown", "unknown")),
    ],
)
def test_only_consistent_service_counts(
    total: object, running: object, expected: tuple[str, str]
) -> None:
    raw = json.dumps({"services_auto": total, "services_running": running}).encode()
    values = device._parse_flags(raw)
    assert (values["services_auto"], values["services_running"]) == expected


def test_vbs_is_distinct_from_memory_integrity() -> None:
    values = device._parse_flags(
        b'{"vbs":"inactive","memory_integrity":"on","disk":"inactive","reboot":"on"}'
    )
    assert values["vbs"] == "inactive"
    assert values["memory_integrity"] == values["disk"] == "unknown"
    assert values["reboot"] == "on"
    values = device._parse_flags(
        b'{"vbs":"on","memory_integrity":"off","secure_boot":"unsupported"}'
    )
    assert values["vbs"] == "on"
    assert values["memory_integrity"] == "off"
    assert values["secure_boot"] == "unsupported"


def test_timeout_keeps_completed_results(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(args: list[str], **kwargs: Any) -> None:
        assert args[1:5] == ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"]
        assert args[-1] == device._QUERY
        assert kwargs.get("shell") is not True
        raise subprocess.TimeoutExpired(
            "private",
            12,
            output=(
                b'{"realtime":"off"}\r\n{"realtime":"on","signature_age":4,"disk":"denied"}\r\n{"private"'
            ),
        )

    monkeypatch.setenv("SYSTEMROOT", "X:/Windows")
    monkeypatch.setattr(device.subprocess, "run", fail)
    result = device._flags()
    assert result.pop("realtime") == "on"
    assert result.pop("signature_age") == "4"
    assert result.pop("disk") == "denied"
    assert set(result.values()) == {"timeout"}


@pytest.mark.skipif(sys.platform != "win32", reason="Потрібен Windows PowerShell")
def test_windows_error_mapping() -> None:
    # Запускаємо тільки оголошення функцій із синтетичними записами помилок.
    functions, marker, _ = device._QUERY.partition("$result = [ordered]@{}")
    assert marker
    cases = """
    foreach ($code in @('AccessDenied','InvalidNamespace','InvalidClass','Failed')) {
        Read-Failure @{Exception = @{NativeErrorCode = $code}}
    }
    Read-Failure @{Exception = @{ErrorData = @{error_Code = 262148}}}
    Read-Failure @{Exception = @{ErrorData = @{error_Code = 2147749891}}}
    Read-Indicator { $false }
    Read-Indicator { $true }
    Read-Indicator { 'private' }
    """
    exe = Path(os.environ["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    result = subprocess.run(  # noqa: S603
        [str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", functions + cases],
        timeout=12,
        check=True,
        capture_output=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    assert result.stdout.splitlines() == [
        b"denied",
        b"unsupported",
        b"unsupported",
        b"unknown",
        b"timeout",
        b"denied",
        b"off",
        b"on",
        b"unknown",
    ]


@pytest.mark.parametrize(
    ("exc", "flag"),
    [
        (subprocess.TimeoutExpired("private", 12), "timeout"),
        (PermissionError("private"), "denied"),
        (OSError("private"), "unknown"),
    ],
)
def test_independent_sources(monkeypatch: pytest.MonkeyPatch, exc: Exception, flag: str) -> None:
    def fail(*args: Any, **kwargs: Any) -> None:
        assert kwargs["timeout"] == 12
        raise exc

    monkeypatch.setenv("SYSTEMROOT", "X:/Windows")
    monkeypatch.setattr(device, "_platform", lambda: "windows")
    monkeypatch.setattr(device, "_providers", lambda: {"antivirus": "good"})
    monkeypatch.setattr(device.subprocess, "run", fail)
    with device._lock:
        assert device.device_snapshot() == {"system": "busy"}
    for _ in range(2):
        result = device.device_snapshot()
        assert result.pop("system") == "windows"
        assert result.pop("antivirus") == "good"
        assert set(result) == {*device._FLAGS, *device._COUNTS}
        assert set(result.values()) == {flag}


async def test_device_is_local_and_explicit(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []

    def unsupported() -> str:
        calls.append(1)
        return "unsupported"

    monkeypatch.setattr(device, "_platform", unsupported)
    app = create_app(settings, token="session")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as c:
        path = "/api/personal/device"
        assert (await c.post(path)).status_code == 401
        c.headers["X-Session-Token"] = "session"
        assert (await c.post(path, headers={"Origin": "https://fake.test"})).status_code == 403
        assert (await c.get(path)).status_code == 405
        assert not calls
        assert (await c.post(path)).json() == {"system": "unsupported"}
        assert calls == [1]
