"""Синтетичні дані. Жодних звернень до справжньої мережі або налаштувань Windows."""

import ctypes
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from varta.ui import network_status as network


def _data(**changes: Any) -> bytes:
    fields = {
        "vpn_total": 3,
        "vpn_active": 2,
        "vpn_split": 1,
        "dns_total": 4,
        "dns_configured": 2,
        "tunnel_up": 1,
        "route4": [{"cost": 30, "kind": 6}, {"cost": 20, "kind": 23}],
        "route6": [{"cost": 40, "kind": 71}],
        "auth": 11,
        "cipher": 6,
    }
    return json.dumps(fields | changes).encode()


@pytest.mark.parametrize(
    ("rows", "expected"),
    [
        ([], ("none", 0)),
        ([{"cost": 10, "kind": 131}], ("tunnel", 1)),
        ([{"cost": 0, "kind": 6}], ("ethernet", 1)),
        ([{"cost": 5, "kind": 131}, {"cost": 5, "kind": 71}], ("tie", 2)),
        ([{"cost": 8, "kind": None}], ("unknown", 1)),
        ([{"cost": 8, "kind": 24}], ("unknown", 1)),
        ([{"cost": 8, "kind": 800}], ("other", 1)),
        ([{"cost": 1, "kind": 71}, {"kind": 6}], ("unknown", "unknown")),
        ([{"cost": -1}], ("unknown", "unknown")),
        ([{"cost": True}], ("unknown", "unknown")),
        ([{}] * 4097, ("unknown", "unknown")),
        ("denied", ("denied", "denied")),
        ("private", ("unknown", "unknown")),
        (None, ("unknown", "unknown")),
    ],
)
def test_route(rows: Any, expected: tuple[str, int | str]) -> None:
    assert network._route(rows) == expected


@pytest.mark.parametrize("raw", [b"{", b"[]", b"{}", b'{"private":1}', b" " * 65536 + _data()])
def test_malformed(raw: bytes) -> None:
    with pytest.raises(ValueError):
        network._parse(raw)


def test_redaction() -> None:
    result = network._parse(
        _data(
            auth="private",
            cipher={"private": 1},
            vpn_total=["private"],
            vpn_active=0,
            dns_total=True,
            dns_configured=1,
            route4=[{"cost": 0, "kind": "private"}],
            route6={"private": []},
            unexpected="private",
        )
    )
    assert "private" not in json.dumps(result)
    assert "unexpected" not in result
    assert result["route4_count"] == 1
    assert all(v == "unknown" for k, v in result.items() if k != "route4_count")


def test_consistent_counters() -> None:
    result = network._parse(_data(vpn_total=0, dns_configured=5, tunnel_up=-3))
    assert result["vpn_total"] == 0
    assert result["vpn_active"] == result["vpn_split"] == "unknown"
    assert result["dns_configured"] == result["tunnel_up"] == "unknown"
    result = network._parse(_data(vpn_split=3, auth="not_wifi", cipher="not_wifi"))
    assert result["vpn_split"] == "unknown"
    assert result["vpn_active"] == 2
    assert result["wifi_auth"] == result["wifi_cipher"] == "not_wifi"


@pytest.fixture
def windows(monkeypatch: pytest.MonkeyPatch) -> Mock:
    run = Mock(return_value=subprocess.CompletedProcess([], 0, _data()))
    monkeypatch.setattr(network, "_platform", lambda: "windows")
    monkeypatch.setenv("SYSTEMROOT", "mock")
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(network, "_proxy_flags", lambda: 5)
    return run


def test_local_query(windows: Mock) -> None:
    assert network.network_snapshot() == {
        "system": "windows",
        "vpn_total": 3,
        "vpn_active": 2,
        "vpn_split": 1,
        "tunnel_up": 1,
        "dns_total": 4,
        "dns_configured": 2,
        "proxy": 5,
        "route4": "ppp",
        "route4_count": 2,
        "route6": "wifi",
        "route6_count": 1,
        "wifi_auth": "sae",
        "wifi_cipher": "ccmp",
    }
    windows.assert_called_once()
    command = windows.call_args.args[0]
    assert command[1:] == ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", network._QUERY]
    assert windows.call_args.kwargs["timeout"] == 12
    assert windows.call_args.kwargs["stderr"] == subprocess.DEVNULL
    assert not windows.call_args.kwargs.get("shell")
    for token in (
        "SSID",
        "ProfileName",
        "ServerAddress",
        "GetPhysicalAddress",
        "NextHop",
        "Invoke-WebRequest",
        "Test-Connection",
        "Resolve-DnsName",
        "AllUserConnection",
    ):
        assert token.lower() not in network._QUERY.lower()


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (PermissionError("private"), "denied"),
        (subprocess.TimeoutExpired("private", 12), "timeout"),
        (subprocess.CalledProcessError(1, "private"), "unknown"),
        (OSError("private"), "unknown"),
    ],
)
def test_errors(windows: Mock, error: Exception, code: str) -> None:
    windows.side_effect = error
    assert network.network_snapshot() == {"system": code}
    assert not network._lock.locked()


def test_busy(windows: Mock) -> None:
    with network._lock:
        assert network.network_snapshot() == {"system": "busy"}
    windows.assert_not_called()


def test_unsupported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    assert network.network_snapshot() == {"system": "unsupported"}
    assert network._proxy_flags() == "unsupported"


def test_proxy_flags_free_memory(monkeypatch: pytest.MonkeyPatch) -> None:
    def read(pointer: Any) -> int:
        config = ctypes.cast(pointer, ctypes.POINTER(network._ProxyConfig)).contents
        config.auto, config.script, config.manual, config.bypass = 1, 10, 20, 30
        return 1

    dll = Mock()
    dll.WinHttpGetIEProxyConfigForCurrentUser.side_effect = read
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "WinDLL", Mock(return_value=dll), raising=False)
    assert network._proxy_flags() == 7
    assert [call.args[0] for call in dll.GlobalFree.call_args_list] == [10, 20, 30]
    dll.WinHttpGetIEProxyConfigForCurrentUser.side_effect = None
    dll.WinHttpGetIEProxyConfigForCurrentUser.return_value = 0
    monkeypatch.setattr(ctypes, "get_last_error", lambda: 5, raising=False)
    assert network._proxy_flags() == "denied"
    assert dll.GlobalFree.call_count == 3


@pytest.mark.skipif(sys.platform != "win32", reason="потрібен Windows PowerShell")
def test_windows_projection() -> None:
    """Виконуємо логіку самого сценарію з підміною чотирьох системних джерел."""
    mocks = r"""
function Get-VpnConnection {
    [pscustomobject]@{ConnectionStatus='Connected';SplitTunneling=$true;Name='private'}
    [pscustomobject]@{ConnectionStatus='Disconnected';SplitTunneling=$true;Name='private'}
}
function Get-NetRoute($DestinationPrefix, $PolicyStore) {
    if ($PolicyStore -ne 'ActiveStore') { throw 'unexpected policy' }
    if ($DestinationPrefix -eq '::/0') { return }
    if ($DestinationPrefix -ne '0.0.0.0/0') { throw 'unexpected prefix' }
    [pscustomobject]@{InterfaceIndex=9;InterfaceMetric=20;RouteMetric=1;NextHop='private'}
    [pscustomobject]@{InterfaceIndex=7;InterfaceMetric=2;RouteMetric=4;NextHop='private'}
}
function Get-MockInterfaces {
    $vpn = [pscustomobject]@{OperationalStatus=1;NetworkInterfaceType=131;Name='private'}
    $vpn | Add-Member ScriptMethod GetIPProperties {
        $settings = [pscustomobject]@{DnsAddresses=@('private')}
        $settings | Add-Member ScriptMethod GetIPv4Properties { [pscustomobject]@{Index=7} }
        $settings | Add-Member ScriptMethod GetIPv6Properties { [pscustomobject]@{Index=8} }
        $settings
    }
    $vpn
    [pscustomobject]@{OperationalStatus=2;NetworkInterfaceType=131}
    [pscustomobject]@{OperationalStatus=1;NetworkInterfaceType=24}
}
$mockPrimary = [pscustomobject]@{
    IsWlanConnectionProfile=$true
    NetworkSecuritySettings=@{NetworkAuthenticationType=8;NetworkEncryptionType=6}
    ProfileName='private'
}
"""
    interfaces = "[System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()"
    primary = (
        "[Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,"
        "ContentType=WindowsRuntime]::GetInternetConnectionProfile()"
    )
    assert network._QUERY.count(interfaces) == network._QUERY.count(primary) == 1
    query = network._QUERY.replace(interfaces, "Get-MockInterfaces").replace(
        primary, "$mockPrimary"
    )
    exe = Path(os.environ["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    process = subprocess.run(  # noqa: S603 — синтетичні об’єкти, фіксований сценарій
        [str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", mocks + query],
        check=True,
        timeout=12,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    assert b"private" not in process.stdout
    result = network._parse(process.stdout)
    assert result["vpn_total"] == 2
    assert result["vpn_active"] == result["vpn_split"] == 1
    assert result["tunnel_up"] == result["dns_total"] == result["dns_configured"] == 1
    assert result["route4"] == "tunnel"
    assert result["route4_count"] == 2
    assert result["route6"] == "none"
    assert result["wifi_auth"] == "rsna_psk"
    assert result["wifi_cipher"] == "ccmp"
