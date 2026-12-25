"""Зведені локальні показники мережі Windows без активних мережевих запитів."""

import ctypes
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

_lock = threading.Lock()
_ERRORS = ("denied", "unknown", "unsupported", "timeout")
_KINDS = {
    6: "ethernet",
    62: "ethernet",
    69: "ethernet",
    117: "ethernet",
    23: "ppp",
    71: "wifi",
    131: "tunnel",
}
_AUTH = {
    0: "none",
    2: "open",
    3: "shared",
    4: "wpa",
    5: "wpa_psk",
    6: "wpa_none",
    7: "rsna",
    8: "rsna_psk",
    10: "wpa3_192",
    11: "sae",
    12: "owe",
    13: "wpa3",
}
_CIPHER = {
    0: "none",
    2: "wep",
    3: "wep",
    4: "wep",
    5: "tkip",
    6: "ccmp",
    7: "group",
    8: "group",
    10: "gcmp",
    11: "gcmp256",
}

# Параметри фіксовані. PowerShell передає лише числа та визначені стани.
_QUERY = r"""
$ErrorActionPreference = 'Stop'
$WarningPreference = $ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = "$PSHOME\Modules"
$result = @{}
function Read-Failure($failure) {
    if ($failure.CategoryInfo.Category -in @('PermissionDenied','SecurityError') -or
        $failure.Exception -is [System.UnauthorizedAccessException]) { return 'denied' }
    if ($failure.CategoryInfo.Category -eq 'OperationTimeout') { return 'timeout' }
    if ($failure.Exception -is [System.Management.Automation.CommandNotFoundException]) { return 'unsupported' }
    return 'unknown'
}
try {
    $total = $active = $split = 0
    $stateKnown = $splitKnown = $true
    Get-VpnConnection | ForEach-Object {
        $total++
        if ($_.ConnectionStatus -eq 'Connected') {
            $active++
            if ($_.SplitTunneling -isnot [bool]) { $splitKnown = $false }
            elseif ($_.SplitTunneling) { $split++ }
        } elseif ($_.ConnectionStatus -ne 'Disconnected') { $stateKnown = $false }
    }
    $result.vpn_total = $total
    $result.vpn_active = if ($stateKnown) { $active } else { 'unknown' }
    $result.vpn_split = if ($stateKnown -and $splitKnown) { $split } else { 'unknown' }
} catch { $result.vpn_total = $result.vpn_active = $result.vpn_split = Read-Failure $_ }

$indices = @{4=@{};6=@{}}
try {
    $total = $configured = $tunnels = 0
    [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object {
        $kind = [int]$_.NetworkInterfaceType
        if ([int]$_.OperationalStatus -eq 1 -and $kind -ne 24) {
            $total++
            if ($kind -eq 131) { $tunnels++ }
            $props = $_.GetIPProperties()
            if ($props.DnsAddresses.Count -gt 0) { $configured++ }
            try { $indices[4][[int]$props.GetIPv4Properties().Index] = $kind } catch {}
            try { $indices[6][[int]$props.GetIPv6Properties().Index] = $kind } catch {}
        }
    }
    $result.dns_total = $total
    $result.dns_configured = $configured
    $result.tunnel_up = $tunnels
} catch {
    $indices = @{4=@{};6=@{}}
    $result.dns_total = $result.dns_configured = $result.tunnel_up = Read-Failure $_
}
foreach ($family in @(4,6)) {
    $prefix = if ($family -eq 4) { '0.0.0.0/0' } else { '::/0' }
    $key = "route$family"
    try {
        $result[$key] = @(Get-NetRoute -DestinationPrefix $prefix -PolicyStore ActiveStore | ForEach-Object {
            if ($null -eq $_.InterfaceMetric -or $null -eq $_.RouteMetric) { throw 'metric' }
            @{kind=$indices[$family][[int]$_.InterfaceIndex];cost=([long]$_.InterfaceMetric + [long]$_.RouteMetric)}
        })
    } catch {
        if ($_.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound*') { $result[$key] = @() }
        else { $result[$key] = Read-Failure $_ }
    }
}
try {
    $primary = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile()
    if ($null -eq $primary) {
        $result.auth = $result.cipher = 'unknown'
    } elseif (!$primary.IsWlanConnectionProfile) {
        $result.auth = $result.cipher = 'not_wifi'
    } else {
        $security = $primary.NetworkSecuritySettings
        if ($null -eq $security.NetworkAuthenticationType -or $null -eq $security.NetworkEncryptionType) { throw 'state' }
        $result.auth = [int]$security.NetworkAuthenticationType
        $result.cipher = [int]$security.NetworkEncryptionType
    }
} catch { $result.auth = $result.cipher = Read-Failure $_ }
ConvertTo-Json -InputObject $result -Compress -Depth 4
"""


class _ProxyConfig(ctypes.Structure):
    _fields_ = [
        ("auto", ctypes.c_int),
        ("script", ctypes.c_void_p),
        ("manual", ctypes.c_void_p),
        ("bypass", ctypes.c_void_p),
    ]


def _proxy_flags() -> int | str:
    """Біти автовиявлення, сценарію та ручного проксі. Рядків не читаємо."""
    if sys.platform != "win32":
        return "unsupported"
    try:
        read = ctypes.WinDLL(
            "winhttp.dll", winmode=0x800, use_last_error=True
        ).WinHttpGetIEProxyConfigForCurrentUser
        read.argtypes = [ctypes.POINTER(_ProxyConfig)]
        read.restype = ctypes.c_int
        free = ctypes.WinDLL("kernel32.dll", winmode=0x800).GlobalFree
        free.argtypes = [ctypes.c_void_p]
        free.restype = ctypes.c_void_p
        config = _ProxyConfig()
        if not read(ctypes.byref(config)):
            return "denied" if ctypes.get_last_error() == 5 else "unknown"
        try:
            return int(bool(config.auto)) + 2 * bool(config.script) + 4 * bool(config.manual)
        finally:
            for address in (config.script, config.manual, config.bypass):
                if address:
                    free(address)
    except (OSError, AttributeError):
        return "unknown"


def _route(rows: Any) -> tuple[str, int | str]:
    if not isinstance(rows, list) or len(rows) > 4096:
        error = rows if rows in _ERRORS else "unknown"
        return error, error
    if not rows:
        return "none", 0
    costs: list[int] = []
    for row in rows:
        cost = row.get("cost") if isinstance(row, dict) else None
        if type(cost) is not int or not 0 <= cost < 2**33:
            return "unknown", "unknown"
        costs.append(cost)
    lowest = min(costs)
    if costs.count(lowest) > 1:
        return "tie", len(rows)
    kind = rows[costs.index(lowest)].get("kind")
    if type(kind) is not int or not 1 <= kind <= 65535 or kind == 24:
        return "unknown", len(rows)
    return _KINDS.get(kind, "other"), len(rows)


def _parse(raw: bytes) -> dict[str, str | int]:
    if len(raw) > 65536:
        raise ValueError
    data = json.loads(raw)
    if not isinstance(data, dict) or not any(
        key in data for key in ("vpn_total", "dns_total", "route4", "route6", "auth")
    ):
        raise ValueError
    result: dict[str, int | str] = {}
    for field, parent in (
        ("vpn_total", None),
        ("vpn_active", "vpn_total"),
        ("vpn_split", "vpn_active"),
        ("dns_total", None),
        ("dns_configured", "dns_total"),
        ("tunnel_up", "dns_total"),
    ):
        value = data.get(field)
        limit = result[parent] if parent else 65535
        if type(value) is int and type(limit) is int and 0 <= value <= limit:
            result[field] = value
        else:
            result[field] = value if value in _ERRORS else "unknown"
    for field in ("route4", "route6"):
        result[field], result[field + "_count"] = _route(data.get(field))
    for field, labels in (("auth", _AUTH), ("cipher", _CIPHER)):
        value = data.get(field)
        label = (
            value
            if value in _ERRORS or (value == "not_wifi" and data.get("auth") == data.get("cipher"))
            else "unknown"
        )
        result["wifi_" + field] = labels.get(value, "unknown") if type(value) is int else label
    return result


def _platform() -> str:
    if sys.platform != "win32":
        return "unsupported"
    return "windows" if sys.getwindowsversion().major == 10 else "version"


def network_snapshot() -> dict[str, str | int]:
    system = _platform()
    if system != "windows":
        return {"system": system}
    if not _lock.acquire(blocking=False):
        return {"system": "busy"}
    try:
        exe = Path(os.environ["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        process = subprocess.run(  # noqa: S603 — без введення користувача
            [str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _QUERY],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=12,
            check=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return {"system": system, **_parse(process.stdout), "proxy": _proxy_flags()}
    except subprocess.TimeoutExpired:
        return {"system": "timeout"}
    except PermissionError:
        return {"system": "denied"}
    except (OSError, subprocess.SubprocessError, KeyError, ValueError, RecursionError):
        return {"system": "unknown"}
    finally:
        _lock.release()
