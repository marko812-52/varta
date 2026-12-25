"""Окремий знімок стану засобів захисту Windows на вимогу, без ідентифікаторів."""

from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

_PROVIDERS = {"firewall": 1, "updates": 2, "antivirus": 4, "uac": 32}
_HEALTH = ("good", "unmonitored", "poor", "snoozed")
_FLAGS = ("realtime", "disk", "remote", "reboot", "secure_boot", "vbs", "memory_integrity")
_COUNTS = ("signature_age", "services_auto", "services_running")
_ERRORS = ("unknown", "denied", "unsupported", "timeout")
_lock = threading.Lock()

# Лише запити стану. Навіть помилки CIM не передаються за межі процесу.
_QUERY = r"""
$ErrorActionPreference = 'Stop'
$WarningPreference = $ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = "$PSHOME\Modules"
function Read-Failure($failure) {
    $native = [string]$failure.Exception.NativeErrorCode
    $wmi = $failure.Exception.ErrorData.error_Code
    if ($failure.CategoryInfo.Category -eq 'PermissionDenied' -or
        $failure.Exception -is [UnauthorizedAccessException] -or
        $native -eq 'AccessDenied' -or
        $wmi -in @(2147942405,2147749891) -or
        $failure.Exception.HResult -in @(-2147024891, -2147217405)) { return 'denied' }
    if ($failure.Exception -is [System.Management.Automation.CommandNotFoundException] -or
        $failure.Exception -is [System.NotSupportedException] -or
        $native -in @('InvalidNamespace','InvalidClass','NotSupported') -or
        $failure.Exception.HResult -eq -2147221164) { return 'unsupported' }
    if ($failure.CategoryInfo.Category -eq 'OperationTimeout' -or $wmi -eq 0x40004 -or
        $failure.Exception -is [System.TimeoutException]) { return 'timeout' }
    return 'unknown'
}
function Read-Indicator([scriptblock]$read) {
    try {
        $value = & $read
        if ($value -is [bool]) {
            if ($value) { return 'on' }
            return 'off'
        }
    } catch { return Read-Failure $_ }
    return 'unknown'
}
$result = [ordered]@{}
try {
    $mp = Get-MpComputerStatus
    $result.realtime = Read-Indicator { $mp.RealTimeProtectionEnabled }
    $result.signature_age = $mp.AntivirusSignatureAge
} catch {
    $result.realtime = $result.signature_age = Read-Failure $_
}
$result.disk = Read-Indicator {
    if ($env:SystemDrive -notmatch '^[A-Za-z]:$') { return }
    $volume = Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$env:SystemDrive'" -OperationTimeoutSec 3
    if ($null -eq $volume) { return }
    $info = Invoke-CimMethod -InputObject $volume -MethodName GetProtectionStatus -OperationTimeoutSec 3
    if ($info.ReturnValue -eq 0 -and $info.ProtectionStatus -in @(0,1)) {
        return ($info.ProtectionStatus -eq 1)
    }
}
$result.remote = Read-Indicator {
    $setting = Get-CimInstance -Namespace root/CIMV2/TerminalServices -ClassName Win32_TerminalServiceSetting -Property AllowTSConnections -OperationTimeoutSec 3
    if ($setting.AllowTSConnections -in @(0,1)) { return ($setting.AllowTSConnections -eq 1) }
}
ConvertTo-Json -InputObject $result -Compress
$result.reboot = Read-Indicator { (New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired }
$result.secure_boot = Read-Indicator {
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State'
    $state = (Get-ItemProperty -LiteralPath $key -Name UEFISecureBootEnabled).UEFISecureBootEnabled
    if ($state -is [int] -and $state -in @(0,1)) { return ($state -eq 1) }
}
try {
    $guard = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root/Microsoft/Windows/DeviceGuard -Property SecurityServicesRunning,VirtualizationBasedSecurityStatus -OperationTimeoutSec 3
    $state = $guard.VirtualizationBasedSecurityStatus
    $result.vbs = 'unknown'
    if ($state -in @(0,1,2)) { $result.vbs = @('off','inactive','on')[$state] }
    $result.memory_integrity = Read-Indicator {
        $services = @($guard.SecurityServicesRunning)
        if ($services.Count -eq 0 -or ($services.Count -gt 1 -and $services -contains 0)) { return }
        foreach ($service in $services) { if ($service -notin (0..7)) { return } }
        if ($services -contains 2 -and $state -ne 2) { return }
        return ($services -contains 2)
    }
} catch {
    $result.vbs = $result.memory_integrity = Read-Failure $_
}
ConvertTo-Json -InputObject $result -Compress
try {
    $running = 0
    $total = 0
    Get-CimInstance -ClassName Win32_Service -Property State -Filter "StartMode='Auto'" -OperationTimeoutSec 3 | ForEach-Object {
        if ($_.State -eq 'Running') { $running++ }
        if ($_.State -notin @('Running','Stopped','Start Pending','Stop Pending','Continue Pending','Pause Pending','Paused')) { throw 'state' }
        $total++
    }
    $result.services_auto = $total
    $result.services_running = $running
} catch {
    $result.services_auto = $result.services_running = Read-Failure $_
}
ConvertTo-Json -InputObject $result -Compress
"""


def _platform() -> str:
    if sys.platform != "win32":
        return "unsupported"
    if sys.getwindowsversion().major != 10:
        return "version"
    return "windows"


def _health(result: int, value: int) -> str:
    # S_FALSE означає, що служба недоступна, навіть якщо записано POOR.
    if result == -2147024891:
        return "denied"
    if result != 0 or not 0 <= value < len(_HEALTH):
        return "unknown"
    return _HEALTH[value]


def _providers() -> dict[str, str]:
    values = dict.fromkeys(_PROVIDERS, "unknown")
    if sys.platform == "win32":
        try:
            query = ctypes.WinDLL("wscapi.dll", winmode=0x800).WscGetSecurityProviderHealth
            query.restype = ctypes.c_long
            query.argtypes = [ctypes.c_ulong, ctypes.POINTER(ctypes.c_int)]
            for key, flag in _PROVIDERS.items():
                state = ctypes.c_int(-1)
                result = query(flag, ctypes.byref(state))
                values[key] = _health(result, state.value)
        except (OSError, AttributeError):
            pass
    return values


def _parse_flags(raw: bytes, *, missing: str = "unknown") -> dict[str, str]:
    if len(raw) > 1024:
        raise ValueError
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError
    values: dict[str, str] = {}
    for key in _FLAGS:
        value = data.get(key, missing)
        if value in ("on", "off", *_ERRORS) or (key == "vbs" and value == "inactive"):
            values[key] = value
        else:
            values[key] = "unknown"
    if values["memory_integrity"] == "on" and values["vbs"] != "on":
        values["memory_integrity"] = "unknown"
    age = data.get("signature_age", missing)
    values["signature_age"] = age if age in _ERRORS else "unknown"
    if type(age) is int and 0 <= age <= 65535:
        # MSFT_MpComputerStatus використовує 65535, коли оновлень ще не було.
        values["signature_age"] = "never" if age == 65535 else str(age)
    total, running = data.get("services_auto", missing), data.get("services_running", missing)
    if type(total) is int and type(running) is int and 0 <= running <= total <= 100_000:
        values["services_auto"] = str(total)
        values["services_running"] = str(running)
    else:
        error = total if total in _ERRORS and total == running else "unknown"
        values["services_auto"] = values["services_running"] = error
    return values


def _flags() -> dict[str, str]:
    try:
        exe = Path(os.environ["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        result = subprocess.run(  # noqa: S603 — фіксований локальний запит
            [str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _QUERY],
            timeout=12,
            check=True,
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return _parse_flags(result.stdout.rstrip().rpartition(b"\n")[2])
    except subprocess.TimeoutExpired as exc:
        reason = "timeout"
        # Залишаємо лише повний знімок, якщо процес устиг передати його до тайм-ауту.
        complete, newline, _ = (exc.stdout or b"").rpartition(b"\n")
        if newline:
            try:
                return _parse_flags(complete.rpartition(b"\n")[2], missing=reason)
            except (ValueError, RecursionError):
                pass
    except PermissionError:
        reason = "denied"
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, RecursionError):
        reason = "unknown"
    return dict.fromkeys((*_FLAGS, *_COUNTS), reason)


def _rdp_setting() -> str:
    """Лише конфігурація. Дозвіл у реєстрі не означає, що RDP доступний."""
    if sys.platform != "win32":
        return "unsupported"
    import winreg

    values: set[int] = set()
    for path in (
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services",
    ):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                value, kind = winreg.QueryValueEx(key, "fDenyTSConnections")
        except FileNotFoundError:
            continue
        except PermissionError:
            return "denied"
        except OSError:
            return "unknown"
        if kind != winreg.REG_DWORD or type(value) is not int or value not in (0, 1):
            return "unknown"
        values.add(value)
    if len(values) != 1:
        return "unknown" if values else "unsupported"
    return "off" if 1 in values else "on"


def device_snapshot() -> dict[str, str]:
    system = _platform()
    if system != "windows":
        return {"system": system}
    if not _lock.acquire(blocking=False):
        return {"system": "busy"}
    try:
        result = {"system": system, **_providers(), **_flags()}
        if result.get("remote") == "unsupported":
            result["remote"] = _rdp_setting()
            result["remote_source"] = "registry"
        return result
    finally:
        _lock.release()
