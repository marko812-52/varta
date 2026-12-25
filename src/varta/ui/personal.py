"""Лише локальний клієнт. Сюди не потрапляють тексти, адреси, фото чи паролі."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
from datetime import date
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from varta.ui.breaches import breach_routes
from varta.ui.device import device_snapshot
from varta.ui.network_status import network_snapshot

# Передаємо з PowerShell лише категорії. Номер інтерфейсу потрібен для з'єднання
# таблиць усередині процесу, назви адаптерів і мереж не запитуємо у відповіді.
_QUERY = r"""
$ErrorActionPreference = 'Stop'
$profiles = Get-NetConnectionProfile
$firewalls = @()
$adapters = @()
try { $firewalls = Get-NetFirewallProfile -PolicyStore ActiveStore } catch {}
try { $adapters = Get-NetAdapter -IncludeHidden } catch {}
$rows = foreach ($p in $profiles) {
    $category = [string]$p.NetworkCategory
    $name = if ($category -eq 'DomainAuthenticated') { 'Domain' } else { $category }
    $fw = $firewalls | Where-Object Name -eq $name
    $nic = $adapters | Where-Object ifIndex -eq $p.InterfaceIndex
    $kind = if ($nic.Virtual) { 'virtual' } elseif ($nic.InterfaceType -eq 71) { 'wifi' }
      elseif ($nic.InterfaceType -eq 6) { 'ethernet' } else { 'unknown' }
    [pscustomobject]@{ profile=$name; kind=$kind; firewall=[string]$fw.Enabled }
}
ConvertTo-Json -Compress -InputObject @($rows)
"""


def parse_profiles(raw: bytes) -> list[dict[str, str]]:
    items = json.loads(raw)
    if not isinstance(items, list):
        raise ValueError
    result = []
    for row in items[:64]:
        if not isinstance(row, dict):
            raise ValueError
        name, kind = row.get("profile"), row.get("kind")
        if name not in ("Domain", "Private", "Public"):
            name = "unknown"
        if kind not in ("ethernet", "wifi", "virtual"):
            kind = "unknown"
        fw = row.get("firewall")
        if name == "unknown" or fw not in ("True", "False"):
            fw = "unknown"
        result.append({"profile": name, "kind": kind, "firewall": fw})
    return result


_lock = threading.Lock()


def network() -> list[dict[str, str]]:
    if sys.platform != "win32" or not _lock.acquire(blocking=False):
        return []
    try:
        exe = Path(os.environ["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        data = subprocess.run(  # noqa: S603 — фіксований системний запит без аргументів від клієнта
            [str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _QUERY],
            timeout=10,
            check=True,
            capture_output=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        return parse_profiles(data.stdout)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):
        return []
    finally:
        _lock.release()


Item = Literal["mfa", "devices", "recovery", "breaches", "unique", "access", "backup"]


class Entry(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    status: Literal["done", "skip"]
    date: date


class Plan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: dict[Item, Entry] = Field(max_length=7)


async def validated_plan(request: Request) -> Plan:
    # Обмежуємо обсяг до розбору. Помилка валідації не має віддзеркалювати ввід.
    payload = bytearray()
    async for part in request.stream():
        if len(payload) + len(part) > 4096:
            raise HTTPException(413, "Завеликий план")
        payload.extend(part)
    try:
        return Plan.model_validate_json(payload)
    except ValidationError:
        raise HTTPException(422, "Некоректні позначки плану") from None


class Appearance(BaseModel):
    model_config = ConfigDict(extra="forbid")
    language: Literal["uk", "en"]
    theme: Literal["system", "light", "dark"]


def read_appearance(folder: Path) -> Appearance | None:
    try:
        with (folder / "appearance.json").open("rb") as file:
            raw = file.read(257)
            return Appearance.model_validate_json(raw) if len(raw) <= 256 else None
    except (OSError, ValidationError):
        return None


def _save(folder: Path, name: str, value: BaseModel) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=folder, delete=False) as file:
            temp = Path(file.name)
            file.write(value.model_dump_json().encode())
        temp.replace(folder / name)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def personal_routes(folder: Path) -> APIRouter:
    router = APIRouter(prefix="/api/personal")
    path = folder / "personal-plan.json"
    router.add_api_route("/network", network, methods=["POST"])
    router.add_api_route("/device", device_snapshot, methods=["POST"])
    router.add_api_route("/network-status", network_snapshot, methods=["POST"])
    router.include_router(breach_routes())

    @router.post("/appearance")
    def appearance(data: Appearance) -> bool:
        try:
            _save(folder, "appearance.json", data)
            return True
        except OSError:
            raise HTTPException(409, "Не вдалося зберегти оформлення") from None

    @router.get("/plan")
    def read_plan() -> Plan:
        try:
            with path.open("rb") as file:
                data = file.read(4097)
                if len(data) > 4096:
                    raise HTTPException(409, "Збережений план завеликий")
                return Plan.model_validate_json(data)
        except FileNotFoundError:
            return Plan(items={})
        except (OSError, ValidationError):
            raise HTTPException(409, "Не вдалося прочитати план") from None

    @router.post("/plan")
    def save_plan(plan: Annotated[Plan, Depends(validated_plan)]) -> bool:
        try:
            _save(folder, path.name, plan)
            return True
        except OSError:
            raise HTTPException(409, "Не вдалося зберегти план") from None

    @router.delete("/plan")
    def clear_plan() -> bool:
        try:
            path.unlink(missing_ok=True)
            return True
        except OSError:
            raise HTTPException(409, "Не вдалося видалити план") from None

    return router
