"""Згода на онлайн-сервіси для перевірки залежностей.

Перевірка коду — локальна. Але щоб дізнатися про **відомі вразливості** чи **дати релізів**
пакетів, програма може запитати публічну базу. Це зовнішній сервіс, тож:

* без записаної згоди жодного запиту туди немає (замість цього — офлайн-знімок або пропуск);
* перед згодою людина бачить, що саме буде надіслано: лише назви й версії пакетів;
* згода зберігається разом із SHA-256 тексту, який людина бачила. Змінився текст (наприклад,
  додали поле) — згоду буде запитано знову;
* відкликати можна будь-коли (`audit deps consent --revoke`, кнопка в «Налаштуваннях»);
  мережевий клієнт перевіряє згоду перед КОЖНИМ запитом, тож відкликання діє миттєво.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Головне попередження — дослівно з вимог до етапу 5.
WARNING = "Буде надіслано лише назви й версії пакетів, жодного коду і секретів."


@dataclass(frozen=True)
class Service:
    id: str
    name: str
    host: str
    sends: str
    purpose: str
    privacy: str


SERVICES: dict[str, Service] = {
    "osv": Service(
        id="osv",
        name="OSV.dev",
        host="api.osv.dev",
        sends="назва пакета, екосистема (PyPI, npm…) і версія",
        purpose="знайти відомі вразливості (CVE, GHSA) у ваших версіях пакетів",
        privacy="https://osv.dev — публічна база вразливостей від Google і спільноти OpenSSF",
    ),
    "depsdev": Service(
        id="depsdev",
        name="deps.dev (Open Source Insights)",
        host="api.deps.dev",
        sends="назва пакета й екосистема (версії порівнюються вже на вашому комп'ютері)",
        purpose="дізнатися дати випуску версій — щоб знайти давно не оновлювані пакети",
        privacy="https://deps.dev — публічний каталог пакетів від Google",
    ),
}


def consent_text(service_id: str) -> str:
    """Повний текст, який людина бачить перед згодою (той самий у CLI й інтерфейсі)."""
    s = SERVICES[service_id]
    return (
        f"⚠️ {WARNING}\n\n"
        f"Сервіс: {s.name} ({s.host}).\n"
        f"Навіщо: {s.purpose}.\n"
        f"Що надсилається: {s.sends}. Для приватних пакетів це означає, що {s.name} побачить "
        "їхні назви.\n"
        "Що НЕ надсилається ніколи: код, вміст файлів, шляхи на диску, назва папки проєкту, "
        "знайдені секрети, адреси приватних реєстрів.\n"
        f"Хто це: {s.privacy}.\n"
        "Кожен запит записується в аудит-лог скану. Відкликати згоду можна будь-коли; без неї "
        "працює офлайн-режим (локальний знімок бази, `audit deps update-db`)."
    )


def text_sha256(service_id: str) -> str:
    return hashlib.sha256(consent_text(service_id).encode("utf-8")).hexdigest()


class ConsentStore:
    def __init__(self, data_dir: Path) -> None:
        self.path = data_dir / "consents.json"

    def _load(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError, OSError):
            return {}
        return data if isinstance(data, dict) else {}

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)  # атомарно: файл не лишиться напівзаписаним

    def granted(self, service_id: str) -> bool:
        entry = self._load().get(service_id)
        return (
            isinstance(entry, dict)
            and entry.get("granted") is True
            and entry.get("text_sha256") == text_sha256(service_id)
        )

    def grant(self, service_id: str, *, via: str) -> dict[str, Any]:
        if service_id not in SERVICES:
            raise ValueError(f"невідомий сервіс {service_id!r}")
        data = self._load()
        entry = {
            "granted": True,
            "granted_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "via": via,  # "cli" | "ui"
            "text_sha256": text_sha256(service_id),
        }
        data[service_id] = entry
        self._save(data)
        return entry

    def revoke(self, service_id: str) -> None:
        data = self._load()
        data[service_id] = {
            "granted": False,
            "revoked_at": datetime.now(UTC).isoformat(timespec="seconds"),
        }
        self._save(data)

    def status(self) -> dict[str, dict[str, Any]]:
        data = self._load()
        result: dict[str, dict[str, Any]] = {}
        for sid, service in SERVICES.items():
            raw = data.get(sid)
            entry: dict[str, Any] = raw if isinstance(raw, dict) else {}
            result[sid] = {
                "name": service.name,
                "host": service.host,
                "granted": self.granted(sid),
                "granted_at": entry.get("granted_at") if self.granted(sid) else None,
                # Згоду давали, але текст відтоді змінився — треба погодитися ще раз.
                "outdated": bool(entry.get("granted")) and not self.granted(sid),
            }
        return result
