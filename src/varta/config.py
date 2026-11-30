"""Налаштування програми.

Ліміти «захисту цілі» мають жорсткі верхні межі прямо в моделі (`le=...`): конфіг чи UI
можуть зробити скан ще обережнішим, але не агресивнішим.
"""

from __future__ import annotations

import re
from pathlib import Path

from pydantic import BaseModel, Field, field_validator

from varta import USER_AGENT
from varta.paths import default_dir, profile_dir

# Верхні межі з розділу 7 ТЗ. Змінюються лише в коді, а не в конфігу.
MAX_RATE_PER_HOST = 5.0
MAX_CONCURRENCY_PER_HOST = 4

# Поширені DKIM-селектори (Google Workspace, Microsoft 365, Mailchimp/Mandrill, Zoho, Proton,
# Fastmail, Amazon SES та типові назви). Перевіряються по черзі: QUICK — перші 4,
# STANDARD — перші 12, DEEP/MAX — усі. Свій список — `Settings.dkim_selectors` або
# `audit scan --dkim-selectors a,b`.
DEFAULT_DKIM_SELECTORS = (
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "s2",
    "dkim",
    "mail",
    "k2",
    "mxvault",
    "zoho",
    "protonmail",
    "fm1",
    "smtp",
    "mandrill",
    "sig1",
    "everlytickey1",
    "key1",
    "amazonses",
    # Додаткові: Fastmail (fm2, fm3, mesmtp), Proton Mail (protonmail2, protonmail3),
    # Zendesk (zendesk1, zendesk2). Назви взято з офіційної документації кожного сервісу.
    "fm2",
    "fm3",
    "mesmtp",
    "protonmail2",
    "protonmail3",
    "zendesk1",
    "zendesk2",
)
MAX_DKIM_SELECTORS = 40
_SELECTOR_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
# Нестандартні порти — лише для адрес цього комп'ютера (lab/), див. net/addr.py.
LOOPBACK_SERVICES = frozenset({"dns", "smtp"})


class Settings(BaseModel):
    reports_dir: Path = Field(default_factory=lambda: default_dir("reports"))
    # Письмові дозволи власників (у .gitignore: там персональні дані).
    permits_dir: Path = Field(default_factory=lambda: default_dir("permits"))
    # Службові дані перевірки коду (етап 5): згоди на онлайн-сервіси, офлайн-знімок бази OSV,
    # кеш записів OSV, сіль відбитків секретів. Самих секретів тут немає ніколи.
    data_dir: Path = Field(default_factory=lambda: default_dir("data"))
    # Ключ HMAC для відбитків секретів — у профілі користувача (див. paths.profile_dir), не в
    # поточній теці: запуск `audit code .` з теки проєкту не повинен класти ключ поруч із кодом.
    key_dir: Path = Field(default_factory=profile_dir)
    rate: float = Field(default=MAX_RATE_PER_HOST, gt=0, le=MAX_RATE_PER_HOST)
    concurrency: int = Field(default=MAX_CONCURRENCY_PER_HOST, ge=1, le=MAX_CONCURRENCY_PER_HOST)
    connect_timeout: float = Field(default=5.0, gt=0, le=30)
    read_timeout: float = Field(default=10.0, gt=0, le=60)
    check_timeout: float = Field(default=60.0, gt=0, le=600)
    max_body_bytes: int = Field(default=1_048_576, gt=0, le=10_485_760)
    user_agent: str = USER_AGENT
    # Резервні DNS-резолвери для незалежного другого спостереження («Підтверджено»).
    confirm_nameservers: list[str] = Field(default_factory=lambda: ["1.1.1.1", "9.9.9.9"])
    # Власні DNS-резолвери замість системних (`IP` або `IP:порт`), напр. lab/ на 127.0.0.1:15353.
    dns_servers: list[str] = Field(default_factory=list, max_length=4)
    # Порти служб на цьому комп'ютері (lab/): {"dns": 15353, "smtp": 2525}. До реальних
    # серверів завжди йдуть стандартні 53 і 25 — мережевий шар застосовує це лише до loopback.
    loopback_ports: dict[str, int] = Field(default_factory=dict)
    dkim_selectors: list[str] = Field(
        default_factory=lambda: list(DEFAULT_DKIM_SELECTORS), max_length=MAX_DKIM_SELECTORS
    )

    @field_validator("dns_servers", "confirm_nameservers")
    @classmethod
    def _servers(cls, value: list[str]) -> list[str]:
        from varta.net.dns import parse_server

        for server in value:
            parse_server(server)  # ValueError → pydantic покаже зрозумілу помилку
        return value

    @field_validator("loopback_ports")
    @classmethod
    def _ports(cls, value: dict[str, int]) -> dict[str, int]:
        for service, port in value.items():
            if service not in LOOPBACK_SERVICES:
                raise ValueError(f"невідома служба {service!r}: лише {sorted(LOOPBACK_SERVICES)}")
            if not 1 <= port <= 65535:
                raise ValueError(f"некоректний порт {port}")
        return value

    @field_validator("dkim_selectors")
    @classmethod
    def _selectors(cls, value: list[str]) -> list[str]:
        cleaned = [v.strip().lower() for v in value if v.strip()]
        for selector in cleaned:
            if not _SELECTOR_RE.match(selector):
                raise ValueError(f"некоректний DKIM-селектор {selector!r}")
        return list(dict.fromkeys(cleaned))

    @property
    def osv_db(self) -> Path:
        """Офлайн-індекс бази OSV (SQLite), який будує `audit deps update-db`."""
        return self.data_dir / "osv" / "osv.sqlite3"

    @property
    def stop_file(self) -> Path:
        """Якщо створити цей файл, усі скани зупиняться на наступному запиті."""
        return self.reports_dir / "STOP"

    @property
    def global_stop_file(self) -> Path:
        """Спільний stop-файл у профілі: `audit stop` зупиняє скани з будь-якою текою звітів."""
        from varta.paths import profile_dir

        return profile_dir() / "STOP"
