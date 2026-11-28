"""Ціль перевірки як абстракція (розділ 4 ТЗ).

Кожна перевірка декларує, які типи цілей підтримує (`Check.target_kinds`), тож
нові типи (Docker-образ, EXE) додаються без переписування старих перевірок.
"""

from __future__ import annotations

import ipaddress
import re
from enum import StrEnum
from urllib.parse import urlsplit

from pydantic import BaseModel


class TargetKind(StrEnum):
    WEB = "web"
    API = "api"
    CODE = "code"
    IMAGE = "image"
    HOST = "host"
    MAIL_DOMAIN = "mail_domain"

    @property
    def label(self) -> str:
        return {
            "web": "вебсайт",
            "api": "API",
            "code": "код проєкту",
            "image": "Docker-образ",
            "host": "комп'ютер",
            "mail_domain": "пошта і домен",
        }[self.value]


class HostClass(StrEnum):
    """Куди «дивиться» ціль — від цього залежить, чи потрібен дозвіл (розділ 2 ТЗ)."""

    LOCAL = "local"  # цей комп'ютер: localhost, 127.0.0.1, ::1
    PRIVATE = "private"  # приватні мережі (RFC1918 тощо)
    PUBLIC = "public"  # інтернет


class Target(BaseModel):
    kind: TargetKind
    raw: str  # як ввів користувач
    host: str | None = None
    port: int | None = None
    scheme: str | None = None  # якщо користувач явно вказав http:// чи https://
    path: str | None = None  # для коду й образів

    @property
    def display(self) -> str:
        if self.host:
            if self.port is None:
                return self.host
            return f"{self.host}:{self.port}"
        return self.path or self.raw

    def base_url(self, scheme: str) -> str:
        """Корінь сайту для заданої схеми: `https://example.com/`."""
        host = f"[{self.host}]" if self.host and ":" in self.host else self.host
        port = f":{self.port}" if self.port else ""
        return f"{scheme}://{host}{port}/"


# Мітка домену: літери/цифри/дефіс, без дефіса на краях, до 63 символів.
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

# Багаторівневі публічні суфікси, які трапляються найчастіше. Повний Public Suffix List
# довелося б завантажувати з мережі, тож для демо — короткий вбудований список.
_MULTI_LABEL_SUFFIXES = frozenset(
    {
        "com.ua",
        "org.ua",
        "net.ua",
        "edu.ua",
        "gov.ua",
        "in.ua",
        "kiev.ua",
        "kyiv.ua",
        "lviv.ua",
        "od.ua",
        "dp.ua",
        "kh.ua",
        "co.ua",
        "biz.ua",
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "com.br",
        "com.pl",
        "net.pl",
        "org.pl",
        "com.tr",
        "co.za",
        "com.cn",
        "co.in",
    }
)


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def normalize_host(host: str) -> str:
    """Нижній регістр, без крапки в кінці, кириличні домени — у punycode (xn--...)."""
    host = host.strip().rstrip(".").lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if is_ip(host):
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Некоректне доменне ім'я: {host}") from exc


def is_valid_hostname(host: str) -> bool:
    if is_ip(host) or host == "localhost":
        return True
    if len(host) > 253:
        return False
    labels = host.split(".")
    if len(labels) < 2 or labels[-1].isdigit():
        return False
    return all(_LABEL_RE.match(label) for label in labels)


def parse_web_target(text: str, kind: TargetKind = TargetKind.WEB) -> Target:
    """Розбирає `example.com`, `https://example.com/path`, `127.0.0.1:8000` у `Target`."""
    raw = text.strip()
    explicit_scheme = "://" in raw
    candidate = raw if explicit_scheme else f"https://{raw}"
    parts = urlsplit(candidate)
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"Підтримуються лише http:// і https://, а не «{parts.scheme}»")
    if not parts.hostname:
        raise ValueError(f"«{raw}» не схоже на адресу сайту")
    host = normalize_host(parts.hostname)
    if not is_valid_hostname(host):
        raise ValueError(f"«{raw}» не схоже на домен або IP-адресу")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"Некоректний порт у «{raw}»") from exc
    return Target(
        kind=kind,
        raw=raw,
        host=host,
        port=port,
        scheme=parts.scheme if explicit_scheme else None,
    )


def mail_domain_for(host: str) -> str:
    """Поштовий домен сайту: для `www.example.com` це `example.com`."""
    return host[4:] if host.startswith("www.") else host


def organizational_domain(host: str) -> str:
    """Організаційний домен (для DMARC): `shop.example.com.ua` → `example.com.ua`."""
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in _MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def classify_host(host: str) -> HostClass:
    """Чи ціль — цей комп'ютер, приватна мережа чи інтернет.

    Для доменних імен (крім localhost) повертаємо PUBLIC: куди насправді вказує DNS,
    з'ясовується під час скану, і для «автоматичного» дозволу цього недостатньо.
    """
    if host == "localhost" or host.endswith(".localhost"):
        return HostClass.LOCAL
    if is_ip(host):
        ip = ipaddress.ip_address(host)
        if ip.is_loopback:
            return HostClass.LOCAL
        if ip.is_private or ip.is_link_local:
            return HostClass.PRIVATE
    return HostClass.PUBLIC
