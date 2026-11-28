"""Список вбудованих перевірок. Імпорт модуля реєструє перевірку (декоратор @register)."""

from sec_auditor.checks.mail import dmarc, spf
from sec_auditor.checks.web import (
    content,
    cookies,
    cors,
    exposure,
    fingerprint,
    headers,
    https,
    methods,
    redirect,
    reflection,
    sqli,
    takeover,
    tls,
    tokens,
)

__all__ = [
    "content",
    "cookies",
    "cors",
    "dmarc",
    "exposure",
    "fingerprint",
    "headers",
    "https",
    "methods",
    "redirect",
    "reflection",
    "spf",
    "sqli",
    "takeover",
    "tls",
    "tokens",
]
