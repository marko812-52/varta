"""Список вбудованих перевірок. Імпорт модуля реєструє перевірку (декоратор @register)."""

from sec_auditor.checks.dns import axfr, caa, dangling, dnssec, ns
from sec_auditor.checks.mail import dkim, dmarc, mx, smtp, spf, spoofing, transport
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
    "axfr",
    "caa",
    "content",
    "cookies",
    "cors",
    "dangling",
    "dkim",
    "dmarc",
    "dnssec",
    "exposure",
    "fingerprint",
    "headers",
    "https",
    "methods",
    "mx",
    "ns",
    "redirect",
    "reflection",
    "smtp",
    "spf",
    "spoofing",
    "sqli",
    "takeover",
    "tls",
    "tokens",
    "transport",
]
