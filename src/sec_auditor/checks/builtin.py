"""Список вбудованих перевірок. Імпорт модуля реєструє перевірку (декоратор @register)."""

from sec_auditor.checks.mail import dmarc, spf
from sec_auditor.checks.web import cookies, headers, https, tls

__all__ = ["cookies", "dmarc", "headers", "https", "spf", "tls"]
