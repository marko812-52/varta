"""Список вбудованих перевірок. Імпорт модуля реєструє перевірку (декоратор @register)."""

from sec_auditor.checks.mail import dmarc, spf
from sec_auditor.checks.web import cookies, headers, https, reflection, tls

__all__ = ["cookies", "dmarc", "headers", "https", "reflection", "spf", "tls"]
