"""Спільні «зрізи» звіту для HTML-звіту і веб-інтерфейсу (щоб вони не розходились)."""

from __future__ import annotations

from sec_auditor.models import CheckStatus, ScanReport


def good_items(report: ScanReport) -> list[tuple[str, str]]:
    """(назва перевірки, що вже добре)."""
    return [(c.name, g) for c in report.checks for g in c.good]


def not_checked_items(report: ScanReport) -> list[tuple[str, str]]:
    """(назва перевірки, що саме не вдалося перевірити і чому)."""
    items = [
        (c.name, c.error or c.skipped_reason or "")
        for c in report.checks
        if c.status in (CheckStatus.ERROR, CheckStatus.SKIPPED)
    ]
    return items + [(c.name, limit) for c in report.checks for limit in c.limits]
