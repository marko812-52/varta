"""Гігієна залежностей: lock-файли, закріплені версії, хеші, джерела пакетів, скрипти встановлення."""

from __future__ import annotations

import asyncio

from sec_auditor.checks.base import Check, register
from sec_auditor.checks.code import file_evidence
from sec_auditor.code.deps import summary
from sec_auditor.code.hygiene import analyze
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Severity
from sec_auditor.targets import TargetKind


@register
class DependencyHygieneCheck(Check):
    id = "code.deps"
    name = "Залежності: lock-файли, версії й джерела пакетів"
    category = Category.CODE
    severity = Severity.HIGH
    target_kinds = frozenset({TargetKind.CODE})
    description = "з яких файлів і звідки встановлюються пакети та чи можна їх непомітно підмінити"
    why_safe = (
        "Лише читаю файли залежностей у вашій папці. Менеджери пакетів (pip, npm…) не запускаю, "
        "нічого не встановлюю й не змінюю."
    )
    codes = (
        "CODE-DEP-NO-LOCK",
        "CODE-DEP-UNPINNED",
        "CODE-DEP-NO-HASHES",
        "CODE-DEP-INTEGRITY-MISSING",
        "CODE-DEP-VCS",
        "CODE-DEP-VCS-UNPINNED",
        "CODE-DEP-HTTP-REGISTRY",
        "CODE-DEP-EXTRA-INDEX",
        "CODE-DEP-TLS-OFF",
        "CODE-DEP-INSTALL-SCRIPTS",
        "CODE-DEP-OWN-SCRIPTS",
        "CODE-DEP-DEPRECATED",
    )

    async def run(self, ctx: CheckContext) -> None:
        env = ctx.code
        ctx.step("Шукаю файли залежностей (requirements.txt, package.json, go.mod…)")
        inventory = await env.inventory()
        for problem in inventory.problems:
            ctx.limit(problem)
        for note in env.tree.stats.limits():
            ctx.limit(note)
        if not inventory.manifests:
            ctx.ok("Файлів залежностей не знайдено — сторонніх пакетів, схоже, немає")
            return
        counts = summary(inventory)
        if counts:
            listed = ", ".join(f"{eco}: {n}" for eco, n in counts.items())
            ctx.ok(
                f"Знайдено пакетів з точними версіями — {listed} (файлів: {len(inventory.manifests)})"
            )
        issues = await asyncio.to_thread(analyze, inventory, env.tree)
        found = {issue.code for issue in issues}
        for issue in issues:
            ctx.add(
                issue.code,
                location=issue.location,
                evidence=[file_evidence(issue.location, issue.summary, issue.extra)],
                params=issue.params,
                key=issue.key,
            )
        if "CODE-DEP-NO-LOCK" not in found:
            ctx.ok(
                "Для кожного файлу залежностей є lock-файл — версії однакові на всіх комп'ютерах"
            )
        if not found & {"CODE-DEP-HTTP-REGISTRY", "CODE-DEP-TLS-OFF"}:
            ctx.ok("Пакети завантажуються лише через HTTPS з перевіркою сертифіката")
        if not found & {"CODE-DEP-VCS", "CODE-DEP-VCS-UNPINNED"}:
            ctx.ok("Усі пакети — з реєстрів, без git-гілок і прямих адрес")
