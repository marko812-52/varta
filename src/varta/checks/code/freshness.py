"""Давно не оновлювані пакети (deps.dev зі згоди) або дуже старі версії (офлайн, з uv.lock)."""

from __future__ import annotations

from datetime import UTC, datetime

from varta.checks.base import Check, register
from varta.checks.code import file_evidence
from varta.code.freshness import is_old_version, is_stale, years
from varta.core.errors import CheckSkipped
from varta.engine.context import CheckContext
from varta.models import Category, Evidence, Severity
from varta.targets import TargetKind


@register
class FreshnessCheck(Check):
    id = "code.freshness"
    name = "Давно не оновлювані пакети"
    category = Category.CODE
    severity = Severity.LOW
    target_kinds = frozenset({TargetKind.CODE})
    description = "чи не покинуті пакети, від яких залежить проєкт (немає нових версій роками)"
    why_safe = (
        "Офлайн — лише дати з вашого lock-файлу. Онлайн — лише зі згоди, і в deps.dev іде тільки "
        "назва пакета (без версії, без коду)."
    )
    codes = ("CODE-DEP-STALE", "CODE-DEP-OLD-VERSIONS")
    timeout_s = 300.0

    async def run(self, ctx: CheckContext) -> None:
        env = ctx.code
        inventory = await env.inventory()
        if not inventory.resolved():
            raise CheckSkipped("пакетів з точними версіями немає", applicable=False)
        online = env.freshness_client is not None
        ctx.step("Перевіряю дати релізів пакетів" + (" (deps.dev)" if online else " (офлайн)"))
        result = await env.freshness()
        for note in result.limits:
            ctx.limit(note)
        if not result.dates:
            raise CheckSkipped(
                "дат релізів немає: офлайн їх знає лише uv.lock; для інших — дозвольте deps.dev "
                "(`audit deps consent depsdev`)",
                applicable=online or bool(result.limits),
            )
        now = datetime.now(UTC)
        deps = {d.key: d for d in inventory.resolved()}
        stale = 0
        old: list[str] = []
        for key, dates in sorted(result.dates.items()):
            dep = deps.get(key)
            if dep is None:
                continue
            if is_stale(dates, now) and dates.latest is not None:
                stale += 1
                location = f"{dep.manifest}:{dep.line}" if dep.line else dep.manifest
                ctx.add(
                    "CODE-DEP-STALE",
                    location=location,
                    evidence=[
                        file_evidence(location, f"{dep.display} ({dep.ecosystem.value})"),
                        Evidence(
                            source="deps.dev",
                            summary=f"остання версія {dates.latest_version} — {dates.latest:%Y-%m-%d}",
                        ),
                    ],
                    params={
                        "package": dep.name,
                        "version": dep.version or "",
                        "ecosystem": dep.ecosystem.value,
                        "latest": dates.latest_version or "?",
                        "latest_date": f"{dates.latest:%Y-%m-%d}",
                        "age": years(now - dates.latest),
                    },
                    key=f"{dep.ecosystem.value}:{dep.name}",
                )
            elif not online and is_old_version(dates, now) and dates.used is not None:
                old.append(f"{dep.display} ({dates.used:%Y-%m-%d})")
        if old:
            manifest = sorted({deps[k].manifest for k in result.dates if k in deps})[0]
            ctx.add(
                "CODE-DEP-OLD-VERSIONS",
                location=manifest,
                evidence=[
                    file_evidence(
                        manifest, "дати завантаження версій з lock-файлу: " + ", ".join(old[:8])
                    )
                ],
                params={
                    "count": len(old),
                    "packages": ", ".join(old[:8]) + (" …" if len(old) > 8 else ""),
                },
            )
        if online and result.unknown:
            ctx.limit(
                f"deps.dev не повернув дат релізів для пакетів: {result.unknown} — їхню давність не перевірено"
            )
        if online and stale == 0 and result.checked:
            ctx.ok(
                f"Усі {result.checked} перевірених прямих залежностей мали релізи за останні два роки"
            )
        if not online:
            ctx.limit(
                "Офлайн видно лише дату ВАШОЇ версії (з uv.lock), а не останньої. Точніше — зі "
                "згодою на deps.dev"
            )
