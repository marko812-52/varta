"""Висячі CNAME піддоменів (кандидати на subdomain takeover) — лише рівень «Виявлено».

Перевіряємо невеликий фіксований список поширених піддоменів (`WELL_KNOWN`) і імена, які
називають власні записи домену (MX-сервери в зоні). Це не перебір: жодних словників на тисячі
слів, лише те, що типово існує в поштових і корпоративних доменах.

Якщо CNAME веде на зовнішній сервіс, а там такого ресурсу вже немає (NXDOMAIN), піддомен
«висить»: хтось інший може створити ресурс із тим самим ім'ям і показувати свій вміст на
вашому піддомені. Ми НЕ реєструємо й не «займаємо» нічого — тому й рівень лише «Виявлено»:
довести можливість захоплення можна тільки спробувавши, а це вже атака.
"""

from __future__ import annotations

from sec_auditor.checks.base import Check, PlannedRequest, register
from sec_auditor.checks.mail.common import (
    answer_evidence,
    has_mail_domain,
    in_zone,
    mail_domain,
    mx_records,
    shared_dns,
)
from sec_auditor.checks.web.takeover import provider_for
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Confidence, EvidenceLevel, Intensity, Severity
from sec_auditor.targets import Target, TargetKind, mail_domain_for

WELL_KNOWN = (
    "www",
    "mail",
    "webmail",
    "autodiscover",
    "autoconfig",
    "mta-sts",
    "smtp",
    "email",
    "shop",
    "blog",
    "help",
    "status",
    "docs",
)
MAX_NAMES = 20


@register
class DanglingDnsCheck(Check):
    id = "dns.dangling"
    name = "Висячі CNAME піддоменів"
    category = Category.MAIL
    severity = Severity.HIGH
    target_kinds = frozenset({TargetKind.MAIL_DOMAIN})
    min_intensity = Intensity.STANDARD
    description = "чи не вказують поширені піддомени на сторонні ресурси, яких уже не існує"
    why_safe = (
        f"DNS-запити CNAME і A для {len(WELL_KNOWN)} поширених піддоменів і MX-серверів домену. "
        "Нічого не реєструю й не займаю."
    )
    codes = ("DNS-DANGLING-CNAME",)

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host, target.kind):
            return []
        domain = mail_domain_for(target.host or "")
        return [
            PlannedRequest(
                "dns",
                f"DNS CNAME для {', '.join(WELL_KNOWN[:4])}… .{domain} (до {MAX_NAMES} імен)",
                "чи не висить CNAME",
            )
        ]

    async def run(self, ctx: CheckContext) -> None:
        domain = mail_domain(ctx)
        names = [domain, *(f"{label}.{domain}" for label in WELL_KNOWN)]
        _, mx = await mx_records(ctx, domain)
        names += [m.host for m in mx if not m.is_null and in_zone(m.host, domain)]
        names = list(dict.fromkeys(names))[:MAX_NAMES]
        ctx.step(f"Перевіряю CNAME {len(names)} піддоменів {domain}")
        clean: list[str] = []
        for name in names:
            cname = await shared_dns(ctx, name, "CNAME", f"куди вказує {name}")
            if not cname.ok or not cname.records:
                continue
            destination = cname.records[0].rstrip(".").lower()
            if in_zone(destination, domain):
                continue  # псевдонім усередині власної зони — не сторонній ресурс
            answer = await ctx.dns(name, "A", f"чи існує ресурс, на який вказує {name}")
            if answer.status != "nxdomain":
                clean.append(name)
                continue
            provider = provider_for(destination)
            ctx.add(
                "DNS-DANGLING-CNAME",
                location=name,
                evidence=[
                    answer_evidence(cname, f"{name} CNAME → {destination}"),
                    answer_evidence(answer, f"{name} A → NXDOMAIN: ресурсу {destination} немає"),
                ],
                params={
                    "host": name,
                    "destination": destination,
                    "provider": provider.name if provider else "сторонній сервіс",
                },
                confidence=Confidence.HIGH if provider else Confidence.MEDIUM,
                # Розділ 1 ТЗ + рішення етапу 4: без спроби зайняти ресурс — лише «Виявлено».
                level=EvidenceLevel.DETECTED,
            )
        if clean:
            ctx.ok(f"CNAME ведуть на робочі ресурси: {', '.join(clean)}")
        ctx.limit(
            f"Перевірено лише {len(names)} поширених імен — повного переліку піддоменів DNS не дає"
        )
