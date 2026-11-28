"""Передача зони (AXFR): чи віддає DNS-сервер домену всю зону будь-кому (SAFE-ACTIVE).

Відкрита передача зони — це «карта» інфраструктури: усі піддомени, внутрішні імена, адреси.
Перевіряємо лише сам факт і кількість записів; жоден запис не зберігається й не показується.

Лише NS-сервери, які явно вписані в дозвіл. NS стороннього DNS-провайдера (Cloudflare,
реєстратор) пропускаємо з приміткою «хост належить третій стороні, не входить у дозвіл».
"""

from __future__ import annotations

from sec_auditor.checks.base import Check, PlannedRequest, register
from sec_auditor.checks.mail.common import (
    MAX_NS_HOSTS,
    answer_evidence,
    connectable,
    has_mail_domain,
    host_addresses,
    mail_domain,
    ns_hosts,
    permission_note,
)
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Evidence, EvidenceLevel, Intensity, Mode, Severity
from sec_auditor.net.axfr import MAX_AXFR_RECORDS
from sec_auditor.targets import Target, TargetKind, mail_domain_for


@register
class AxfrCheck(Check):
    id = "dns.axfr"
    name = "AXFR — передача DNS-зони стороннім"
    category = Category.MAIL
    severity = Severity.MEDIUM
    mode = Mode.SAFE_ACTIVE
    min_intensity = Intensity.DEEP
    target_kinds = frozenset({TargetKind.MAIL_DOMAIN})
    description = "чи віддає DNS-сервер домену всю зону на запит будь-кого (AXFR)"
    why_safe = (
        "Один запит AXFR до кожного NS-сервера з дозволу. Записи зони лише рахую — не зберігаю "
        "й не показую; після 5000 записів з'єднання розриваю."
    )
    safe_proof = (
        "Доказ — сам факт, що сервер почав передачу зони, і кількість записів. Це запит на "
        "читання публічної за задумом служби; дані зони не зберігаються ніде (ні в звіті, ні в "
        "аудит-лозі), стан сервера не змінюється, обсяг обмежено MAX_AXFR_RECORDS."
    )
    codes = ("DNS-AXFR-ALLOWED",)

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host, target.kind):
            return []
        domain = mail_domain_for(target.host or "")
        return [
            PlannedRequest(
                "axfr",
                f"AXFR {domain} до NS-серверів, що є в дозволі (до {MAX_NS_HOSTS})",
                "чи дозволено передачу зони — лише лічильник записів",
            )
        ]

    async def run(self, ctx: CheckContext) -> None:
        domain = mail_domain(ctx)
        answer, hosts = await ns_hosts(ctx, domain)
        if not hosts:
            ctx.limit(f"AXFR: у {domain} немає власних NS-записів — це не окрема зона")
            return
        refused: list[str] = []
        for host in hosts[:MAX_NS_HOSTS]:
            note = permission_note(ctx, host, domain, "AXFR")
            if note is not None:
                ctx.limit(f"NS {note}")
                continue
            addresses, answers = await host_addresses(ctx, host, domain)
            candidates = connectable(host, addresses)
            if not candidates:
                ctx.limit(f"NS {host}: немає адреси, з якою дозволено з'єднатися — пропущено")
                continue
            ctx.step(f"Пробую AXFR {domain} на {host} (лише лічу записи)")
            result = await ctx.axfr(host, candidates[0], domain, "чи віддає сервер усю зону")
            if result.allowed:
                count = f"{result.records}+" if result.truncated else str(result.records)
                ctx.add(
                    "DNS-AXFR-ALLOWED",
                    location=f"{host} ({domain})",
                    evidence=[
                        answer_evidence(answer),
                        *(answer_evidence(a) for a in answers if a.ok),
                        Evidence(
                            source=result.source,
                            summary=(
                                f"AXFR {domain} @ {host} ({candidates[0]}): сервер віддав зону — "
                                f"{count} записів (самі записи не збережено)"
                            ),
                            request_ids=[result.request_id],
                        ),
                    ],
                    params={
                        "domain": domain,
                        "server": host,
                        "name": host,
                        "records": count,
                        "limit": MAX_AXFR_RECORDS,
                    },
                    level=EvidenceLevel.CONFIRMED,
                )
            elif result.status == "refused":
                refused.append(host)
            else:
                ctx.limit(f"AXFR {host}: {result.error or result.status}")
        if refused:
            ctx.ok(f"Передачу зони відхилено: {', '.join(refused)}")
