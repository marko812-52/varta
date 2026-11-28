"""Спільне для поштових перевірок."""

from __future__ import annotations

from collections.abc import Callable

from sec_auditor.core.errors import CheckSkipped
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Evidence
from sec_auditor.net.dns import DnsAnswer
from sec_auditor.targets import is_ip, mail_domain_for


def has_mail_domain(host: str | None) -> bool:
    """Поштові записи (SPF, DMARC) бувають лише в доменів, а не в IP-адрес чи localhost."""
    return bool(host) and not (
        is_ip(host or "") or host == "localhost" or (host or "").endswith(".localhost")
    )


def mail_domain(ctx: CheckContext) -> str:
    host = ctx.host
    if not has_mail_domain(host):
        raise CheckSkipped(
            "Поштові записи перевіряються для доменів, а не для IP-адрес чи localhost"
        )
    return mail_domain_for(host)


async def confirm_txt(
    ctx: CheckContext,
    name: str,
    predicate: Callable[[list[str]], bool],
    describe: Callable[[DnsAnswer], str],
    *,
    public_metadata: bool = False,
) -> Evidence | None:
    """Друге незалежне спостереження через інший резолвер (для «Підтверджено»).

    Повертає доказ, лише якщо інший резолвер бачить те саме (predicate істинний).
    Якщо резолвер недоступний (корпоративна мережа блокує 1.1.1.1) — просто None.
    """
    if not ctx.has_secondary_dns:
        return None
    answer = await ctx.dns(
        name,
        "TXT",
        "незалежна перевірка через інший DNS-резолвер",
        via="secondary",
        public_metadata=public_metadata,
    )
    if not (answer.ok or answer.authoritative_empty):
        return None
    if not predicate(answer.records):
        return None
    return Evidence(source=answer.source, summary=describe(answer), request_ids=[answer.request_id])


def describe_txt(answer: DnsAnswer, keep: Callable[[str], bool]) -> str:
    if not answer.ok:
        return f"DNS TXT {answer.name}: {'домену немає' if answer.status == 'nxdomain' else 'записів немає'}"
    matching = [r for r in answer.records if keep(r)]
    if matching:
        return f"DNS TXT {answer.name}: " + " | ".join(r[:300] for r in matching)
    return f"DNS TXT {answer.name}: {len(answer.records)} записів, потрібного немає"
