"""Спільне для поштових і DNS-перевірок.

Спільні запити (`shared_dns`) кешуються на рівні скану: SPF-запис домену читають і перевірка
SPF, і висновок «чи можна підробити лист», а MX — перевірки MX, SMTP і висячих CNAME.
Кожен такий запит іде один раз (ввічливість до DNS і менше витрат бюджету).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from varta.core.errors import CheckSkipped
from varta.engine.context import CheckContext
from varta.models import Evidence
from varta.net.addr import address_fits
from varta.net.base import RequestReason
from varta.net.dns import DnsAnswer
from varta.targets import (
    TargetKind,
    is_ip,
    mail_domain_for,
    normalize_host,
    organizational_domain,
)

MAX_MX_HOSTS = 5
MAX_NS_HOSTS = 4
THIRD_PARTY_NOTE = "хост належить третій стороні, не входить у дозвіл"
NOT_PERMITTED_NOTE = "хост не вказано в дозволі"


def has_mail_domain(host: str | None, kind: TargetKind | None = None) -> bool:
    """Поштові записи бувають лише в доменів, а не в IP-адрес чи `localhost`.

    `*.localhost` (наприклад, `lab.localhost` зі стенду lab/) — домен на цьому комп'ютері.
    Поштові перевірки для нього працюють лише тоді, коли користувач явно просить перевірити
    пошту й домен (TargetKind.MAIL_DOMAIN); для вебцілей на кшталт `app.localhost` — ні.
    """
    if not host or is_ip(host) or host == "localhost":
        return False
    if host.endswith(".localhost"):
        return kind is TargetKind.MAIL_DOMAIN
    return True


def mail_domain(ctx: CheckContext) -> str:
    host = ctx.host
    if not has_mail_domain(host, ctx.target.kind):
        raise CheckSkipped(
            "Поштові записи перевіряються для доменів, а не для IP-адрес чи localhost"
        )
    return mail_domain_for(host)


async def shared_dns(
    ctx: CheckContext, name: str, rdtype: str, why: str, *, public_metadata: bool = False
) -> DnsAnswer:
    """Пасивний DNS-запит, спільний для всіх перевірок скану (кешується)."""
    name = normalize_host(name)
    rdtype = rdtype.upper()

    async def load() -> DnsAnswer:
        return await ctx.scan.dns.query(
            name, rdtype, RequestReason("shared", why), public_metadata=public_metadata
        )

    return await ctx.scan.cached(f"dns:{rdtype}:{name}", load)


def txt_evidence(answer: DnsAnswer, keep: Callable[[str], bool]) -> Evidence:
    return Evidence(
        source=answer.source, summary=describe_txt(answer, keep), request_ids=[answer.request_id]
    )


def answer_evidence(answer: DnsAnswer, summary: str | None = None) -> Evidence:
    if summary is None:
        if answer.ok:
            shown = " | ".join(r[:200] for r in answer.records[:6])
            more = f" (+{len(answer.records) - 6})" if len(answer.records) > 6 else ""
            summary = f"DNS {answer.rdtype} {answer.name}: {shown}{more}"
        else:
            summary = f"DNS {answer.rdtype} {answer.name}: {_status_text(answer)}"
    return Evidence(source=answer.source, summary=summary, request_ids=[answer.request_id])


def _status_text(answer: DnsAnswer) -> str:
    return {
        "nxdomain": "такого імені немає (NXDOMAIN)",
        "nodata": "записів цього типу немає",
        "timeout": "сервер не відповів вчасно",
        "error": f"помилка ({answer.error})",
    }.get(answer.status, answer.status)


async def confirm_txt(
    ctx: CheckContext,
    name: str,
    predicate: Callable[[list[str]], bool],
    describe: Callable[[DnsAnswer], str],
    *,
    public_metadata: bool = False,
) -> Evidence | None:
    """Друге незалежне спостереження TXT через інший резолвер (для «Підтверджено»)."""
    return await confirm_dns(ctx, name, "TXT", predicate, describe, public_metadata=public_metadata)


async def confirm_dns(
    ctx: CheckContext,
    name: str,
    rdtype: str,
    predicate: Callable[[list[str]], bool],
    describe: Callable[[DnsAnswer], str] | None = None,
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
        rdtype,
        "незалежна перевірка через інший DNS-резолвер",
        via="secondary",
        public_metadata=public_metadata,
    )
    if not (answer.ok or answer.authoritative_empty):
        return None
    if not predicate(answer.records):
        return None
    summary = describe(answer) if describe else answer_evidence(answer).summary
    return Evidence(source=answer.source, summary=summary, request_ids=[answer.request_id])


def describe_txt(answer: DnsAnswer, keep: Callable[[str], bool]) -> str:
    if not answer.ok:
        return f"DNS TXT {answer.name}: {'домену немає' if answer.status == 'nxdomain' else 'записів немає'}"
    matching = [r for r in answer.records if keep(r)]
    if matching:
        return f"DNS TXT {answer.name}: " + " | ".join(r[:300] for r in matching)
    return f"DNS TXT {answer.name}: {len(answer.records)} записів, потрібного немає"


def parse_tags(record: str) -> dict[str, str]:
    """`v=DMARC1; p=reject` / `v=DKIM1; k=rsa; p=...` → словник тегів (перше значення виграє)."""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        key, sep, value = part.partition("=")
        if sep and key.strip():
            tags.setdefault(key.strip().lower(), value.strip())
    return tags


# --- MX і NS -------------------------------------------------------------------------


@dataclass(frozen=True)
class MxRecord:
    preference: int
    host: str  # "" — null MX («.», RFC 7505): домен не приймає пошту

    @property
    def is_null(self) -> bool:
        return self.host == ""


def parse_mx(records: list[str]) -> list[MxRecord]:
    result: list[MxRecord] = []
    for record in records:
        parts = record.split()
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        host = parts[1].rstrip(".").lower()
        result.append(MxRecord(int(parts[0]), host))
    return sorted(result, key=lambda m: (m.preference, m.host))


async def mx_records(ctx: CheckContext, domain: str) -> tuple[DnsAnswer, list[MxRecord]]:
    answer = await shared_dns(ctx, domain, "MX", "дізнатися поштові сервери домену (MX)")
    return answer, parse_mx(answer.records) if answer.ok else []


async def domain_takes_no_mail(ctx: CheckContext, domain: str) -> bool:
    """Домен точно не приймає пошту: MX відсутні (чи є лише «null MX»), і DNS відповів чітко.

    Помилка чи тайм-аут — не доказ, тож тоді повертаємо False й нічого не пом'якшуємо.
    """
    answer, mx = await mx_records(ctx, domain)
    if not (answer.ok or answer.authoritative_empty):
        return False
    return all(m.is_null for m in mx)


async def ns_hosts(ctx: CheckContext, domain: str) -> tuple[DnsAnswer, list[str]]:
    answer = await shared_dns(ctx, domain, "NS", "дізнатися DNS-сервери домену (NS)")
    hosts = sorted({r.rstrip(".").lower() for r in answer.records}) if answer.ok else []
    return answer, hosts


def in_zone(name: str, domain: str) -> bool:
    return name == domain or name.endswith(f".{domain}")


def third_party(host: str, domain: str) -> bool:
    """Хост іншої організації (`aspmx.l.google.com` для `example.com`)."""
    return organizational_domain(host) != organizational_domain(domain)


async def host_addresses(
    ctx: CheckContext, host: str, domain: str, *, ipv6: bool = True
) -> tuple[list[str], list[DnsAnswer]]:
    """A (і AAAA) для хоста з MX/NS-записів цілі. Сторонні імена — як публічні метадані."""
    metadata = not in_zone(host, domain)
    answers = [
        await shared_dns(
            ctx, host, "A", f"адреса сервера {host} (з записів домену)", public_metadata=metadata
        )
    ]
    if ipv6:
        answers.append(
            await shared_dns(
                ctx,
                host,
                "AAAA",
                f"IPv6-адреса сервера {host} (з записів домену)",
                public_metadata=metadata,
            )
        )
    addresses = [r.strip() for a in answers if a.ok for r in a.records]
    return addresses, answers


def connectable(host: str, addresses: list[str]) -> list[str]:
    """Адреси, з якими можна з'єднатися (клас адреси відповідає імені). IPv4 — першими."""
    fitting = [ip for ip in addresses if address_fits(host, ip)]
    return sorted(fitting, key=lambda ip: (":" in ip, ip))


def permission_note(ctx: CheckContext, host: str, domain: str, action: str) -> str | None:
    """None — хост явно в дозволі; інакше — примітка для звіту, чому його пропущено."""
    decision = ctx.active_permission(host)
    if decision.allowed:
        return None
    note = THIRD_PARTY_NOTE if third_party(host, domain) else NOT_PERMITTED_NOTE
    return f"{host}: {note} — {action} не виконувався"
