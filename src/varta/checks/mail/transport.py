"""Захист пошти «в дорозі» й бренд: MTA-STS (RFC 8461), TLS-RPT (RFC 8460), BIMI.

MTA-STS каже іншим поштовим серверам: «надсилайте мені листи лише через TLS із дійсним
сертифікатом». Без нього зловмисник між серверами може «вимкнути» STARTTLS і читати листи.
Політика лежить на `https://mta-sts.<домен>/.well-known/mta-sts.txt` — це єдина адреса поза
хостами цілі, яку scope дозволяє (лише цей файл, без редиректів: RFC 8461 §3.3 їх забороняє).

BIMI — логотип у поштових програмах. Сам логотип і сертифікат VMC лежать на сторонніх
серверах — їх не завантажуємо, лише читаємо запис і перевіряємо, чи DMARC достатньо суворий.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from varta.checks.base import Check, PlannedRequest, register
from varta.checks.mail.common import (
    answer_evidence,
    confirm_txt,
    describe_txt,
    has_mail_domain,
    mail_domain,
    mx_records,
    parse_tags,
    shared_dns,
    txt_evidence,
)
from varta.checks.mail.dmarc import is_dmarc, parse_dmarc
from varta.core.errors import CheckFailed
from varta.core.scope import mta_sts_url
from varta.engine.context import CheckContext
from varta.models import Category, Evidence, Intensity, Severity
from varta.targets import Target, TargetKind, mail_domain_for

MAX_POLICY_BYTES = 65_536  # RFC 8461 не задає ліміту; справжні політики — кілька сотень байтів
MIN_MAX_AGE = 86_400  # менше доби — політика майже не захищає (RFC радить тижні)


def is_sts(record: str) -> bool:
    return record.strip().lower().startswith("v=stsv1")


def is_tlsrpt(record: str) -> bool:
    return record.strip().lower().startswith("v=tlsrptv1")


def is_bimi(record: str) -> bool:
    return record.strip().lower().startswith("v=bimi1")


@dataclass
class StsPolicy:
    version: str | None = None
    mode: str | None = None
    max_age: int | None = None
    mx: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def parse_sts_policy(text: str) -> StsPolicy:
    """`version: STSv1` / `mode: enforce` / `mx: *.example.com` / `max_age: 604800`."""
    policy = StsPolicy()
    for line in text.splitlines()[:100]:
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip().lower(), value.strip()
        if key == "version":
            policy.version = value
        elif key == "mode":
            policy.mode = value.lower()
        elif key == "max_age":
            policy.max_age = int(value) if value.isdigit() else None
        elif key == "mx":
            policy.mx.append(value.lower().rstrip("."))
    if policy.version != "STSv1":
        policy.problems.append("немає рядка version: STSv1")
    if policy.mode not in ("enforce", "testing", "none"):
        policy.problems.append("mode має бути enforce, testing або none")
    if policy.max_age is None:
        policy.problems.append("немає коректного max_age")
    if policy.mode in ("enforce", "testing") and not policy.mx:
        policy.problems.append("немає жодного рядка mx:")
    return policy


def mx_matches(pattern: str, host: str) -> bool:
    """`*.example.com` покриває рівно один рівень: `mx1.example.com`, але не `a.b.example.com`."""
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and "." not in host[: -len(suffix)]
    return host == pattern


@register
class MtaStsCheck(Check):
    id = "mail.mta_sts"
    name = "MTA-STS — обов'язкове шифрування вхідної пошти"
    category = Category.MAIL
    severity = Severity.LOW
    target_kinds = frozenset({TargetKind.MAIL_DOMAIN})
    description = "чи вимагає домен від інших поштових серверів TLS під час доставки листів"
    why_safe = (
        "Читаю публічний DNS-запис _mta-sts і файл політики за стандартною адресою "
        "mta-sts.<домен>/.well-known/mta-sts.txt — той самий, що читає кожен поштовий сервер."
    )
    codes = ("MAIL-MTASTS-MISSING", "MAIL-MTASTS-WEAK", "MAIL-MTASTS-INVALID")

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host, target.kind):
            return []
        domain = mail_domain_for(target.host or "")
        return [
            PlannedRequest("dns", f"DNS TXT _mta-sts.{domain}", "чи оголошено MTA-STS"),
            PlannedRequest(
                "http", f"GET {mta_sts_url(domain)} (без редиректів)", "прочитати політику"
            ),
        ]

    async def run(self, ctx: CheckContext) -> None:
        domain = mail_domain(ctx)
        name = f"_mta-sts.{domain}"
        ctx.step(f"Шукаю політику MTA-STS {name}")
        answer = await ctx.dns(name, "TXT", "чи оголошено MTA-STS")
        if answer.status in ("timeout", "error"):
            raise CheckFailed(f"не вдалося отримати {name}: {answer.error}")
        records = [r for r in answer.records if is_sts(r)]
        evidence = [txt_evidence(answer, is_sts)]
        if not records:
            second = await confirm_txt(
                ctx,
                name,
                lambda rs: not any(is_sts(r) for r in rs),
                lambda a: describe_txt(a, is_sts),
            )
            evidence += [second] if second else []
            ctx.add(
                "MAIL-MTASTS-MISSING", location=name, evidence=evidence, params={"domain": domain}
            )
            return
        base = {"domain": domain, "record": records[0]}
        if len(records) > 1 or not parse_tags(records[0]).get("id"):
            problem = "кілька записів v=STSv1" if len(records) > 1 else "у записі немає id="
            ctx.add(
                "MAIL-MTASTS-INVALID",
                location=name,
                evidence=evidence,
                params={**base, "problem": problem},
            )
            return
        url = mta_sts_url(domain)
        ctx.step(f"Читаю політику MTA-STS {url}")
        exchange = await ctx.http_get(
            url,
            "прочитати політику MTA-STS",
            follow_redirects=False,
            verify=True,
            max_body=MAX_POLICY_BYTES,
        )
        final = exchange.final
        if final is None or final.status != 200:
            if exchange.error is not None:
                problem = f"файл політики недоступний: {exchange.error}"
            elif final is not None and 300 <= final.status < 400:
                problem = f"сервер відповів перенаправленням {final.status} (RFC 8461 забороняє)"
            else:
                problem = f"сервер відповів {final.status if final else '—'} замість 200"
            ctx.add(
                "MAIL-MTASTS-INVALID",
                location=url,
                evidence=evidence,
                params={**base, "problem": problem},
            )
            return
        policy = parse_sts_policy(final.text())
        evidence.append(
            Evidence(
                source=final.source,
                summary=f"GET {url} → 200: mode={policy.mode}, max_age={policy.max_age}, "
                f"mx={', '.join(policy.mx) or '—'}",
                request_ids=[final.request_id],
            )
        )
        if policy.problems:
            ctx.add(
                "MAIL-MTASTS-INVALID",
                location=url,
                evidence=evidence,
                params={**base, "problem": "; ".join(policy.problems)},
            )
            return
        _, mx = await mx_records(ctx, domain)
        uncovered = [
            m.host
            for m in mx
            if not m.is_null and not any(mx_matches(p, m.host) for p in policy.mx)
        ]
        if uncovered and policy.mode == "enforce":
            ctx.add(
                "MAIL-MTASTS-INVALID",
                location=url,
                evidence=evidence,
                params={
                    **base,
                    "problem": "політика не покриває MX: "
                    + ", ".join(uncovered)
                    + " — листи на них не доставлятимуться",
                },
            )
            return
        if policy.mode != "enforce" or (policy.max_age or 0) < MIN_MAX_AGE:
            ctx.add(
                "MAIL-MTASTS-WEAK",
                location=url,
                evidence=evidence,
                params={**base, "mode": policy.mode, "max_age": policy.max_age},
            )
            return
        ctx.ok(f"MTA-STS: режим enforce, max_age {policy.max_age} с — пошту шифрують обов'язково")


@register
class TlsRptCheck(Check):
    id = "mail.tls_rpt"
    name = "TLS-RPT — звіти про проблеми шифрування пошти"
    category = Category.MAIL
    severity = Severity.INFO
    target_kinds = frozenset({TargetKind.MAIL_DOMAIN})
    description = "чи отримує домен звіти, коли інші сервери не можуть доставити пошту через TLS"
    why_safe = "Читаю публічний DNS-запис _smtp._tls."
    codes = ("MAIL-TLSRPT-MISSING", "MAIL-TLSRPT-INVALID")

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host, target.kind):
            return []
        domain = mail_domain_for(target.host or "")
        return [PlannedRequest("dns", f"DNS TXT _smtp._tls.{domain}", "чи налаштовано TLS-RPT")]

    async def run(self, ctx: CheckContext) -> None:
        domain = mail_domain(ctx)
        name = f"_smtp._tls.{domain}"
        answer = await ctx.dns(name, "TXT", "чи налаштовано TLS-RPT")
        if answer.status in ("timeout", "error"):
            raise CheckFailed(f"не вдалося отримати {name}: {answer.error}")
        records = [r for r in answer.records if is_tlsrpt(r)]
        evidence = [txt_evidence(answer, is_tlsrpt)]
        if not records:
            second = await confirm_txt(
                ctx,
                name,
                lambda rs: not any(is_tlsrpt(r) for r in rs),
                lambda a: describe_txt(a, is_tlsrpt),
            )
            evidence += [second] if second else []
            ctx.add(
                "MAIL-TLSRPT-MISSING", location=name, evidence=evidence, params={"domain": domain}
            )
            return
        rua = parse_tags(records[0]).get("rua", "")
        uris = [u.strip() for u in rua.split(",") if u.strip()]
        valid = uris and all(re.match(r"^(mailto:[^@\s]+@\S+|https://\S+)$", u) for u in uris)
        if len(records) > 1 or not valid:
            problem = (
                "кілька записів v=TLSRPTv1"
                if len(records) > 1
                else "rua= має містити mailto: або https:"
            )
            ctx.add(
                "MAIL-TLSRPT-INVALID",
                location=name,
                evidence=evidence,
                params={"domain": domain, "record": records[0], "problem": problem},
            )
            return
        ctx.ok("TLS-RPT налаштовано — домен дізнається про збої шифрування пошти")


@register
class BimiCheck(Check):
    id = "mail.bimi"
    name = "BIMI — логотип бренду в поштових програмах"
    category = Category.MAIL
    severity = Severity.LOW
    target_kinds = frozenset({TargetKind.MAIL_DOMAIN})
    min_intensity = Intensity.STANDARD
    description = "якщо BIMI налаштовано — чи запис коректний і чи DMARC достатньо суворий"
    why_safe = (
        "Читаю публічний DNS-запис default._bimi. Логотип і сертифікат VMC лежать на сторонніх "
        "серверах — їх не завантажую."
    )
    codes = ("MAIL-BIMI-NO-ENFORCEMENT", "MAIL-BIMI-INVALID")

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host, target.kind):
            return []
        domain = mail_domain_for(target.host or "")
        return [PlannedRequest("dns", f"DNS TXT default._bimi.{domain}", "чи налаштовано BIMI")]

    async def run(self, ctx: CheckContext) -> None:
        domain = mail_domain(ctx)
        name = f"default._bimi.{domain}"
        answer = await ctx.dns(name, "TXT", "чи налаштовано BIMI")
        if answer.status in ("timeout", "error"):
            raise CheckFailed("Не вдалося перевірити наявність BIMI.")
        records = [r for r in answer.records if is_bimi(r)]
        if not records:
            ctx.ok("BIMI не використовується — це необов'язкова функція, проблем немає")
            return
        tags = parse_tags(records[0])
        evidence = [answer_evidence(answer, f"DNS TXT {name}: {records[0][:200]}")]
        base = {"domain": domain, "record": records[0][:200]}
        logo = tags.get("l", "")
        problems = []
        if logo and not logo.lower().startswith("https://"):
            problems.append("адреса логотипа l= має починатися з https://")
        if logo and not logo.lower().split("?")[0].endswith(".svg"):
            problems.append("логотип має бути у форматі SVG Tiny PS (.svg)")
        if not logo and not tags.get("a"):
            problems.append("немає ні логотипа l=, ні сертифіката a=")
        if problems:
            ctx.add(
                "MAIL-BIMI-INVALID",
                location=name,
                evidence=evidence,
                params={**base, "problem": "; ".join(problems)},
            )
        ctx.limit("BIMI: логотип і сертифікат VMC не завантажувались — це сторонні ресурси")
        dmarc = await shared_dns(ctx, f"_dmarc.{domain}", "TXT", "знайти DMARC-політику")
        if dmarc.status in ("timeout", "error"):
            raise CheckFailed("Не вдалося перевірити DMARC для BIMI.")
        dmarc_records = [r for r in dmarc.records if is_dmarc(r)]
        policy = parse_dmarc(dmarc_records[0]) if len(dmarc_records) == 1 else {}
        enforced = (
            policy.get("p", "").lower() in ("quarantine", "reject")
            and policy.get("t", "n").lower() == "n"
            and policy.get("pct", "100") == "100"
        )
        if not enforced:
            ctx.add(
                "MAIL-BIMI-NO-ENFORCEMENT",
                location=name,
                evidence=[*evidence, txt_evidence(dmarc, is_dmarc)],
                params={**base, "dmarc": dmarc_records[0] if dmarc_records else "немає"},
            )
        elif not problems:
            ctx.ok("BIMI налаштовано, DMARC достатньо суворий для показу логотипа")
