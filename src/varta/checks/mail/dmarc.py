"""DMARC (RFC 7489): що робити з листами, які видають себе за домен і не пройшли перевірку."""

from __future__ import annotations

import re

from varta.checks.base import Check, PlannedRequest, register
from varta.checks.mail.common import (
    confirm_txt,
    describe_txt,
    has_mail_domain,
    mail_domain,
    shared_dns,
)
from varta.core.errors import CheckFailed
from varta.engine.context import CheckContext
from varta.models import Category, Evidence, Intensity, Severity
from varta.targets import (
    Target,
    TargetKind,
    is_valid_hostname,
    mail_domain_for,
    organizational_domain,
)

POLICIES = ("none", "quarantine", "reject")
KNOWN_TAGS = frozenset(
    {"v", "p", "sp", "pct", "rua", "ruf", "adkim", "aspf", "fo", "rf", "ri", "t", "np", "psd"}
)
MAX_RUA_DOMAINS = 3  # стільки зовнішніх адрес звітів перевіряємо на згоду (запис _report._dmarc)
_MAILTO = re.compile(r"^mailto:[^@\s]+@([a-z0-9.-]+)(?:!\d+[kmgt]?)?$", re.IGNORECASE)


def is_dmarc(record: str) -> bool:
    return record.strip().lower().startswith("v=dmarc1")


def report_domains(value: str) -> tuple[list[str], list[str]]:
    """`mailto:a@x.com,mailto:b@y.org!10m` → (домени, некоректні адреси)."""
    domains: list[str] = []
    bad: list[str] = []
    for uri in (u.strip() for u in value.split(",") if u.strip()):
        match = _MAILTO.match(uri)
        if match and is_valid_hostname(match.group(1).lower().rstrip(".")):
            domain = match.group(1).lower().rstrip(".")
            if domain not in domains:
                domains.append(domain)
        else:
            bad.append(uri[:80])
    return domains, bad


def dmarc_syntax_problems(record: str, tags: dict[str, str]) -> list[str]:
    """Помилки, які не ламають політику p=, але роблять частину запису недійсною."""
    problems: list[str] = []
    if tags.get("t", "n").lower() not in ("y", "n"):
        problems.append("t має бути y або n")
    if tags.get("np", "none").lower() not in POLICIES:
        problems.append("np має бути none, quarantine або reject")
    first = record.strip().split(";", 1)[0].replace(" ", "")
    if first != "v=DMARC1":
        problems.append("тег v=DMARC1 має бути першим і саме в такому написанні")
    unknown = sorted(set(tags) - KNOWN_TAGS)
    if unknown:
        problems.append("невідомі теги: " + ", ".join(unknown[:5]))
    pct = tags.get("pct")
    if pct is not None and not (pct.isdigit() and 0 <= int(pct) <= 100):
        problems.append(f"pct={pct} — має бути число від 0 до 100")
    sp = tags.get("sp")
    if sp is not None and sp.lower() not in POLICIES:
        problems.append(f"sp={sp} — допустимо none, quarantine або reject")
    for tag in ("adkim", "aspf"):
        if tag in tags and tags[tag].lower() not in ("r", "s"):
            problems.append(f"{tag}={tags[tag]} — допустимо r або s")
    for tag in ("rua", "ruf"):
        if tag in tags:
            _, bad = report_domains(tags[tag])
            if bad:
                problems.append(f"{tag}: некоректні адреси {', '.join(bad)} (потрібно mailto:...)")
    return problems


def parse_dmarc(record: str) -> dict[str, str]:
    """`v=DMARC1; p=reject; rua=mailto:x@y` → {"v": "DMARC1", "p": "reject", "rua": "..."}."""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        key, sep, value = part.partition("=")
        if sep and key.strip():
            tags.setdefault(key.strip().lower(), value.strip())
    return tags


@register
class DmarcCheck(Check):
    id = "mail.dmarc"
    name = "DMARC — політика проти підробки листів"
    category = Category.MAIL
    severity = Severity.MEDIUM
    target_kinds = frozenset({TargetKind.WEB, TargetKind.MAIL_DOMAIN})
    description = "чи є DMARC-політика і наскільки вона сувора"
    why_safe = "Читаю публічний DNS-запис _dmarc — загальнодоступну інформацію."
    codes = (
        "MAIL-DMARC-MISSING",
        "MAIL-DMARC-NONE",
        "MAIL-DMARC-INVALID",
        "MAIL-DMARC-PARTIAL",
        "MAIL-DMARC-WEAK-SUBDOMAIN",
        "MAIL-DMARC-NO-RUA",
        "MAIL-DMARC-SYNTAX",
        "MAIL-DMARC-RUA-UNAUTHORIZED",
    )

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host, target.kind):
            return []
        domain = mail_domain_for(target.host or "")
        return [
            PlannedRequest("dns", f"DNS TXT _dmarc.{domain}", "знайти DMARC-політику"),
            PlannedRequest(
                "dns",
                f"DNS TXT {domain}._report._dmarc.<домен звітів> (до {MAX_RUA_DOMAINS})",
                "чи погодився сторонній домен приймати звіти DMARC",
            ),
        ]

    async def run(self, ctx: CheckContext) -> None:
        domain = mail_domain(ctx)
        name = f"_dmarc.{domain}"
        ctx.step(f"Шукаю DMARC-політику {name}")
        answer = await shared_dns(ctx, name, "TXT", "знайти DMARC-політику")
        if answer.status in ("timeout", "error"):
            raise CheckFailed(f"не вдалося отримати {name}: {answer.error}")
        records = [r for r in answer.records if is_dmarc(r)]
        evidence = [
            Evidence(
                source=answer.source,
                summary=describe_txt(answer, is_dmarc),
                request_ids=[answer.request_id],
            )
        ]

        if not records:
            await self._missing(ctx, domain, name, evidence)
            return

        second = await confirm_txt(
            ctx,
            name,
            lambda rs: sorted(r for r in rs if is_dmarc(r)) == sorted(records),
            lambda a: describe_txt(a, is_dmarc),
        )
        evidence += [second] if second else []
        record = records[0]
        base = {"domain": domain, "record": record}

        if len(records) > 1:
            ctx.add(
                "MAIL-DMARC-INVALID",
                location=name,
                evidence=evidence,
                params={
                    **base,
                    "problem": f"знайдено {len(records)} записи — за стандартом має бути один",
                },
            )
            return
        tags = parse_dmarc(record)
        policy = tags.get("p", "").lower()
        if policy not in POLICIES:
            ctx.add(
                "MAIL-DMARC-INVALID",
                location=name,
                evidence=evidence,
                params={
                    **base,
                    "problem": "немає коректного тегу p= (none, quarantine або reject)",
                },
            )
            return
        if policy == "none":
            ctx.add("MAIL-DMARC-NONE", location=name, evidence=evidence, params=base)
        elif tags.get("t", "").lower() == "y":
            ctx.limit("DMARC t=y — тестовий режим. Власник просить не застосовувати політику.")
        else:
            ctx.ok(
                f"DMARC: опубліковано політику p={policy}. Рішення щодо листа приймає отримувач."
            )
            pct = tags.get("pct")
            if pct is not None and pct.isdigit() and int(pct) < 100:
                ctx.add(
                    "MAIL-DMARC-PARTIAL",
                    location=name,
                    evidence=evidence,
                    params={**base, "pct": int(pct)},
                )
            if tags.get("sp", "").lower() == "none":
                ctx.add(
                    "MAIL-DMARC-WEAK-SUBDOMAIN",
                    location=name,
                    evidence=evidence,
                    params={**base, "policy": policy},
                )
        problems = dmarc_syntax_problems(record, tags)
        if problems:
            ctx.add(
                "MAIL-DMARC-SYNTAX",
                location=name,
                evidence=evidence,
                params={**base, "problems": "; ".join(problems)},
            )
        if "rua" not in tags:
            ctx.add("MAIL-DMARC-NO-RUA", location=name, evidence=evidence, params=base)
        elif await self._external_reports(ctx, domain, name, tags["rua"], evidence, base):
            ctx.ok("DMARC надсилає звіти (rua) — видно, хто відправляє пошту від імені домену")

        # Підтверджуємо саме пряму політику цього імені, без успадкованої чи тестової.
        if (
            second is not None
            and second.source != answer.source
            and all(f.code == "MAIL-DMARC-NO-RUA" for f in ctx.findings)
            and not ctx.limits
            and policy in ("quarantine", "reject")
            and len(tags) == sum(bool(part.strip()) for part in record.split(";"))
        ):
            ctx.verified("MAIL-DMARC-MISSING", name, sources=2)

    async def _external_reports(
        self,
        ctx: CheckContext,
        domain: str,
        name: str,
        rua: str,
        evidence: list[Evidence],
        base: dict[str, str],
    ) -> bool:
        """Звіти на чужий домен приходять, лише якщо той домен погодився (RFC 7489 §7.1).

        Повертає True, якщо хоч одна адреса rua справді отримуватиме звіти.
        """
        own = organizational_domain(domain)
        domains = report_domains(rua)[0]
        external = [d for d in domains if organizational_domain(d) != own]
        delivered = len(domains) > len(external)  # адреса у власному домені — звіти дійдуть
        for report_domain in external[:MAX_RUA_DOMAINS]:
            auth_name = f"{domain}._report._dmarc.{report_domain}"
            answer = await ctx.dns(
                auth_name,
                "TXT",
                f"чи погодився {report_domain} приймати DMARC-звіти для {domain}",
                public_metadata=True,
            )
            if answer.status in ("timeout", "error"):
                ctx.limit(f"DMARC: не вдалося перевірити згоду {report_domain} на звіти")
                delivered = True  # невідомо — не стверджуємо протилежного
                continue
            if any(is_dmarc(r) for r in answer.records):
                ctx.ok(f"DMARC: {report_domain} погодився приймати звіти для {domain}")
                delivered = True
                continue
            ctx.add(
                "MAIL-DMARC-RUA-UNAUTHORIZED",
                location=name,
                evidence=[
                    *evidence,
                    Evidence(
                        source=answer.source,
                        summary=describe_txt(answer, is_dmarc),
                        request_ids=[answer.request_id],
                    ),
                ],
                params={
                    **base,
                    "report_domain": report_domain,
                    "auth_name": auth_name,
                    "name": report_domain,  # ключ відбитка: окрема знахідка на кожен домен
                },
            )
        # Понад MAX_RUA_DOMAINS адрес ми не перевіряли — не стверджуємо, що звіти не доходять.
        return delivered or len(external) > MAX_RUA_DOMAINS

    async def _missing(
        self, ctx: CheckContext, domain: str, name: str, evidence: list[Evidence]
    ) -> None:
        fallback_note = ""
        org = organizational_domain(domain)
        if org != domain:
            # Для піддоменів діє політика організаційного домену (тег sp або p).
            org_answer = await ctx.dns(
                f"_dmarc.{org}",
                "TXT",
                "DMARC організаційного домену (діє і для піддоменів)",
                public_metadata=True,
            )
            if org_answer.status in ("timeout", "error"):
                raise CheckFailed("Не вдалося перевірити успадковану політику DMARC.")
            org_records = [r for r in org_answer.records if is_dmarc(r)]
            if len(org_records) == 1:
                tags = parse_dmarc(org_records[0])
                if tags.get("t", "").lower() == "y":
                    ctx.limit("Для батьківського домену опубліковано тестову політику DMARC t=y.")
                    return
                effective = (tags.get("sp") or tags.get("p", "")).lower()
                if effective in ("quarantine", "reject"):
                    ctx.ok(f"Для {domain} діє DMARC організаційного домену {org}: {effective}")
                    return
                fallback_note = f"Організаційний домен {org} має DMARC, але для піддоменів політика «{effective or 'не задано'}»."
        second = await confirm_txt(
            ctx,
            name,
            lambda rs: not any(is_dmarc(r) for r in rs),
            lambda a: describe_txt(a, is_dmarc),
        )
        evidence += [second] if second else []
        ctx.add(
            "MAIL-DMARC-MISSING",
            location=name,
            evidence=evidence,
            params={"domain": domain, "fallback_note": fallback_note},
        )
