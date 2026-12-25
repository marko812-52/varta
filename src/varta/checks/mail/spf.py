"""SPF (RFC 7208): які сервери мають право надсилати пошту від імені домену."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from varta.checks.base import Check, PlannedRequest, register
from varta.checks.mail.common import (
    confirm_txt,
    describe_txt,
    has_mail_domain,
    mail_domain,
    mx_records,
    shared_dns,
)
from varta.core.errors import CheckFailed
from varta.engine.context import CheckContext
from varta.models import Category, Evidence, Intensity, Severity
from varta.targets import Target, TargetKind, mail_domain_for

LOOKUP_MECHANISMS = frozenset({"include", "a", "mx", "ptr", "exists"})
LOOKUP_LIMIT = 10  # RFC 7208 §4.6.4
VOID_LOOKUP_LIMIT = 2  # RFC 7208 §4.6.4: більше двох «порожніх» DNS-відповідей → PermError
MAX_FETCHES = 12  # більше нам не треба: ми лише з'ясовуємо, чи перевищено ліміт 10
KNOWN_MECHANISMS = frozenset({"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"})
KNOWN_MODIFIERS = frozenset({"redirect", "exp"})


@dataclass(frozen=True)
class SpfTerm:
    qualifier: str  # "+", "-", "~", "?"
    name: str  # "include", "all", "ip4", ...
    value: str | None


def is_spf(record: str) -> bool:
    low = record.strip().lower()
    return low == "v=spf1" or low.startswith("v=spf1 ")


def parse_spf(record: str) -> tuple[list[SpfTerm], dict[str, str]]:
    """`v=spf1 include:_spf.google.com ~all` → терміни й модифікатори (redirect=, exp=)."""
    terms: list[SpfTerm] = []
    modifiers: dict[str, str] = {}
    for raw in record.split()[1:]:
        name_part = raw.split(":", 1)[0]
        if "=" in name_part:  # модифікатор: redirect=example.com
            key, _, value = raw.partition("=")
            modifiers[key.lower()] = value
            continue
        qualifier = raw[0] if raw[0] in "+-~?" else "+"
        body = raw[1:] if raw[0] in "+-~?" else raw
        mech, _, value = body.partition(":")
        mech = mech.split("/", 1)[0].lower()  # a/24 → a
        terms.append(SpfTerm(qualifier, mech, value or None))
    return terms, modifiers


def spf_syntax_problems(record: str) -> list[str]:
    """Синтаксичні помилки, через які приймач поверне PermError (SPF не працює зовсім)."""
    problems: list[str] = []
    terms, _ = parse_spf(record)
    for raw in record.split()[1:]:
        name_part = raw.split(":", 1)[0]
        if "=" in name_part:
            key = raw.partition("=")[0].lower()
            if key in KNOWN_MODIFIERS and not raw.partition("=")[2]:
                problems.append(f"модифікатор {key}= без значення")
            continue
        body = raw[1:] if raw[0] in "+-~?" else raw
        mech = body.split(":", 1)[0].split("/", 1)[0].lower()
        if mech not in KNOWN_MECHANISMS:
            problems.append(f"невідомий механізм «{raw[:40]}»")
    for term in terms:
        if term.name in ("include", "exists") and not term.value:
            problems.append(f"{term.name} без доменного імені")
        if term.name in ("ip4", "ip6"):
            try:
                network = ipaddress.ip_network(term.value or "", strict=False)
            except ValueError:
                problems.append(f"некоректна адреса {term.name}:{term.value}")
                continue
            if (term.name == "ip4") != (network.version == 4):
                problems.append(f"{term.name}:{term.value} — не та версія IP")
        if term.name == "all" and term.value:
            problems.append("механізм all не приймає значення")
    if sum(1 for t in terms if t.name == "all") > 1:
        problems.append("механізм all вказано кілька разів")
    if len([k for k in record.lower().split() if k.startswith("redirect=")]) > 1:
        problems.append("redirect= вказано кілька разів")
    return problems


class _LookupCounter:
    """Рахує DNS-механізми SPF, розгортаючи include: і redirect= (з обмеженням запитів)."""

    def __init__(self, ctx: CheckContext) -> None:
        self.ctx = ctx
        self.fetches = 0
        self.incomplete = False
        self.void = 0  # «порожні» відповіді (NXDOMAIN / немає SPF) — RFC 7208 §4.6.4

    async def fetch(self, domain: str) -> str | None:
        if "%" in domain or self.fetches >= MAX_FETCHES:
            self.incomplete = True  # макроси %{i} не розгортаємо; ліміт запитів вичерпано
            return None
        self.fetches += 1
        answer = await self.ctx.dns(
            domain, "TXT", f"розгорнути SPF include/redirect: {domain}", public_metadata=True
        )
        records = [r for r in answer.records if is_spf(r)]
        if answer.authoritative_empty or (answer.ok and not records):
            self.void += 1
        return records[0] if len(records) == 1 else None

    async def count(self, record: str, depth: int = 0) -> int:
        terms, modifiers = parse_spf(record)
        total = 0
        for term in terms:
            if term.name not in LOOKUP_MECHANISMS:
                continue
            total += 1
            if term.name == "include" and term.value and depth < LOOKUP_LIMIT:
                nested = await self.fetch(term.value)
                if nested:
                    total += await self.count(nested, depth + 1)
            if total > LOOKUP_LIMIT:
                return total
        redirect = modifiers.get("redirect")
        if redirect and depth < LOOKUP_LIMIT:
            total += 1
            nested = await self.fetch(redirect)
            if nested:
                total += await self.count(nested, depth + 1)
        return total


@register
class SpfCheck(Check):
    id = "mail.spf"
    name = "SPF — дозволені відправники пошти"
    category = Category.MAIL
    severity = Severity.MEDIUM
    target_kinds = frozenset({TargetKind.WEB, TargetKind.MAIL_DOMAIN})
    description = "чи вказано, які сервери можуть надсилати листи від імені домену"
    why_safe = (
        "Читаю публічні DNS-записи — загальнодоступну інформацію. До серверів цілі не звертаюсь."
    )
    codes = (
        "MAIL-SPF-MISSING",
        "MAIL-SPF-MULTIPLE",
        "MAIL-SPF-PASS-ALL",
        "MAIL-SPF-WEAK-ALL",
        "MAIL-SPF-SOFTFAIL",
        "MAIL-SPF-TOO-MANY-LOOKUPS",
        "MAIL-SPF-PTR",
        "MAIL-SPF-SYNTAX",
        "MAIL-SPF-VOID-LOOKUPS",
    )

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host, target.kind):
            return []  # для IP і localhost перевірка пропускається — dry-run це показує чесно
        domain = mail_domain_for(target.host or "")
        plan = [PlannedRequest("dns", f"DNS TXT {domain}", "знайти SPF-запис")]
        if intensity.rank >= Intensity.STANDARD.rank:
            plan.append(
                PlannedRequest(
                    "dns", "DNS TXT для include:/redirect= (до 12)", "порахувати DNS-запити SPF"
                )
            )
        return plan

    async def run(self, ctx: CheckContext) -> None:
        domain = mail_domain(ctx)
        ctx.step(f"Шукаю SPF-запис {domain}")
        answer = await shared_dns(ctx, domain, "TXT", "знайти SPF-запис і інші TXT домену")
        if answer.status in ("timeout", "error"):
            raise CheckFailed(f"не вдалося отримати TXT-записи {domain}: {answer.error}")
        records = [r for r in answer.records if is_spf(r)]
        evidence = [
            Evidence(
                source=answer.source,
                summary=describe_txt(answer, is_spf),
                request_ids=[answer.request_id],
            )
        ]

        if not records:
            second = await confirm_txt(
                ctx,
                domain,
                lambda rs: not any(is_spf(r) for r in rs),
                lambda a: describe_txt(a, is_spf),
            )
            evidence += [second] if second else []
            _, mx = await mx_records(ctx, domain)
            mx_note = (
                "У домену є MX-записи — він приймає пошту, тож SPF особливо потрібен."
                if any(not m.is_null for m in mx)
                else "MX-записів немає: якщо домен не надсилає пошту, достатньо запису v=spf1 -all."
            )
            ctx.add(
                "MAIL-SPF-MISSING",
                location=domain,
                evidence=evidence,
                params={"domain": domain, "mx_note": mx_note},
            )
            return

        second = await confirm_txt(
            ctx,
            domain,
            lambda rs: sorted(r for r in rs if is_spf(r)) == sorted(records),
            lambda a: describe_txt(a, is_spf),
        )
        evidence += [second] if second else []

        if len(records) > 1:
            ctx.add(
                "MAIL-SPF-MULTIPLE",
                location=domain,
                evidence=evidence,
                params={"domain": domain, "count": len(records), "records": " | ".join(records)},
            )
            return

        record = records[0]
        params = {"domain": domain, "record": record}
        problems = spf_syntax_problems(record)
        if problems:
            ctx.add(
                "MAIL-SPF-SYNTAX",
                location=domain,
                evidence=evidence,
                params={**params, "problems": "; ".join(problems)},
            )
        terms, modifiers = parse_spf(record)
        all_term = next((t for t in terms if t.name == "all"), None)
        counter = _LookupCounter(ctx)
        if all_term is None and "redirect" in modifiers:
            # Без all діє політика домену з redirect= — беремо all звідти.
            redirected = await counter.fetch(modifiers["redirect"])
            if redirected:
                all_term = next((t for t in parse_spf(redirected)[0] if t.name == "all"), None)

        qualifier = all_term.qualifier if all_term else None
        if qualifier == "+":
            ctx.add("MAIL-SPF-PASS-ALL", location=domain, evidence=evidence, params=params)
        elif qualifier in ("?", None):
            label = "?all" if qualifier == "?" else "немає механізму all"
            ctx.add(
                "MAIL-SPF-WEAK-ALL",
                location=domain,
                evidence=evidence,
                params={**params, "qualifier": label},
            )
        elif qualifier == "~":
            ctx.add("MAIL-SPF-SOFTFAIL", location=domain, evidence=evidence, params=params)
            ctx.ok("SPF налаштовано (~all — м'яка відмова для сторонніх серверів)")
        else:
            ctx.ok("SPF налаштовано суворо (-all — сторонні сервери відхиляються)")

        if any(t.name == "ptr" for t in terms):
            ctx.add("MAIL-SPF-PTR", location=domain, evidence=evidence, params=params)

        if ctx.intensity.rank >= Intensity.STANDARD.rank:
            ctx.step("Рахую DNS-запити, потрібні для перевірки SPF (ліміт — 10)")
            lookups = await counter.count(record)
            if lookups > LOOKUP_LIMIT:
                ctx.add(
                    "MAIL-SPF-TOO-MANY-LOOKUPS",
                    location=domain,
                    evidence=[
                        *evidence,
                        Evidence(
                            source="spf:expand",
                            summary=f"розгорнуто include/redirect: {lookups} DNS-механізмів",
                        ),
                    ],
                    params={**params, "lookups": lookups},
                )
            if counter.void > VOID_LOOKUP_LIMIT:
                ctx.add(
                    "MAIL-SPF-VOID-LOOKUPS",
                    location=domain,
                    evidence=[
                        *evidence,
                        Evidence(
                            source="spf:expand",
                            summary=f"{counter.void} include/redirect повернули порожню відповідь",
                        ),
                    ],
                    params={**params, "void": counter.void},
                )
            if lookups <= LOOKUP_LIMIT and counter.incomplete:
                ctx.limit(
                    "SPF: частину include не розгорнуто (макроси або ліміт запитів) — кількість DNS-запитів оцінено неповністю"
                )
            elif lookups <= LOOKUP_LIMIT:
                ctx.ok(f"SPF вкладається в ліміт DNS-запитів ({lookups} з {LOOKUP_LIMIT})")

        # Для історії беремо лише вже отримані, узгоджені відповіді обох резолверів.
        if (
            second is not None
            and second.source != answer.source
            and not ctx.findings
            and not ctx.limits
            and record.split()[-1].lower() == "-all"
        ):
            ctx.verified("MAIL-SPF-MISSING", domain, sources=2)
