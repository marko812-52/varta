"""CAA (RFC 8659): які центри сертифікації мають право випускати сертифікати для домену.

Без CAA сертифікат для вашого домену може випустити будь-який із сотні публічних CA — досить
обдурити одного з них. CAA успадковується: якщо в `shop.example.com` запису немає, діє запис
`example.com` (тому піднімаємось до організаційного домену, але не вище).
"""

from __future__ import annotations

import shlex

from sec_auditor.checks.base import Check, PlannedRequest, register
from sec_auditor.checks.mail.common import (
    answer_evidence,
    confirm_dns,
    has_mail_domain,
    mail_domain,
)
from sec_auditor.core.errors import CheckFailed
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Intensity, Severity
from sec_auditor.targets import (
    Target,
    TargetKind,
    is_valid_hostname,
    mail_domain_for,
    organizational_domain,
)

KNOWN_TAGS = frozenset(
    {"issue", "issuewild", "iodef", "contactemail", "contactphone", "issuemail", "issuevmc"}
)


def parse_caa(record: str) -> tuple[int, str, str] | None:
    """`0 issue "letsencrypt.org"` → (0, "issue", "letsencrypt.org")."""
    try:
        parts = shlex.split(record)
    except ValueError:
        return None
    if len(parts) < 3 or not parts[0].isdigit():
        return None
    return int(parts[0]), parts[1].lower(), " ".join(parts[2:])


def caa_problems(records: list[str]) -> list[str]:
    problems: list[str] = []
    for record in records:
        parsed = parse_caa(record)
        if parsed is None:
            problems.append(f"не вдалося розібрати «{record[:60]}»")
            continue
        flags, tag, value = parsed
        if tag not in KNOWN_TAGS:
            if flags & 128:
                # Критичний невідомий тег: за RFC 8659 CA мусить ВІДМОВИТИ у випуску.
                problems.append(f"критичний невідомий тег {tag} — жоден CA не випустить сертифікат")
            continue
        if tag in ("issue", "issuewild"):
            ca = value.split(";", 1)[0].strip()
            if ca and not is_valid_hostname(ca.lower()):
                problems.append(
                    f"{tag} «{value[:60]}» — очікується домен CA (letsencrypt.org) або «;»"
                )
        if tag == "iodef" and not value.startswith(("mailto:", "https://", "http://")):
            problems.append(f"iodef «{value[:60]}» — має бути mailto: або https://")
    return problems


@register
class CaaCheck(Check):
    id = "dns.caa"
    name = "CAA — хто може випускати сертифікати"
    category = Category.MAIL
    severity = Severity.LOW
    target_kinds = frozenset({TargetKind.MAIL_DOMAIN})
    description = "чи обмежено, які центри сертифікації можуть випустити сертифікат для домену"
    why_safe = "Читаю публічний DNS-запис CAA — його перевіряє кожен центр сертифікації."
    codes = ("DNS-CAA-MISSING", "DNS-CAA-INVALID")

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host, target.kind):
            return []
        domain = mail_domain_for(target.host or "")
        return [PlannedRequest("dns", f"DNS CAA {domain} (і батьківського домену)", "знайти CAA")]

    async def run(self, ctx: CheckContext) -> None:
        domain = mail_domain(ctx)
        names = [domain]
        org = organizational_domain(domain)
        parent_unchecked = False
        if org != domain:
            if ctx.scan.scope.allows_dns_name(org):
                names.append(org)
            else:
                parent_unchecked = True
        evidence = []
        for name in names:
            answer = await ctx.dns(name, "CAA", "які центри сертифікації дозволено")
            if answer.status in ("timeout", "error"):
                raise CheckFailed(f"не вдалося отримати CAA {name}: {answer.error}")
            evidence.append(answer_evidence(answer))
            if not answer.records:
                continue
            problems = caa_problems(answer.records)
            if problems:
                ctx.add(
                    "DNS-CAA-INVALID",
                    location=name,
                    evidence=evidence,
                    params={"domain": domain, "problem": "; ".join(problems)},
                )
                return
            allowed = sorted(
                {
                    p[2].split(";")[0].strip() or "нікому"
                    for r in answer.records
                    if (p := parse_caa(r)) and p[1] == "issue"
                }
            )
            ctx.ok(
                f"CAA для {name}: сертифікати випускають лише {', '.join(allowed) or 'за правилами issuewild'}"
            )
            return
        if parent_unchecked:
            # CAA успадковується від example.com, а він поза межами цієї перевірки.
            ctx.limit(
                f"CAA: у {domain} запису немає; батьківський {org} поза межами — перевірте його окремо"
            )
            return
        second = await confirm_dns(ctx, domain, "CAA", lambda rs: not rs)
        evidence += [second] if second else []
        ctx.add("DNS-CAA-MISSING", location=domain, evidence=evidence, params={"domain": domain})
