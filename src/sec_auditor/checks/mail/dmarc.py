"""DMARC (RFC 7489): що робити з листами, які видають себе за домен і не пройшли перевірку."""

from __future__ import annotations

from sec_auditor.checks.base import Check, PlannedRequest, register
from sec_auditor.checks.mail.common import confirm_txt, describe_txt, has_mail_domain, mail_domain
from sec_auditor.core.errors import CheckFailed
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Evidence, Intensity, Severity
from sec_auditor.targets import Target, TargetKind, mail_domain_for, organizational_domain

POLICIES = ("none", "quarantine", "reject")


def is_dmarc(record: str) -> bool:
    return record.strip().lower().startswith("v=dmarc1")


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
    )

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host):
            return []
        domain = mail_domain_for(target.host or "")
        return [PlannedRequest("dns", f"DNS TXT _dmarc.{domain}", "знайти DMARC-політику")]

    async def run(self, ctx: CheckContext) -> None:
        domain = mail_domain(ctx)
        name = f"_dmarc.{domain}"
        ctx.step(f"Шукаю DMARC-політику {name}")
        answer = await ctx.dns(name, "TXT", "знайти DMARC-політику")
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
        else:
            ctx.ok(
                f"DMARC: політика p={policy} — підроблені листи {'відхиляються' if policy == 'reject' else 'потрапляють у спам'}"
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
        if "rua" not in tags:
            ctx.add("MAIL-DMARC-NO-RUA", location=name, evidence=evidence, params=base)
        else:
            ctx.ok("DMARC надсилає звіти (rua) — видно, хто відправляє пошту від імені домену")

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
            org_records = [r for r in org_answer.records if is_dmarc(r)]
            if len(org_records) == 1:
                tags = parse_dmarc(org_records[0])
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
