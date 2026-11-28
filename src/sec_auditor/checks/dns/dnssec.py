"""DNSSEC (RFC 4033–4035, RFC 8624): чи підписані DNS-записи домену і чи підпис справний.

Три стани:
* немає DS у батьківській зоні — DNSSEC вимкнено, відповіді DNS можна підробити (отруєння кешу);
* DS є, але валідатор відповідає SERVFAIL, а з прапорцем CD («не перевіряй») — відповідь є →
  підпис зламаний: для резолверів із перевіркою DNSSEC (Google, Cloudflare, Quad9) домен
  «зникає» з інтернету;
* DS є й резолвер-валідатор ставить прапорець AD — підпис справний.

Валідацію просимо в другого резолвера (1.1.1.1 / 9.9.9.9 перевіряють DNSSEC), бо системний
резолвер часто цього не робить.
"""

from __future__ import annotations

from sec_auditor.checks.base import Check, PlannedRequest, register
from sec_auditor.checks.mail.common import (
    answer_evidence,
    confirm_dns,
    has_mail_domain,
    mail_domain,
    shared_dns,
)
from sec_auditor.core.errors import CheckFailed
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Evidence, Intensity, Severity
from sec_auditor.targets import Target, TargetKind, mail_domain_for, organizational_domain

# RFC 8624 §3.1: MUST NOT / NOT RECOMMENDED для підпису.
DEPRECATED_ALGORITHMS = {
    1: "RSAMD5",
    3: "DSA",
    5: "RSASHA1",
    6: "DSA-NSEC3-SHA1",
    7: "RSASHA1-NSEC3-SHA1",
    12: "ECC-GOST",
}
DEPRECATED_DIGESTS = {1: "SHA-1", 3: "GOST R 34.11-94"}  # RFC 8624 §3.3 — для DS


def dnskey_algorithms(records: list[str]) -> set[int]:
    """`257 3 13 base64...` → {13}."""
    result: set[int] = set()
    for record in records:
        parts = record.split()
        if len(parts) >= 3 and parts[2].isdigit():
            result.add(int(parts[2]))
    return result


def ds_parts(records: list[str]) -> tuple[set[int], set[int]]:
    """`12345 13 2 ABCD...` → ({13}, {2}) — алгоритми й типи дайджестів."""
    algorithms: set[int] = set()
    digests: set[int] = set()
    for record in records:
        parts = record.split()
        if len(parts) >= 3 and parts[1].isdigit() and parts[2].isdigit():
            algorithms.add(int(parts[1]))
            digests.add(int(parts[2]))
    return algorithms, digests


@register
class DnssecCheck(Check):
    id = "dns.dnssec"
    name = "DNSSEC — підпис DNS-записів"
    category = Category.MAIL
    severity = Severity.HIGH
    target_kinds = frozenset({TargetKind.MAIL_DOMAIN})
    description = "чи підписано DNS домену (DNSSEC) і чи підпис перевіряється без помилок"
    why_safe = "Читаю публічні записи DS, DNSKEY і SOA через звичайні DNS-резолвери."
    codes = ("DNS-DNSSEC-MISSING", "DNS-DNSSEC-BROKEN", "DNS-DNSSEC-WEAK-ALGO")

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host, target.kind):
            return []
        domain = mail_domain_for(target.host or "")
        return [
            PlannedRequest("dns", f"DNS SOA, DS, DNSKEY {domain}", "чи підписано зону"),
            PlannedRequest(
                "dns", f"DNS SOA {domain} з прапорцями DO/CD", "чи підпис проходить перевірку"
            ),
        ]

    async def run(self, ctx: CheckContext) -> None:
        domain = mail_domain(ctx)
        soa = await shared_dns(ctx, domain, "SOA", "чи є домен окремою DNS-зоною (SOA)")
        # SERVFAIL на SOA може бути саме зламаним DNSSEC — його перевіримо нижче через CD.
        if soa.status not in ("timeout", "error") and not soa.ok:
            org = organizational_domain(domain)
            ctx.limit(f"DNSSEC: {domain} не є окремою зоною — підпис перевіряється для зони {org}")
            return
        ctx.step(f"Перевіряю DNSSEC {domain}: DS у батьківській зоні й ключі DNSKEY")
        ds = await ctx.dns(domain, "DS", "чи є DS-запис у батьківській зоні (DNSSEC увімкнено)")
        if ds.status == "timeout":
            raise CheckFailed(f"не вдалося отримати DS {domain}: {ds.error}")
        dnskey = await ctx.dns(domain, "DNSKEY", "ключі DNSSEC зони")
        evidence = [answer_evidence(ds), answer_evidence(dnskey)]
        if not ds.records:
            second = await confirm_dns(ctx, domain, "DS", lambda rs: not rs)
            evidence += [second] if second else []
            note = (
                "У зоні є ключі DNSKEY, але в батьківській зоні немає DS — ланцюжок довіри не "
                "встановлено, тож підпис ніхто не перевіряє."
                if dnskey.records
                else "Записів DS і DNSKEY немає — зона не підписана."
            )
            ctx.add(
                "DNS-DNSSEC-MISSING",
                location=domain,
                evidence=evidence,
                params={"domain": domain, "note": note},
            )
            return
        weak = self._weak(ds.records, dnskey.records)
        if weak:
            ctx.add(
                "DNS-DNSSEC-WEAK-ALGO",
                location=domain,
                evidence=evidence,
                params={"domain": domain, "algorithms": ", ".join(weak)},
            )
        await self._validate(ctx, domain, evidence)

    @staticmethod
    def _weak(ds: list[str], dnskey: list[str]) -> list[str]:
        ds_algorithms, digests = ds_parts(ds)
        weak = {
            DEPRECATED_ALGORITHMS[a]
            for a in ds_algorithms | dnskey_algorithms(dnskey)
            if a in DEPRECATED_ALGORITHMS
        }
        weak |= {f"дайджест DS {DEPRECATED_DIGESTS[d]}" for d in digests if d in DEPRECATED_DIGESTS}
        return sorted(weak)

    async def _validate(self, ctx: CheckContext, domain: str, evidence: list[Evidence]) -> None:
        via = (
            "secondary"
            if ctx.has_secondary_dns and ctx.dns_supports_dnssec("secondary")
            else "primary"
        )
        if not ctx.dns_supports_dnssec(via):
            ctx.limit("DNSSEC: резолвер не повідомляє результат перевірки підпису (AD)")
            return
        check = await ctx.dns_flags(domain, "SOA", "чи проходить підпис перевірку (AD)", via=via)
        if check.ok and check.authenticated:
            ctx.ok(f"DNSSEC увімкнено, підпис {domain} перевіряється без помилок")
            return
        if check.status == "error":
            unchecked = await ctx.dns_flags(
                domain,
                "SOA",
                "та сама відповідь без перевірки підпису (CD)",
                via=via,
                checking_disabled=True,
            )
            if unchecked.ok:
                ctx.add(
                    "DNS-DNSSEC-BROKEN",
                    location=domain,
                    evidence=[
                        *evidence,
                        answer_evidence(check, f"SOA {domain} з перевіркою DNSSEC → SERVFAIL"),
                        answer_evidence(unchecked, f"SOA {domain} з прапорцем CD → відповідь є"),
                    ],
                    params={"domain": domain},
                )
                return
        ctx.limit("DNSSEC: резолвер не підтвердив підпис (прапорця AD немає) — результат невідомий")
