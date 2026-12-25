"""Висновок «чи можна підробити лист від цього домену» — лише за записами SPF і DMARC.

Жодного листа не надсилаємо: це логічний висновок з публічних записів, тому рівень доказу
завжди «Виявлено». Логіка (з точки зору поштового сервера-отримувача, RFC 7489):

* DMARC p=reject на 100% листів і SPF не «+all» → підробити адресу From: складно — «ні»;
* DMARC p=quarantine, pct < 100 чи sp=none → підроблений лист частіше потрапить у спам,
  але частина дійде або піддомени не захищені — «частково»;
* DMARC немає, він некоректний чи p=none, або SPF «+all» (будь-який сервер проходить SPF) →
  отримувач не має інструкції відхиляти підробки — «так».

SPF сам по собі не захищає адресу From:, яку бачить людина (він перевіряє лише технічну
адресу конверта), тому без DMARC висновок «так» навіть за SPF -all.
"""

from __future__ import annotations

from varta.checks.base import Check, PlannedRequest, register
from varta.checks.mail.common import (
    has_mail_domain,
    mail_domain,
    shared_dns,
    txt_evidence,
)
from varta.checks.mail.dmarc import POLICIES, is_dmarc, parse_dmarc
from varta.checks.mail.spf import is_spf, parse_spf
from varta.core.errors import CheckFailed
from varta.engine.context import CheckContext
from varta.models import Category, EvidenceLevel, Intensity, Severity
from varta.targets import Target, TargetKind, mail_domain_for, organizational_domain


def spoofing_verdict(spf: list[str], dmarc: list[str]) -> tuple[str, list[str]]:
    """Чиста функція: (вердикт «так» / «частково» / «ні», пояснення)."""
    reasons: list[str] = []
    spf_all: str | None = None
    if len(spf) == 1:
        all_term = next((t for t in parse_spf(spf[0])[0] if t.name == "all"), None)
        spf_all = all_term.qualifier if all_term else None
    if spf_all == "+":
        reasons.append("SPF закінчується на +all — будь-який сервер проходить перевірку SPF")
    tags = parse_dmarc(dmarc[0]) if len(dmarc) == 1 else {}
    policy = tags.get("p", "").lower()
    if len(dmarc) != 1 or policy not in POLICIES:
        reasons.append("DMARC немає або він некоректний — отримувач не знає, що робити з підробкою")
        return "так", reasons
    if policy == "none":
        reasons.append("DMARC p=none — підроблені листи лише рахуються в звітах, а не відхиляються")
        return "так", reasons
    if spf_all == "+":
        return "так", reasons
    if tags.get("t", "").lower() == "y":
        return "частково", [
            "DMARC t=y — власник просить не застосовувати політику в тестовому режимі"
        ]
    pct = tags.get("pct", "100")
    sp = tags.get("sp", "").lower()
    if policy == "quarantine":
        reasons.append("DMARC p=quarantine — підробки потрапляють у спам, а не відхиляються")
    if pct.isdigit() and int(pct) < 100:
        reasons.append(
            f"Застарілий DMARC pct={pct} може обмежувати дію політики у старих отримувачів"
        )
    if sp == "none":
        reasons.append("DMARC sp=none — листи від піддоменів не захищені")
    if not spf:
        reasons.append("SPF немає — захист тримається лише на DKIM-підписі")
    if reasons and (policy == "quarantine" or sp == "none" or (pct.isdigit() and int(pct) < 100)):
        return "частково", reasons
    return "ні", reasons


@register
class SpoofingCheck(Check):
    id = "mail.spoofing"
    name = "Чи можна підробити лист від домену"
    category = Category.MAIL
    severity = Severity.INFO
    target_kinds = frozenset({TargetKind.MAIL_DOMAIN})
    description = "висновок за SPF і DMARC: чи відхилять поштові сервери лист-підробку"
    why_safe = "Лише аналіз уже отриманих публічних записів SPF і DMARC. Жодного листа не надсилаю."
    codes = ("MAIL-SPOOFABLE",)

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host, target.kind):
            return []
        domain = mail_domain_for(target.host or "")
        return [
            PlannedRequest(
                "dns",
                f"(спільні з SPF і DMARC) TXT {domain}, TXT _dmarc.{domain}",
                "висновок без надсилання листів",
            )
        ]

    async def run(self, ctx: CheckContext) -> None:
        domain = mail_domain(ctx)
        ctx.step("Роблю висновок про підробку листів за SPF і DMARC (листів не надсилаю)")
        spf_answer = await shared_dns(ctx, domain, "TXT", "знайти SPF-запис і інші TXT домену")
        dmarc_name = f"_dmarc.{domain}"
        dmarc_answer = await shared_dns(ctx, dmarc_name, "TXT", "знайти DMARC-політику")
        if any(a.status in ("timeout", "error") for a in (spf_answer, dmarc_answer)):
            raise CheckFailed(
                "Не вдалося отримати SPF або DMARC. Висновок про підробку недоступний."
            )
        spf = [r for r in spf_answer.records if is_spf(r)]
        dmarc = [r for r in dmarc_answer.records if is_dmarc(r)]
        evidence = [txt_evidence(spf_answer, is_spf), txt_evidence(dmarc_answer, is_dmarc)]
        org = organizational_domain(domain)
        if not dmarc and org != domain:
            org_answer = await shared_dns(
                ctx,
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
                # Для піддомену діє sp= організаційного домену (або p=, якщо sp не задано).
                effective = tags.get("sp") or tags.get("p", "")
                dmarc = [
                    f"v=DMARC1; p={effective}; pct={tags.get('pct', '100')}; t={tags.get('t', 'n')}"
                ]
                evidence.append(txt_evidence(org_answer, is_dmarc))
        verdict, reasons = spoofing_verdict(spf, dmarc)
        if verdict == "ні":
            ctx.ok(
                f"Підробити лист від {domain} складніше. DMARC p=reject просить відхиляти "
                "листи без підтвердження домену. Реакцію отримувачів не перевіряли."
            )
            return
        ctx.add(
            "MAIL-SPOOFABLE",
            location=domain,
            evidence=evidence,
            params={"domain": domain, "verdict": verdict, "reasons": "; ".join(reasons)},
            # Висновок, а не спостереження: два записи — не два незалежні спостереження одного.
            level=EvidenceLevel.DETECTED,
        )
