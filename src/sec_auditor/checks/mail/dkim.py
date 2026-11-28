"""DKIM (RFC 6376, RFC 8301): публічні ключі, якими поштові сервери перевіряють підпис листа.

Селектор (`selector1` у `selector1._domainkey.example.com`) домен обирає сам, і перелічити
всі селектори через DNS неможливо. Тому перевіряємо список поширених (`Settings.dkim_selectors`)
і чесно пишемо: «не знайдено серед поширених» ≠ «DKIM немає».

Ключ — публічний (його й так читає кожен поштовий сервер-отримувач), але у звіт потрапляє
лише тип, довжина в бітах і довжина запису, а не сам ключ.
"""

from __future__ import annotations

import base64
import binascii

from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key, load_pem_public_key

from sec_auditor.checks.base import Check, PlannedRequest, register
from sec_auditor.checks.mail.common import (
    answer_evidence,
    confirm_txt,
    has_mail_domain,
    mail_domain,
    parse_tags,
)
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Confidence, Evidence, Intensity, Severity
from sec_auditor.net.dns import DnsAnswer
from sec_auditor.targets import Target, TargetKind, mail_domain_for

SELECTORS_BY_INTENSITY = {
    Intensity.QUICK: 4,
    Intensity.STANDARD: 12,
    Intensity.DEEP: 40,
    Intensity.MAX: 40,
}
MIN_RSA_BITS = 1024  # RFC 8301: менше — ключ недійсний (і реально зламуваний)
GOOD_RSA_BITS = 2048  # рекомендований розмір


def looks_like_dkim(record: str) -> bool:
    low = record.strip().lower()
    # v=DKIM1 — рекомендований, але не обов'язковий тег; без нього запис має містити p=.
    return low.startswith("v=dkim1") or ("p=" in low and ("k=" in low or low.startswith("p=")))


def key_info(tags: dict[str, str]) -> tuple[str, int | None, str | None]:
    """(тип ключа, біти, проблема). Порожній p= — ключ відкликано (RFC 6376 §3.6.1)."""
    key_type = tags.get("k", "rsa").lower() or "rsa"
    raw = "".join(tags.get("p", "").split())
    if not raw:
        return key_type, None, "revoked"
    try:
        der = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError):
        return key_type, None, "ключ p= не є коректним base64"
    if key_type == "ed25519":
        return ("ed25519", 256, None) if len(der) == 32 else (key_type, None, "довжина ed25519")
    if key_type != "rsa":
        return key_type, None, f"невідомий тип ключа k={key_type}"
    try:
        key = load_der_public_key(der)
    except ValueError:
        # Деякі панелі публікують «голий» RSAPublicKey (PKCS#1) замість SubjectPublicKeyInfo.
        pem = (
            b"-----BEGIN RSA PUBLIC KEY-----\n"
            + base64.encodebytes(der)
            + (b"-----END RSA PUBLIC KEY-----\n")
        )
        try:
            key = load_pem_public_key(pem)
        except ValueError:
            return key_type, None, "ключ p= не вдалося розібрати як RSA"
    if isinstance(key, rsa.RSAPublicKey):
        return "rsa", key.key_size, None
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "ed25519", 256, None
    return key_type, None, "тип ключа не відповідає k="


@register
class DkimCheck(Check):
    id = "mail.dkim"
    name = "DKIM — підпис листів"
    category = Category.MAIL
    severity = Severity.MEDIUM
    target_kinds = frozenset({TargetKind.MAIL_DOMAIN})
    description = "чи опубліковано DKIM-ключі для поширених селекторів і чи вони достатньо стійкі"
    why_safe = "Читаю публічні DNS-записи *._domainkey — їх читає кожен поштовий сервер."
    codes = (
        "MAIL-DKIM-NOT-FOUND",
        "MAIL-DKIM-WEAK-KEY",
        "MAIL-DKIM-SHORT-KEY",
        "MAIL-DKIM-REVOKED",
        "MAIL-DKIM-TESTING",
        "MAIL-DKIM-INVALID",
    )

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host, target.kind):
            return []
        domain = mail_domain_for(target.host or "")
        count = SELECTORS_BY_INTENSITY[intensity]
        return [
            PlannedRequest(
                "dns",
                f"DNS TXT <селектор>._domainkey.{domain} (до {count} поширених селекторів)",
                "знайти DKIM-ключі",
            )
        ]

    async def run(self, ctx: CheckContext) -> None:
        domain = mail_domain(ctx)
        selectors = ctx.scan.dkim_selectors[: SELECTORS_BY_INTENSITY[ctx.intensity]]
        ctx.step(f"Шукаю DKIM-ключі {domain} для {len(selectors)} поширених селекторів")
        found: list[str] = []
        request_ids: list[int] = []
        for selector in selectors:
            name = f"{selector}._domainkey.{domain}"
            answer = await ctx.dns(name, "TXT", f"DKIM-ключ селектора {selector}")
            request_ids.append(answer.request_id)
            records = [r for r in answer.records if looks_like_dkim(r)]
            if not records:
                continue
            found.append(selector)
            await self._analyze(ctx, domain, selector, name, records[0], answer)
        if not found:
            ctx.add(
                "MAIL-DKIM-NOT-FOUND",
                location=f"*._domainkey.{domain}",
                evidence=[
                    Evidence(
                        source="dkim:selectors",
                        summary=(
                            f"для {domain} не знайдено DKIM-записів серед {len(selectors)} "
                            f"поширених селекторів: {', '.join(selectors)}"
                        ),
                        request_ids=request_ids,
                    )
                ],
                params={"domain": domain, "selectors": ", ".join(selectors)},
                confidence=Confidence.LOW,
            )
        else:
            ctx.limit(
                "DKIM: перевірено лише поширені селектори; інші ключі домену (якщо є) не видно"
            )

    async def _analyze(
        self,
        ctx: CheckContext,
        domain: str,
        selector: str,
        name: str,
        record: str,
        answer: DnsAnswer,
    ) -> None:
        tags = parse_tags(record)
        key_type, bits, problem = key_info(tags)
        size = f"{key_type.upper()} {bits} біт" if bits else key_type.upper()
        summary = f"DNS TXT {name}: DKIM, ключ {size}, запис {len(record)} символів"
        evidence = [answer_evidence(answer, summary)]
        second = await confirm_txt(
            ctx,
            name,
            lambda rs: record in rs,
            lambda a: f"інший резолвер: {name} — той самий DKIM-запис",
        )
        evidence += [second] if second else []
        params = {"domain": domain, "selector": selector, "name": selector, "key": size}
        if problem == "revoked":
            ctx.add("MAIL-DKIM-REVOKED", location=name, evidence=evidence, params=params)
            return
        if problem is not None:
            ctx.add(
                "MAIL-DKIM-INVALID",
                location=name,
                evidence=evidence,
                params={**params, "problem": problem},
            )
            return
        if key_type == "rsa" and bits is not None and bits < MIN_RSA_BITS:
            ctx.add("MAIL-DKIM-WEAK-KEY", location=name, evidence=evidence, params=params)
        elif key_type == "rsa" and bits is not None and bits < GOOD_RSA_BITS:
            ctx.add("MAIL-DKIM-SHORT-KEY", location=name, evidence=evidence, params=params)
        else:
            ctx.ok(f"DKIM: селектор {selector} — ключ {size}")
        flags = [f.strip().lower() for f in tags.get("t", "").split(":")]
        if "y" in flags:
            ctx.add("MAIL-DKIM-TESTING", location=name, evidence=evidence, params=params)
