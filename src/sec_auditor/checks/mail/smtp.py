"""SMTP на порту 25: банер, підтримка STARTTLS і сертифікат (SAFE-ACTIVE, лише з дозволом).

Безпечний доказ: одна коротка розмова EHLO → (STARTTLS) → QUIT, яку щодня веде будь-який
поштовий сервер світу перед доставкою листа. Лист не надсилається (MAIL/RCPT/DATA фізично
заборонені білим списком у net/smtp.py), open relay не перевіряється, VRFY/EXPN (перебір
адрес) не використовуються. Рівень доказу — «Підтверджено»: сервер сам показує, що STARTTLS
немає чи сертифікат хибний (неінвазивна різниця в поведінці). «Доведено» тут не потрібне й
неможливе без спроби перехопити пошту — а це вже атака.

З'єднуємося ЛИШЕ з MX-хостами, які явно вписані в дозвіл. MX стороннього провайдера (Google,
Microsoft) пропускаємо з приміткою «хост належить третій стороні, не входить у дозвіл».
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from sec_auditor.checks.base import Check, PlannedRequest, register
from sec_auditor.checks.mail.common import (
    answer_evidence,
    connectable,
    has_mail_domain,
    host_addresses,
    mail_domain,
    mx_records,
    permission_note,
)
from sec_auditor.checks.web.tls import analyze_certificate
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Evidence, EvidenceLevel, Intensity, Mode, Severity
from sec_auditor.net.smtp import SmtpResult
from sec_auditor.targets import Target, TargetKind, mail_domain_for

MAX_SMTP_HOSTS = 3
# Проблеми сертифіката, які варто показати для пошти (решта — дрібниці для веб-сертифікатів).
CERT_CODES = {
    "TLS-CERT-EXPIRED": "строк дії минув",
    "TLS-CERT-NOT-YET-VALID": "строк дії ще не почався",
    "TLS-CERT-HOSTNAME-MISMATCH": "ім'я сервера не збігається з сертифікатом",
    "TLS-CERT-SELF-SIGNED": "самопідписаний сертифікат",
    "TLS-CERT-WEAK-KEY": "слабкий ключ",
    "TLS-CERT-WEAK-SIGNATURE": "застарілий алгоритм підпису",
}
_VERSION_RE = re.compile(r"\b[a-z][\w-]*[ /]v?\d+\.\d+(?:\.\d+)?", re.IGNORECASE)
OLD_TLS = ("TLSv1", "TLSv1.1", "SSLv3")


@register
class SmtpCheck(Check):
    id = "mail.smtp"
    name = "SMTP — шифрування на поштових серверах"
    category = Category.MAIL
    severity = Severity.MEDIUM
    mode = Mode.SAFE_ACTIVE
    min_intensity = Intensity.DEEP
    target_kinds = frozenset({TargetKind.MAIL_DOMAIN})
    description = "чи підтримують MX-сервери STARTTLS і чи коректний їхній сертифікат"
    why_safe = (
        "Одна розмова EHLO → STARTTLS → QUIT з кожним MX-сервером із дозволу. Лист не "
        "надсилаю, адреси не перевіряю (без MAIL, RCPT, DATA, VRFY, EXPN)."
    )
    safe_proof = (
        "Доказ — відповідь сервера на EHLO (є чи немає STARTTLS) і сертифікат після STARTTLS. "
        "Це звичайне привітання, яке поштові сервери обмінюють перед кожною доставкою; жодної "
        "команди, що створює лист чи розкриває адреси, не надсилається (білий список команд), "
        "тому ні даних, ні стану сервера це не змінює."
    )
    codes = (
        "MAIL-SMTP-NO-STARTTLS",
        "MAIL-SMTP-TLS-FAILED",
        "MAIL-SMTP-OLD-TLS",
        "MAIL-SMTP-CERT-PROBLEM",
        "MAIL-SMTP-BANNER-VERSION",
    )

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if not has_mail_domain(target.host, target.kind):
            return []
        domain = mail_domain_for(target.host or "")
        return [
            PlannedRequest(
                "smtp",
                f"SMTP :25 до MX-серверів {domain}, що є в дозволі (до {MAX_SMTP_HOSTS})",
                "банер, EHLO, STARTTLS, сертифікат — без надсилання листів",
            )
        ]

    async def run(self, ctx: CheckContext) -> None:
        domain = mail_domain(ctx)
        _, mx = await mx_records(ctx, domain)
        hosts = [m.host for m in mx if not m.is_null]
        if not hosts:
            ctx.limit("SMTP: у домену немає MX-серверів — перевіряти нічого")
            return
        probed = 0
        for host in hosts:
            if probed >= MAX_SMTP_HOSTS:
                ctx.limit(f"SMTP: перевірено перші {MAX_SMTP_HOSTS} MX-сервери")
                break
            note = permission_note(ctx, host, domain, "SMTP")
            if note is not None:
                ctx.limit(f"MX {note}")
                continue
            addresses, answers = await host_addresses(ctx, host, domain)
            candidates = connectable(host, addresses)
            if not candidates:
                ctx.limit(f"MX {host}: немає адреси, з якою дозволено з'єднатися — пропущено")
                continue
            ctx.step(f"Перевіряю SMTP {host}: банер і STARTTLS (без надсилання листів)")
            result = await ctx.smtp_probe(host, candidates[0], "банер, EHLO і STARTTLS")
            probed += 1
            dns_evidence = [answer_evidence(a) for a in answers if a.ok]
            self._analyze(ctx, host, candidates[0], result, dns_evidence)

    def _analyze(
        self,
        ctx: CheckContext,
        host: str,
        ip: str,
        result: SmtpResult,
        dns_evidence: list[Evidence],
    ) -> None:
        location = f"{host}:{result.port}"
        params = {"host": host, "name": host, "banner": result.banner or "—"}
        smtp_evidence = Evidence(
            source=result.source,
            summary=(
                f"SMTP {host} ({ip}):{result.port}: банер «{result.banner or '—'}»; "
                f"розширення: {', '.join(result.extensions) or '—'}; надіслано: "
                f"{' → '.join(result.commands) or '—'}"
            ),
            request_ids=[result.request_id],
        )
        evidence = [*dns_evidence, smtp_evidence]
        if not result.ok:
            ctx.limit(f"SMTP {host}: {result.error or 'не вдалося поговорити із сервером'}")
            return
        if result.banner and _VERSION_RE.search(result.banner):
            ctx.add(
                "MAIL-SMTP-BANNER-VERSION",
                location=location,
                evidence=evidence,
                params=params,
                level=EvidenceLevel.CONFIRMED,
            )
        if not result.starttls_offered:
            ctx.add(
                "MAIL-SMTP-NO-STARTTLS",
                location=location,
                evidence=evidence,
                params=params,
                level=EvidenceLevel.CONFIRMED,
            )
            return
        if not result.tls_ok or result.cert_der is None:
            ctx.add(
                "MAIL-SMTP-TLS-FAILED",
                location=location,
                evidence=evidence,
                params={**params, "error": result.error or "рукостискання не вдалося"},
                level=EvidenceLevel.CONFIRMED,
            )
            return
        tls_evidence = Evidence(
            source=f"{result.source}:tls",
            summary=f"STARTTLS → {result.tls_version}, {result.tls_cipher}",
            request_ids=[result.request_id],
        )
        evidence.append(tls_evidence)
        if result.tls_version in OLD_TLS:
            ctx.add(
                "MAIL-SMTP-OLD-TLS",
                location=location,
                evidence=evidence,
                params={**params, "version": result.tls_version},
                level=EvidenceLevel.CONFIRMED,
            )
        _, issues = analyze_certificate(result.cert_der, host, datetime.now(UTC))
        problems = [f"{CERT_CODES[i.code]} ({i.summary})" for i in issues if i.code in CERT_CODES]
        if problems:
            ctx.add(
                "MAIL-SMTP-CERT-PROBLEM",
                location=location,
                evidence=evidence,
                params={**params, "problem": "; ".join(problems)},
                level=EvidenceLevel.CONFIRMED,
            )
        else:
            ctx.ok(f"SMTP {host}: STARTTLS ({result.tls_version}), сертифікат коректний")
