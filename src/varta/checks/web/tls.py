"""TLS і сертифікат.

Аналіз сертифіката (`analyze_certificate`) — чиста функція без мережі: її легко тестувати
на сертифікатах, згенерованих прямо в тесті (прострочений, самопідписаний, чужий домен).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from varta.checks.base import Check, PlannedRequest, register
from varta.core.errors import CheckSkipped
from varta.engine.context import CheckContext
from varta.models import Category, Confidence, Evidence, Intensity, Severity
from varta.net.tls import (
    VERIFY_EXPIRED,
    VERIFY_HOSTNAME_MISMATCH,
    VERIFY_NOT_YET_VALID,
    VERIFY_SELF_SIGNED,
    VERIFY_SELF_SIGNED_IN_CHAIN,
    TlsResult,
    TrustStore,
)
from varta.targets import Target, TargetKind, is_ip

LEGACY_PROTOCOLS = (("TLSv1", "TLS 1.0"), ("TLSv1.1", "TLS 1.1"))
# Слабкі набори шифрів TLS 1.2: (група з net/tls.py, код знахідки, людська назва).
WEAK_CIPHER_GROUPS = (
    ("no_fs", "TLS-NO-FORWARD-SECRECY", "шифри без forward secrecy (обмін ключами RSA)"),
    ("cbc", "TLS-CBC-CIPHERS", "шифри в режимі CBC"),
)


RETRY_PAUSE_S = 2.0  # пауза перед єдиною повторною спробою першого рукостискання


@dataclass
class CertFacts:
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    lifetime_days: int
    days_left: int
    dns_names: list[str]
    ip_names: list[str]
    common_name: str | None
    key: str
    key_weak: bool
    signature: str | None
    signature_weak: bool
    self_signed: bool
    has_sct: bool
    sha256: str

    @property
    def names(self) -> list[str]:
        return self.dns_names + self.ip_names or ([self.common_name] if self.common_name else [])


@dataclass
class CertIssue:
    code: str
    summary: str
    params: dict[str, Any] = field(default_factory=dict)


def _key_info(cert: x509.Certificate) -> tuple[str, bool]:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size} біт", key.key_size < 2048
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"ECDSA {key.curve.name}", key.curve.key_size < 256
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA {key.key_size} біт", True
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", False
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", False
    return type(key).__name__, False


def hostname_matches(host: str, dns_names: list[str], ip_names: list[str]) -> bool:
    """Чи покриває сертифікат хост. Wildcard `*.example.com` — лише один рівень."""
    host = host.lower().rstrip(".")
    if is_ip(host):
        return host in ip_names
    for name in dns_names:
        name = name.lower().rstrip(".")
        if name == host:
            return True
        if name.startswith("*."):
            suffix = name[1:]  # ".example.com"
            label = host[: -len(suffix)] if host.endswith(suffix) else ""
            if label and "." not in label:
                return True
    return False


def cert_facts(cert: x509.Certificate, now: datetime) -> CertFacts:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = list(san.get_values_for_type(x509.DNSName))
        ip_names = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        dns_names, ip_names = [], []
    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    common_name = str(cn_attrs[0].value) if cn_attrs else None
    try:
        hash_alg = cert.signature_hash_algorithm
        signature = hash_alg.name if hash_alg is not None else None
    except UnsupportedAlgorithm:
        signature = None
    try:
        cert.extensions.get_extension_for_class(x509.PrecertificateSignedCertificateTimestamps)
        has_sct = True
    except x509.ExtensionNotFound:
        has_sct = False
    key, key_weak = _key_info(cert)
    not_before, not_after = cert.not_valid_before_utc, cert.not_valid_after_utc
    return CertFacts(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        not_before=not_before,
        not_after=not_after,
        lifetime_days=max(1, (not_after - not_before).days),
        days_left=(not_after - now).days,
        dns_names=dns_names,
        ip_names=ip_names,
        common_name=common_name,
        key=key,
        key_weak=key_weak,
        signature=signature,
        signature_weak=signature in ("md5", "sha1"),
        self_signed=cert.issuer == cert.subject,
        has_sct=has_sct,
        # Відбиток сертифіката — публічна інформація, зручна для порівняння між сканами.
        sha256=cert.fingerprint(hashes.SHA256()).hex(),
    )


def analyze_certificate(
    cert_der: bytes, host: str, now: datetime
) -> tuple[CertFacts, list[CertIssue]]:
    """Чиста функція: сертифікат → факти й проблеми (без мережі)."""
    cert = x509.load_der_x509_certificate(cert_der)
    f = cert_facts(cert, now)
    issues: list[CertIssue] = []
    na, nb = f.not_after.date().isoformat(), f.not_before.date().isoformat()
    if now > f.not_after:
        issues.append(
            CertIssue(
                "TLS-CERT-EXPIRED",
                f"notAfter {na} — минув",
                {"not_after": na, "days_ago": -f.days_left},
            )
        )
    elif now < f.not_before:
        issues.append(
            CertIssue(
                "TLS-CERT-NOT-YET-VALID", f"notBefore {nb} — ще не настав", {"not_before": nb}
            )
        )
    else:
        # Поріг відносний: для коротких сертифікатів (Let's Encrypt — 90/45 днів) 25 днів до кінця
        # — норма, для річних — уже тривожний сигнал. Автопродовження відбувається на ~2/3 строку.
        soon = min(30, f.lifetime_days // 3)
        very_soon = min(7, max(2, f.lifetime_days // 10))
        if f.days_left <= very_soon:
            issues.append(
                CertIssue(
                    "TLS-CERT-EXPIRING-VERY-SOON",
                    f"лишилось {f.days_left} дн.",
                    {"days_left": f.days_left, "not_after": na},
                )
            )
        elif f.days_left <= soon:
            issues.append(
                CertIssue(
                    "TLS-CERT-EXPIRING-SOON",
                    f"лишилось {f.days_left} дн.",
                    {"days_left": f.days_left, "not_after": na},
                )
            )
    if not hostname_matches(host, f.dns_names, f.ip_names):
        names = ", ".join(f.names) or "(імен немає)"
        issues.append(
            CertIssue(
                "TLS-CERT-HOSTNAME-MISMATCH", f"імена в сертифікаті: {names}", {"names": names}
            )
        )
    if f.self_signed:
        issues.append(
            CertIssue(
                "TLS-CERT-SELF-SIGNED", f"issuer = subject = {f.issuer}", {"issuer": f.issuer}
            )
        )
    if f.key_weak:
        issues.append(CertIssue("TLS-CERT-WEAK-KEY", f"ключ {f.key}", {"key": f.key}))
    if f.signature_weak:
        issues.append(
            CertIssue(
                "TLS-CERT-WEAK-SIGNATURE", f"підпис {f.signature}", {"algorithm": f.signature}
            )
        )
    if not f.has_sct and not f.self_signed:
        issues.append(CertIssue("TLS-NO-SCT", "немає розширення SCT"))
    return f, issues


# Які коди помилок OpenSSL незалежно підтверджують нашу власну знахідку.
_CONFIRMING_VERIFY_CODES = {
    "TLS-CERT-EXPIRED": {VERIFY_EXPIRED},
    "TLS-CERT-NOT-YET-VALID": {VERIFY_NOT_YET_VALID},
    "TLS-CERT-HOSTNAME-MISMATCH": {VERIFY_HOSTNAME_MISMATCH},
    "TLS-CERT-SELF-SIGNED": {VERIFY_SELF_SIGNED, VERIFY_SELF_SIGNED_IN_CHAIN},
}


@register
class TlsCheck(Check):
    id = "tls.certificate"
    name = "TLS і сертифікат"
    category = Category.TLS
    severity = Severity.HIGH
    target_kinds = frozenset({TargetKind.WEB})
    description = "сертифікат (строк, домен, ключ, довіра), версії протоколу TLS і слабкі шифри"
    why_safe = (
        "Роблю кілька звичайних TLS-рукостискань — те саме, що браузер на початку кожного з'єднання. "
        "Дані сайту не читаю."
    )
    codes = (
        "TLS-CERT-EXPIRED",
        "TLS-CERT-NOT-YET-VALID",
        "TLS-CERT-HOSTNAME-MISMATCH",
        "TLS-CERT-SELF-SIGNED",
        "TLS-CERT-UNTRUSTED-CHAIN",
        "TLS-CERT-EXPIRING-SOON",
        "TLS-CERT-EXPIRING-VERY-SOON",
        "TLS-CERT-WEAK-KEY",
        "TLS-CERT-WEAK-SIGNATURE",
        "TLS-LEGACY-PROTOCOL",
        "TLS-NO-TLS13",
        "TLS-NO-SCT",
        "TLS-NO-FORWARD-SECRECY",
        "TLS-CBC-CIPHERS",
    )

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        if target.scheme == "http":
            return []  # ціль явно http:// — TLS не перевіряємо (див. run)
        port = target.port or 443
        plan = [
            PlannedRequest(
                "tls", f"TLS {target.host}:{port} без перевірки", "отримати сертифікат і версію TLS"
            ),
            PlannedRequest(
                "tls",
                f"TLS {target.host}:{port} (системне сховище)",
                "чи довіряє сертифікату система",
            ),
            PlannedRequest(
                "tls",
                f"TLS {target.host}:{port} (сховище Mozilla, лише якщо система не довіряє)",
                "друга незалежна перевірка довіри",
            ),
        ]
        if intensity.rank >= Intensity.STANDARD.rank:
            plan += [
                PlannedRequest(
                    "tls", f"TLS 1.0 {target.host}:{port}", "чи приймає сервер застарілий протокол"
                ),
                PlannedRequest(
                    "tls", f"TLS 1.1 {target.host}:{port}", "чи приймає сервер застарілий протокол"
                ),
                PlannedRequest(
                    "tls",
                    f"TLS 1.2 {target.host}:{port} лише з шифрами RSA-обміну",
                    "чи є forward secrecy",
                ),
                PlannedRequest(
                    "tls",
                    f"TLS 1.2 {target.host}:{port} лише з CBC-шифрами",
                    "чи приймає сервер застарілий режим шифрування",
                ),
            ]
        return plan

    async def run(self, ctx: CheckContext) -> None:
        if ctx.target.scheme == "http":
            raise CheckSkipped(
                "Ціль вказано як http:// — TLS для неї не перевіряється", applicable=False
            )
        location = f"{ctx.host}:{ctx.target.port or 443}"
        ctx.step("Отримую сертифікат і версію TLS")
        base = await ctx.tls("отримати сертифікат і узгоджену версію TLS")
        if not base.ok and base.error_kind in ("timeout", "connect"):
            # Одна повторна спроба після паузи: на реальному прогоні (expired.badssl.com) перше
            # з'єднання не встигло, і прострочений сертифікат лишився «не перевіреним».
            await asyncio.sleep(RETRY_PAUSE_S)
            base = await ctx.tls("повторна спроба: сертифікат і версія TLS (перша не відповіла)")
        if not base.ok or base.cert_der is None:
            raise CheckSkipped(f"TLS-з'єднання з {location} не вдалося: {base.error}")

        facts, issues = analyze_certificate(base.cert_der, ctx.host, datetime.now(UTC))
        cert_evidence = Evidence(
            source=base.source,
            summary=(
                f"Сертифікат: {facts.subject}; видавець: {facts.issuer}; "
                f"дійсний {facts.not_before.date()} – {facts.not_after.date()}; ключ {facts.key}"
            ),
            data={"sha256": facts.sha256, "names": facts.names},
            request_ids=[base.request_id],
        )

        ctx.step("Перевіряю довіру до сертифіката (системне сховище і сховище Mozilla)")
        verifications = [
            await ctx.tls("перевірити сертифікат системним сховищем", trust=TrustStore.SYSTEM)
        ]
        if verifications[0].error_kind == "verify":
            verifications.append(
                await ctx.tls(
                    "перевірити сертифікат сховищем Mozilla (certifi)", trust=TrustStore.CERTIFI
                )
            )
        trusted = any(v.ok for v in verifications)
        failed = [v for v in verifications if v.error_kind == "verify"]
        verify_error = (
            "; ".join(sorted({v.verify_error or "" for v in failed}))
            or "ланцюжок перевірено успішно"
        )

        explained = False
        for issue in issues:
            evidence = [
                cert_evidence.model_copy(
                    update={"summary": f"{cert_evidence.summary} → {issue.summary}"}
                )
            ]
            confirming = _CONFIRMING_VERIFY_CODES.get(issue.code, set())
            evidence += [_verify_evidence(v) for v in failed if v.verify_code in confirming]
            if confirming and any(v.verify_code in confirming for v in failed):
                explained = True
            params = {"host": ctx.host, "verify_error": verify_error, **issue.params}
            ctx.add(issue.code, location=location, evidence=evidence, params=params)

        if not trusted and failed and not explained:
            # Жодна з наших знахідок не пояснює відмову — найімовірніше, неповний ланцюжок.
            ctx.add(
                "TLS-CERT-UNTRUSTED-CHAIN",
                location=location,
                evidence=[_verify_evidence(v) for v in failed],
                params={"host": ctx.host, "verify_error": verify_error, "issuer": facts.issuer},
                confidence=Confidence.MEDIUM,
            )
        if trusted:
            ctx.ok(
                f"Сертифікату довіряють (видавець: {_short_issuer(facts.issuer)}); дійсний ще {facts.days_left} дн."
            )
        if not facts.key_weak:
            ctx.ok(f"Надійний ключ сертифіката: {facts.key}")

        self._check_version(
            ctx, base, next((v for v in verifications if v.ok), verifications[0]), location
        )
        if ctx.intensity.rank >= Intensity.STANDARD.rank:
            await self._check_legacy(ctx, location)
            await self._check_ciphers(ctx, location)
        else:
            ctx.limit("TLS 1.0/1.1 і слабкі шифри не перевірялися (інтенсивність «швидко»)")
        ctx.limit(
            "Не перевіряються: 3DES і RC4 (сучасний OpenSSL їх не вміє — значить, і перевірити не "
            "може) та OCSP stapling (стандартна бібліотека Python не дає до нього доступу; до того "
            "ж частина УЦ, зокрема Let's Encrypt, відмовилась від OCSP на користь CRL)"
        )

    def _check_version(
        self, ctx: CheckContext, base: TlsResult, system: TlsResult, location: str
    ) -> None:
        versions = {r.version for r in (base, system) if r.ok and r.version}
        if "TLSv1.3" in versions:
            ctx.ok("Принаймні одне з’єднання узгодило TLS 1.3.")
            if len(versions) > 1:
                ctx.limit(
                    "З’єднання узгодили різні версії протоколу: " + ", ".join(sorted(versions))
                )
            return
        if not base.version:
            return
        evidence = [
            Evidence(
                source=base.source,
                summary=f"узгоджено {base.version}",
                request_ids=[base.request_id],
            )
        ]
        if system.ok and system.version and system.version != "TLSv1.3":
            evidence.append(
                Evidence(
                    source=system.source,
                    summary=f"повторно узгоджено {system.version}",
                    request_ids=[system.request_id],
                )
            )
        ctx.add(
            "TLS-NO-TLS13", location=location, evidence=evidence, params={"version": base.version}
        )

    async def _check_legacy(self, ctx: CheckContext, location: str) -> None:
        accepted: list[str] = []
        evidence: list[Evidence] = []
        not_tested: list[str] = []
        for protocol, label in LEGACY_PROTOCOLS:
            ctx.step(f"Перевіряю, чи сервер ще приймає {label}")
            result = await ctx.tls(
                f"перевірити, чи сервер приймає застарілий {label}", protocol=protocol
            )
            if result.ok:
                accepted.append(label)
                evidence.append(
                    Evidence(
                        source=result.source,
                        summary=f"рукостискання {label} вдалося ({result.cipher})",
                        request_ids=[result.request_id],
                    )
                )
            elif result.error_kind in ("local_unsupported", "timeout", "connect"):
                not_tested.append(label)
        if accepted:
            ctx.add(
                "TLS-LEGACY-PROTOCOL",
                location=location,
                evidence=evidence,
                params={"protocols": ", ".join(accepted)},
            )
        elif not not_tested:
            ctx.ok("Застарілі TLS 1.0 і TLS 1.1 вимкнено")
        if not_tested:
            ctx.limit(
                f"Не вдалося перевірити {', '.join(not_tested)} (локальний OpenSSL або мережа)"
            )

    async def _check_ciphers(self, ctx: CheckContext, location: str) -> None:
        """Пропонуємо серверу ЛИШЕ слабкі шифри (як старий клієнт). Погодився — знахідка."""
        refused: list[str] = []
        for group, code, label in WEAK_CIPHER_GROUPS:
            ctx.step(f"Перевіряю, чи сервер приймає {label}")
            result = await ctx.tls(f"перевірити, чи сервер приймає {label}", cipher_group=group)
            if result.ok:
                ctx.add(
                    code,
                    location=location,
                    evidence=[
                        Evidence(
                            source=result.source,
                            summary=f"сервер погодився на {result.cipher} ({result.version})",
                            request_ids=[result.request_id],
                        )
                    ],
                    params={"cipher": result.cipher or "?"},
                )
            elif result.error_kind == "refused_protocol":
                refused.append(label)
            else:
                ctx.limit(f"Не вдалося перевірити {label}: {result.error or result.error_kind}")
        if refused:
            ctx.ok("Сервер відмовляється від слабких шифрів: " + "; ".join(refused))


def _verify_evidence(result: TlsResult) -> Evidence:
    return Evidence(
        source=result.source,
        summary=f"перевірка ({result.trust}): {result.verify_error}",
        data={"verify_code": result.verify_code},
        request_ids=[result.request_id],
    )


def _short_issuer(issuer: str) -> str:
    for part in issuer.split(","):
        if part.startswith("O="):
            return part[2:]
    return issuer
