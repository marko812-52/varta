"""Заголовки безпеки: HSTS, CSP (зі справжнім розбором директив), clickjacking,
X-Content-Type-Options, Referrer-Policy, Permissions-Policy, розкриття версій.

`analyze_headers` — чиста функція (заголовки → проблеми), тестується без мережі.
Перевірка застосовує її до КОЖНОЇ незалежної відповіді головної сторінки і зводить результат:
проблема в усіх відповідях → «Підтверджено»; лише в частині → нижча впевненість + примітка.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import httpx

from varta.checks.base import Check, PlannedRequest, register
from varta.core.errors import CheckSkipped
from varta.engine.context import CheckContext
from varta.models import Category, Confidence, Evidence, Intensity, Severity
from varta.net.http import HttpResponseData
from varta.targets import Target, TargetKind

HSTS_MIN_AGE = 15_552_000  # 180 днів
UNSAFE_REFERRER = {"unsafe-url", "no-referrer-when-downgrade"}
KNOWN_REFERRER = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
}
WEAK_SCRIPT_SOURCES = {"*", "http:", "https:", "data:", "blob:"}
VERSION_HEADERS = ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")
_META_REFERRER = re.compile(r"<meta[^>]+name=[\"']?referrer[\"']?[^>]*>", re.I)
_VERSION_RE = re.compile(r"\d+\.\d+")


@dataclass
class HeaderIssue:
    code: str
    header: str  # якого заголовка стосується (для «є не в усіх відповідях»)
    summary: str  # що побачили в цій відповіді
    params: dict[str, Any] = field(default_factory=dict)


def human_age(seconds: int) -> str:
    days = seconds // 86_400
    if days >= 365:
        return f"{days // 365} р." if days % 365 < 30 else f"{days} дн."
    if days >= 1:
        return f"{days} дн."
    return f"{seconds} с"


def parse_csp(policy: str) -> dict[str, list[str]]:
    """`default-src 'self'; script-src x y` → {"default-src": ["'self'"], "script-src": [...]}.

    За специфікацією CSP, якщо директива повторюється, діє ПЕРША — решту ігноруємо.
    """
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name not in directives:
            directives[name] = [t.lower() for t in tokens[1:]]
    return directives


def _policies(headers: httpx.Headers, name: str) -> list[dict[str, list[str]]]:
    # Кілька політик можуть прийти окремими заголовками або через кому в одному.
    raw = [p for value in headers.get_list(name) for p in value.split(",") if p.strip()]
    return [parse_csp(p) for p in raw]


def _script_sources(policy: dict[str, list[str]]) -> list[str] | None:
    if "script-src" in policy:
        return policy["script-src"]
    return policy.get("default-src")


def _inline_allowed(sources: list[str]) -> bool:
    if "'unsafe-inline'" not in sources:
        return False
    # Якщо є nonce/hash або 'strict-dynamic', браузери (CSP2+) ігнорують 'unsafe-inline'.
    return not any(
        s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or s == "'strict-dynamic'"
        for s in sources
    )


def _weak_sources(sources: list[str]) -> list[str]:
    if "'strict-dynamic'" in sources:
        return []  # зі strict-dynamic списки хостів і схем ігноруються
    return [s for s in sources if s in WEAK_SCRIPT_SOURCES or s.startswith("http://")]


def analyze_headers(
    headers: httpx.Headers, url: str, *, is_https: bool, body: str = ""
) -> tuple[list[HeaderIssue], list[str]]:
    """Повертає (проблеми, позитивні факти) для однієї відповіді."""
    issues: list[HeaderIssue] = []
    good: list[str] = []
    is_html = "html" in headers.get("content-type", "html").lower()

    # --- HSTS (має сенс лише для HTTPS-відповідей) ---
    if is_https:
        hsts_values = headers.get_list("strict-transport-security")
        if not hsts_values:
            issues.append(
                HeaderIssue(
                    "WEB-HDR-HSTS-MISSING",
                    "strict-transport-security",
                    "заголовка немає",
                    {"url": url, "detail": ""},
                )
            )
        else:
            hsts = hsts_values[0].lower()  # браузери враховують лише перший
            match = re.search(r"max-age\s*=\s*\"?(\d+)", hsts)
            max_age = int(match.group(1)) if match else 0
            if max_age == 0:
                issues.append(
                    HeaderIssue(
                        "WEB-HDR-HSTS-MISSING",
                        "strict-transport-security",
                        f"Strict-Transport-Security: {hsts_values[0]}",
                        {
                            "url": url,
                            "detail": f" (отримано «{hsts_values[0]}», max-age відсутній або 0)",
                        },
                    )
                )
            elif max_age < HSTS_MIN_AGE:
                issues.append(
                    HeaderIssue(
                        "WEB-HDR-HSTS-SHORT",
                        "strict-transport-security",
                        f"max-age={max_age}",
                        {"max_age": max_age, "max_age_human": human_age(max_age)},
                    )
                )
            else:
                extras = [x for x in ("includesubdomains", "preload") if x in hsts]
                good.append(
                    f"HSTS увімкнено на {human_age(max_age)}"
                    + (f" ({', '.join(extras)})" if extras else "")
                )
            if max_age > 0 and "includesubdomains" not in hsts:
                issues.append(
                    HeaderIssue(
                        "WEB-HDR-HSTS-NO-SUBDOMAINS",
                        "strict-transport-security",
                        "без includeSubDomains",
                        {"host": httpx.URL(url).host},
                    )
                )

    if is_html:
        # --- CSP ---
        policies = _policies(headers, "content-security-policy")
        report_only = headers.get("content-security-policy-report-only")
        policy_text = (headers.get("content-security-policy") or "")[:300]
        if not policies:
            if report_only:
                issues.append(
                    HeaderIssue(
                        "WEB-HDR-CSP-REPORT-ONLY",
                        "content-security-policy",
                        "лише Report-Only",
                        {"policy": report_only[:300]},
                    )
                )
            else:
                issues.append(
                    HeaderIssue(
                        "WEB-HDR-CSP-MISSING",
                        "content-security-policy",
                        "заголовка немає",
                        {"url": url},
                    )
                )
        else:
            script_policies = [s for p in policies if (s := _script_sources(p)) is not None]
            if not script_policies:
                issues.append(
                    HeaderIssue(
                        "WEB-HDR-CSP-NO-SCRIPT-CONTROL",
                        "content-security-policy",
                        "без script-src/default-src",
                        {"policy": policy_text},
                    )
                )
            else:
                # Ресурс дозволено, лише якщо його дозволяють УСІ політики — тож слабкість
                # рахуємо, тільки коли вона є в кожній політиці, що керує скриптами.
                weak = False
                if all(_inline_allowed(s) for s in script_policies):
                    weak = True
                    issues.append(
                        HeaderIssue(
                            "WEB-HDR-CSP-UNSAFE-INLINE",
                            "content-security-policy",
                            "'unsafe-inline' у script-src",
                            {"policy": policy_text},
                        )
                    )
                if all("'unsafe-eval'" in s for s in script_policies):
                    weak = True
                    issues.append(
                        HeaderIssue(
                            "WEB-HDR-CSP-UNSAFE-EVAL",
                            "content-security-policy",
                            "'unsafe-eval' у script-src",
                            {"policy": policy_text},
                        )
                    )
                weak_lists = [_weak_sources(s) for s in script_policies]
                if all(weak_lists):
                    weak = True
                    sources = ", ".join(sorted(set(weak_lists[0])))
                    issues.append(
                        HeaderIssue(
                            "WEB-HDR-CSP-WEAK-SOURCE",
                            "content-security-policy",
                            f"широкі джерела: {sources}",
                            {"sources": sources, "policy": policy_text},
                        )
                    )
                if not weak:
                    good.append("Налаштовано Content-Security-Policy без очевидних слабкостей")

        # --- Clickjacking: X-Frame-Options або CSP frame-ancestors ---
        xfo = (headers.get("x-frame-options") or "").strip().upper()
        frame_ancestors = [p["frame-ancestors"] for p in policies if "frame-ancestors" in p]
        fa_ok = any(
            fa and not any(t in ("*", "http:", "https:") for t in fa) for fa in frame_ancestors
        )
        if xfo in ("DENY", "SAMEORIGIN") or fa_ok:
            good.append(
                "Є захист від clickjacking ("
                + (
                    f"X-Frame-Options: {xfo}"
                    if xfo in ("DENY", "SAMEORIGIN")
                    else "CSP frame-ancestors"
                )
                + ")"
            )
        else:
            detail = (
                f" (X-Frame-Options «{xfo}» не підтримується сучасними браузерами)" if xfo else ""
            )
            issues.append(
                HeaderIssue(
                    "WEB-HDR-CLICKJACKING",
                    "x-frame-options",
                    "немає X-Frame-Options і frame-ancestors",
                    {"url": url, "detail": detail},
                )
            )

        # --- Referrer-Policy (може бути й у <meta name="referrer"> — не рахуємо це помилкою) ---
        rp_header = headers.get("referrer-policy")
        if rp_header:
            tokens = [
                t.strip().lower()
                for t in rp_header.split(",")
                if t.strip().lower() in KNOWN_REFERRER
            ]
            effective = tokens[-1] if tokens else ""  # діє останнє відоме браузеру значення
            if effective in UNSAFE_REFERRER:
                issues.append(
                    HeaderIssue(
                        "WEB-HDR-REFERRER-UNSAFE",
                        "referrer-policy",
                        f"Referrer-Policy: {effective}",
                        {"value": effective},
                    )
                )
            elif effective:
                good.append(f"Referrer-Policy: {effective}")
        elif _META_REFERRER.search(body):
            good.append('Referrer-Policy задано через <meta name="referrer">')
        else:
            issues.append(
                HeaderIssue("WEB-HDR-REFERRER-MISSING", "referrer-policy", "заголовка немає")
            )

        # --- Permissions-Policy ---
        if headers.get("permissions-policy") or headers.get("feature-policy"):
            good.append("Задано Permissions-Policy")
        else:
            issues.append(
                HeaderIssue(
                    "WEB-HDR-PERMISSIONS-POLICY-MISSING", "permissions-policy", "заголовка немає"
                )
            )

        # --- застарілий X-XSS-Protection ---
        xxss = headers.get("x-xss-protection")
        if xxss and xxss.strip().startswith("1"):
            issues.append(
                HeaderIssue(
                    "WEB-HDR-XXSS-DEPRECATED",
                    "x-xss-protection",
                    f"X-XSS-Protection: {xxss}",
                    {"value": xxss.strip()[:60]},
                )
            )

    # --- X-Content-Type-Options ---
    xcto = (headers.get("x-content-type-options") or "").strip().lower()
    if xcto != "nosniff":
        issues.append(
            HeaderIssue(
                "WEB-HDR-XCTO-MISSING",
                "x-content-type-options",
                f"значення: {xcto or 'відсутнє'}",
                {"url": url, "value": xcto or "відсутній"},
            )
        )
    else:
        good.append("X-Content-Type-Options: nosniff")

    # --- розкриття версій ПЗ ---
    disclosed = []
    server = headers.get("server", "")
    if _VERSION_RE.search(server):
        disclosed.append(f"Server: {server[:100]}")
    for name in VERSION_HEADERS:
        value = headers.get(name)
        if value:
            disclosed.append(f"{name}: {value[:100]}")
    if disclosed:
        values = "; ".join(disclosed)
        issues.append(
            HeaderIssue("WEB-HDR-VERSION-DISCLOSURE", "server", values, {"values": values})
        )
    else:
        good.append("Сервер не розкриває версії ПЗ у заголовках")
    return issues, good


@register
class SecurityHeadersCheck(Check):
    id = "web.headers"
    name = "Заголовки безпеки"
    category = Category.WEB
    severity = Severity.MEDIUM
    target_kinds = frozenset({TargetKind.WEB})
    description = "HSTS, CSP, захист від clickjacking та інші заголовки безпеки"
    why_safe = "Аналізую заголовки головної сторінки, яку вже завантажено. Нових запитів не роблю."
    codes = (
        "WEB-HDR-HSTS-MISSING",
        "WEB-HDR-HSTS-SHORT",
        "WEB-HDR-HSTS-NO-SUBDOMAINS",
        "WEB-HDR-CSP-MISSING",
        "WEB-HDR-CSP-NO-SCRIPT-CONTROL",
        "WEB-HDR-CSP-REPORT-ONLY",
        "WEB-HDR-CSP-UNSAFE-INLINE",
        "WEB-HDR-CSP-UNSAFE-EVAL",
        "WEB-HDR-CSP-WEAK-SOURCE",
        "WEB-HDR-CLICKJACKING",
        "WEB-HDR-XCTO-MISSING",
        "WEB-HDR-REFERRER-MISSING",
        "WEB-HDR-REFERRER-UNSAFE",
        "WEB-HDR-PERMISSIONS-POLICY-MISSING",
        "WEB-HDR-XXSS-DEPRECATED",
        "WEB-HDR-VERSION-DISCLOSURE",
        "WEB-HDR-INCONSISTENT",
    )

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        return []  # використовує вже завантажену головну сторінку

    async def run(self, ctx: CheckContext) -> None:
        ctx.step("Аналізую заголовки безпеки головної сторінки")
        observations = await ctx.page_observations()
        if not observations:
            raise CheckSkipped("Сайт не відповів через HTTPS — заголовки нема з чого аналізувати")
        if observations[0].status >= 400:
            ctx.limit(
                f"Головна сторінка повернула {observations[0].status} — заголовки можуть відрізнятися від звичайних сторінок"
            )

        results = [(obs, *_analyze(obs)) for obs in observations]
        total = len(observations)
        grouped: dict[str, list[tuple[HttpResponseData, HeaderIssue]]] = {}
        for obs, issues, _good in results:
            for issue in issues:
                grouped.setdefault(issue.code, []).append((obs, issue))

        # Зміна формату, редирект або відсутність HTTPS не доводять виправлення.
        # Лише успішні відповіді за тією самою адресою та однаковий висновок у всіх.
        if all(200 <= obs.status < 300 and obs.url == observations[0].url for obs in observations):
            url = observations[0].url
            verified = {"WEB-HDR-XCTO-MISSING", "WEB-HDR-VERSION-DISCLOSURE"}
            if all(obs.scheme == "https" for obs in observations) and not any(
                code.startswith("WEB-HDR-HSTS-") for code in grouped
            ):
                verified.update(code for code in self.codes if code.startswith("WEB-HDR-HSTS-"))
            if all("html" in obs.headers.get("content-type", "").lower() for obs in observations):
                verified.update({"WEB-HDR-CLICKJACKING", "WEB-HDR-PERMISSIONS-POLICY-MISSING"})
                if not any(code.startswith("WEB-HDR-CSP-") for code in grouped):
                    verified.update(code for code in self.codes if code.startswith("WEB-HDR-CSP-"))
            sources = len({obs.source for obs in observations})
            for code in sorted(verified.difference(grouped)):
                ctx.verified(code, url, sources=sources)

        inconsistent_headers: set[str] = set()
        for code, items in grouped.items():
            evidence = [
                Evidence(
                    source=obs.source,
                    summary=f"{obs.url} → {issue.summary}",
                    request_ids=[obs.request_id],
                )
                for obs, issue in items
            ]
            consistent = len(items) == total
            ctx.add(
                code,
                location=items[0][0].url,
                evidence=evidence,
                params=items[0][1].params,
                confidence=Confidence.HIGH if consistent else Confidence.MEDIUM,
            )
            header = items[0][1].header
            if not consistent and header not in inconsistent_headers:
                inconsistent_headers.add(header)
                affected = {obs.request_id for obs, _ in items}
                ctx.add(
                    "WEB-HDR-INCONSISTENT",
                    location=items[0][0].url,
                    evidence=[
                        Evidence(
                            source=o.source,
                            summary=f"{o.url}: {header} — {'проблема' if o.request_id in affected else 'гаразд'}",
                            request_ids=[o.request_id],
                        )
                        for o in observations
                    ],
                    params={"header": header, "present": total - len(items), "total": total},
                    confidence=Confidence.MEDIUM,
                )

        # «Що вже добре» — лише те, що добре в УСІХ відповідях.
        common_good = set(results[0][2])
        for _obs, _issues, good in results[1:]:
            common_good &= set(good)
        for message in results[0][2]:
            if message in common_good:
                ctx.ok(message)


def _analyze(obs: HttpResponseData) -> tuple[list[HeaderIssue], list[str]]:
    body = obs.text()[:200_000] if "html" in obs.headers.get("content-type", "").lower() else ""
    return analyze_headers(obs.headers, obs.url, is_https=obs.scheme == "https", body=body)
