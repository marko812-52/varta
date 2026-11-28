"""Вміст головної сторінки: SRI для сторонніх скриптів, змішаний вміст, кешування.

Усі три — пасивні: аналізують головну сторінку, яку вже завантажено, і нових запитів
до цілі не роблять. Сторонні ресурси (CDN, аналітика) НЕ завантажуються — лише згадуються.
"""

from __future__ import annotations

import re

from sec_auditor.checks.base import Check, register
from sec_auditor.checks.web.cookies import parse_set_cookie, session_likelihood
from sec_auditor.checks.web.headers import parse_csp
from sec_auditor.checks.web.page import PageInfo, Resource, home_page, is_third_party
from sec_auditor.core.errors import CheckSkipped
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Confidence, Evidence, Severity
from sec_auditor.targets import TargetKind

MAX_LISTED = 8  # скільки адрес показувати в доказі

# Скрипти й стилі, для яких SRI технічно неможливий: їхній вміст змінюється (аналітика)
# або залежить від браузера (Google Fonts). Для них захист — CSP, а не integrity.
DYNAMIC_HOSTS = (
    "fonts.googleapis.com",
    "www.googletagmanager.com",
    "googletagmanager.com",
    "www.google-analytics.com",
    "google-analytics.com",
    "connect.facebook.net",
    "www.google.com",
    "www.gstatic.com",
    "js.stripe.com",
    "challenges.cloudflare.com",
    "static.cloudflareinsights.com",
)


async def _page_or_skip(ctx: CheckContext) -> PageInfo:
    page = await home_page(ctx)
    if page is None:
        raise CheckSkipped("Головна сторінка недоступна або не HTML — нема чого аналізувати")
    return page


def _listing(resources: list[Resource]) -> str:
    urls = [r.url for r in resources[:MAX_LISTED]]
    more = len(resources) - len(urls)
    return ", ".join(urls) + (f" і ще {more}" if more > 0 else "")


def _page_evidence(page: PageInfo, summary: str, urls: list[str]) -> Evidence:
    return Evidence(
        source=page.response.source,
        summary=summary,
        data={"resources": urls[:MAX_LISTED], "count": len(urls)},
        request_ids=[page.response.request_id],
    )


# --- SRI -----------------------------------------------------------------------------------


@register
class SubresourceIntegrityCheck(Check):
    id = "web.sri"
    name = "SRI для сторонніх скриптів і стилів"
    category = Category.WEB
    severity = Severity.LOW
    target_kinds = frozenset({TargetKind.WEB})
    description = "чи мають скрипти й стилі зі сторонніх CDN атрибут integrity (SRI)"
    why_safe = "Аналізую вже завантажену головну сторінку. Сторонні ресурси не завантажую."
    codes = ("WEB-SRI-MISSING",)

    async def run(self, ctx: CheckContext) -> None:
        ctx.step("Шукаю сторонні скрипти й стилі та атрибут integrity")
        page = await _page_or_skip(ctx)
        third = [
            r
            for r in page.of_kind("active")
            if (r.tag == "script" or (r.tag == "link" and "stylesheet" in r.rel.split()))
            and is_third_party(ctx, r)
        ]
        # Лише те, що сторінка справді завантажує (не звичайні посилання на інші сайти).
        hosts = sorted(
            {r.host for r in page.resources if r.kind != "link" and is_third_party(ctx, r)}
        )
        if hosts:
            shown = ", ".join(hosts[:12]) + (f" і ще {len(hosts) - 12}" if len(hosts) > 12 else "")
            ctx.limit(
                f"Сторінка завантажує ресурси з адрес поза межами перевірки (лише згадую): {shown}"
            )
        if not third:
            ctx.ok("Сторонніх скриптів і стилів немає — SRI не потрібен")
            return
        dynamic = [r for r in third if r.host in DYNAMIC_HOSTS and not r.integrity]
        missing = [r for r in third if not r.integrity and r.host not in DYNAMIC_HOSTS]
        if dynamic:
            ctx.limit(
                "Для динамічних сторонніх скриптів SRI неможливий (вміст змінюється): "
                + ", ".join(sorted({r.host for r in dynamic}))
                + ". Для них важливіша сувора CSP."
            )
        if missing:
            ctx.add(
                "WEB-SRI-MISSING",
                location=page.url,
                evidence=[
                    _page_evidence(
                        page,
                        f"{len(missing)} сторонніх скриптів/стилів без integrity",
                        [r.url for r in missing],
                    )
                ],
                params={
                    "count": len(missing),
                    "resources": _listing(missing),
                    "hosts": ", ".join(sorted({r.host for r in missing})),
                },
            )
        elif not dynamic:
            ctx.ok(f"Усі сторонні скрипти й стилі ({len(third)}) мають integrity (SRI)")


# --- змішаний вміст ------------------------------------------------------------------------


@register
class MixedContentCheck(Check):
    id = "web.mixed"
    name = "Змішаний вміст (HTTP на HTTPS-сторінці)"
    category = Category.WEB
    severity = Severity.MEDIUM
    target_kinds = frozenset({TargetKind.WEB})
    description = "чи не підвантажує HTTPS-сторінка скрипти, стилі, зображення чи форми по HTTP"
    why_safe = "Аналізую вже завантажену головну сторінку. Нових запитів немає."
    codes = ("WEB-MIXED-FORM", "WEB-MIXED-ACTIVE", "WEB-MIXED-PASSIVE")

    async def run(self, ctx: CheckContext) -> None:
        ctx.step("Шукаю ресурси й форми, що йдуть по незахищеному HTTP")
        page = await _page_or_skip(ctx)
        if not page.is_https:
            raise CheckSkipped("Сторінка працює не через HTTPS — змішаного вмісту тут не буває")
        csp = parse_csp(page.response.headers.get("content-security-policy", ""))
        upgraded = "upgrade-insecure-requests" in csp or "block-all-mixed-content" in csp
        if upgraded:
            ctx.ok("CSP просить браузер самостійно переводити ресурси на HTTPS")
        confidence = Confidence.LOW if upgraded else Confidence.HIGH
        groups = {
            "WEB-MIXED-FORM": [r for r in page.of_kind("form") if r.scheme == "http"],
            "WEB-MIXED-ACTIVE": [r for r in page.of_kind("active") if r.scheme == "http"],
            "WEB-MIXED-PASSIVE": [r for r in page.of_kind("passive") if r.scheme == "http"],
        }
        labels = {
            "WEB-MIXED-FORM": "форм надсилаються по HTTP",
            "WEB-MIXED-ACTIVE": "скриптів/стилів/фреймів по HTTP",
            "WEB-MIXED-PASSIVE": "зображень/медіа по HTTP",
        }
        for code, items in groups.items():
            if not items:
                continue
            ctx.add(
                code,
                location=page.url,
                evidence=[
                    _page_evidence(page, f"{len(items)} {labels[code]}", [r.url for r in items])
                ],
                params={"count": len(items), "resources": _listing(items)},
                confidence=confidence,
            )
        if not any(groups.values()):
            ctx.ok("Змішаного вмісту немає: усі ресурси й форми — через HTTPS")


# --- кешування -----------------------------------------------------------------------------

_DIRECTIVE = re.compile(r"([a-z-]+)(?:\s*=\s*\"?([^\",]*)\"?)?", re.I)


def cache_directives(value: str) -> dict[str, str]:
    """`public, max-age=600` → {"public": "", "max-age": "600"}."""
    return {m.group(1).lower(): (m.group(2) or "").strip() for m in _DIRECTIVE.finditer(value)}


def shared_cacheable(directives: dict[str, str]) -> bool:
    """Чи дозволяє відповідь зберігати її в СПІЛЬНИХ кешах (проксі, CDN)."""
    if {"private", "no-store", "no-cache"} & directives.keys():
        return False
    if "public" in directives:
        return True
    s_maxage = directives.get("s-maxage", "")
    return s_maxage.isdigit() and int(s_maxage) > 0


@register
class CachingCheck(Check):
    id = "web.caching"
    name = "Кешування сторінок із сесією"
    category = Category.WEB
    severity = Severity.MEDIUM
    target_kinds = frozenset({TargetKind.WEB})
    description = "чи не дозволено проксі й CDN кешувати відповідь, що встановлює сесійну cookie"
    why_safe = "Читаю лише заголовки вже отриманих відповідей. Значення cookies не зберігаю."
    codes = ("WEB-CACHE-SESSION-PUBLIC", "WEB-CACHE-SESSION-UNSPECIFIED")

    async def run(self, ctx: CheckContext) -> None:
        ctx.step("Перевіряю, чи можна закешувати відповідь із сесійною cookie")
        observations = await ctx.page_observations()
        if not observations:
            raise CheckSkipped("Головна сторінка недоступна — нема чого аналізувати")
        ctx.limit("Сторінки після входу не перевірялися — кешування там важливіше")
        reported = seen_session = False
        for response in observations:
            sessions = []
            for header in response.headers.get_list("set-cookie"):
                info = parse_set_cookie(header)
                if info is not None and session_likelihood(info.name):
                    sessions.append(info.name)
            seen_session = seen_session or bool(sessions)
            if not sessions or reported:
                continue
            cache_control = response.headers.get("cache-control", "")
            directives = cache_directives(cache_control)
            params = {
                "url": response.url,
                "cookies": ", ".join(sessions),
                "cache_control": cache_control or "—",
            }
            evidence = [
                Evidence(
                    source=response.source,
                    summary=f"Set-Cookie {', '.join(sessions)}; Cache-Control: {cache_control or '(немає)'}",
                    request_ids=[response.request_id],
                )
            ]
            if shared_cacheable(directives):
                ctx.add(
                    "WEB-CACHE-SESSION-PUBLIC",
                    location=response.url,
                    evidence=evidence,
                    params=params,
                )
                reported = True
            elif not cache_control:
                ctx.add(
                    "WEB-CACHE-SESSION-UNSPECIFIED",
                    location=response.url,
                    evidence=evidence,
                    params=params,
                    confidence=Confidence.MEDIUM,
                )
                reported = True
        if not seen_session:
            ctx.ok("Головна сторінка не встановлює сесійних cookies — чужу сесію не закешують")
        elif not reported:
            ctx.ok("Відповіді із сесійними cookies не дозволено кешувати спільним кешам")
