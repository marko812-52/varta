"""Cookies: атрибути Secure, HttpOnly, SameSite.

Значення cookie НІКОЛИ не зберігаються і не виводяться — лише назва, атрибути й довжина
значення (розділ 1 ТЗ: секрети й персональні дані — тільки тип, місце і довжина).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from varta.checks.base import Check, PlannedRequest, register
from varta.core.errors import CheckSkipped
from varta.engine.context import CheckContext
from varta.models import Category, Confidence, Evidence, Intensity, Severity
from varta.net.http import HttpResponseData
from varta.targets import Target, TargetKind

# Назви, що вказують на сесію чи автентифікацію. Це евристика — тому знахідки про
# «сесійні» cookie мають середню впевненість, якщо назва не з відомого списку.
_KNOWN_SESSION = re.compile(
    r"^(phpsessid|jsessionid|asp\.net_sessionid|aspsessionid\w*|connect\.sid|laravel_session|"
    r"ci_session|django_session|sessionid|_session_id|wordpress_logged_in_\w+|wp_woocommerce_session_\w+)$",
    re.I,
)
_SESSION_HINT = re.compile(r"(sess|sid|auth|token|jwt|login|logged|remember|account|admin)", re.I)
# CSRF-токени (double-submit) мають бути доступні JS — HttpOnly для них не вимагаємо.
_CSRF = re.compile(r"(csrf|xsrf)", re.I)


@dataclass
class CookieInfo:
    name: str
    value_length: int
    secure: bool
    httponly: bool
    samesite: str | None
    attributes: list[str]

    def describe(self) -> str:
        attrs = "; ".join(self.attributes) or "без атрибутів"
        return f"{self.name}=<{self.value_length} символів, значення не зберігається>; {attrs}"


def parse_set_cookie(header: str) -> CookieInfo | None:
    """Розбирає один заголовок Set-Cookie. Значення одразу відкидаємо — лишаємо довжину."""
    parts = header.split(";")
    name, sep, value = parts[0].partition("=")
    name = name.strip()
    if not sep or not name:
        return None
    attrs: dict[str, str] = {}
    shown: list[str] = []
    for part in parts[1:]:
        key, _, attr_value = part.strip().partition("=")
        key_l = key.strip().lower()
        if not key_l:
            continue
        attrs[key_l] = attr_value.strip()
        # Domain/Path/Expires — не секрети, але й не потрібні; показуємо лише прапорці безпеки.
        if key_l in ("secure", "httponly"):
            shown.append(key.strip())
        elif key_l == "samesite":
            shown.append(f"SameSite={attr_value.strip()}")
    return CookieInfo(
        name=name,
        value_length=len(value.strip()),
        secure="secure" in attrs,
        httponly="httponly" in attrs,
        samesite=attrs.get("samesite") or None,
        attributes=shown,
    )


def session_likelihood(name: str) -> Confidence | None:
    """Чи схожа cookie на сесійну: HIGH — відома назва, MEDIUM — підказка в назві."""
    if _KNOWN_SESSION.match(name):
        return Confidence.HIGH
    if _SESSION_HINT.search(name):
        return Confidence.MEDIUM
    return None


@register
class CookiesCheck(Check):
    id = "web.cookies"
    name = "Cookies"
    category = Category.WEB
    severity = Severity.MEDIUM
    target_kinds = frozenset({TargetKind.WEB})
    description = "прапорці безпеки cookies (Secure, HttpOnly, SameSite)"
    why_safe = (
        "Читаю лише назви й прапорці cookies з уже отриманих відповідей. Значення не зберігаю."
    )
    codes = (
        "WEB-COOKIE-NO-SECURE-SESSION",
        "WEB-COOKIE-NO-SECURE",
        "WEB-COOKIE-NO-HTTPONLY-SESSION",
        "WEB-COOKIE-NO-SAMESITE-SESSION",
        "WEB-COOKIE-SAMESITE-NONE-INSECURE",
    )

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        return []

    async def run(self, ctx: CheckContext) -> None:
        ctx.step("Перевіряю прапорці безпеки cookies")
        responses: list[HttpResponseData] = []
        for root in (await ctx.https_root(), await ctx.http_root()):
            responses += [r for r in root.exchange.responses if r.scheme == "https"]
        # Ціль явно вказана як http:// (localhost, lab/) і HTTPS немає: HttpOnly й SameSite
        # усе одно варто перевірити. Відсутність Secure тут не знахідка — по HTTP Secure-cookie
        # не встановити взагалі, а проблему «немає HTTPS» уже показує окрема перевірка.
        plain_http = not responses and ctx.target.scheme == "http"
        if plain_http:
            responses = list((await ctx.http_root()).exchange.responses)
            if responses:
                ctx.limit("Сайт працює лише по HTTP — прапорець Secure для cookies не оцінюється")
        if not responses:
            raise CheckSkipped("Немає HTTPS-відповідей — cookies нема з чого аналізувати")

        seen: dict[str, list[tuple[HttpResponseData, CookieInfo]]] = {}
        for response in responses:
            for header in response.headers.get_list("set-cookie"):
                info = parse_set_cookie(header)
                if info is not None:
                    seen.setdefault(info.name, []).append((response, info))

        if not seen:
            ctx.ok("Головна сторінка не встановлює cookies")
            return

        clean: list[str] = []
        for name, items in sorted(seen.items()):
            response, info = items[0]
            evidence = [
                Evidence(
                    source=r.source,
                    summary=f"{r.url}: Set-Cookie {i.describe()}",
                    request_ids=[r.request_id],
                )
                for r, i in items
            ]
            params = {"name": name, "url": response.url, "value_length": info.value_length}
            session = session_likelihood(name)
            before = len(ctx.findings)
            # Не бачити cookie під час повторної перевірки недостатньо. Перевіряємо
            # атрибут тієї самої cookie на тій самій сторінці в усіх спостереженнях.
            if all(r.url == response.url and 200 <= r.status < 300 for r, _ in items):
                sources = len({r.source for r, _ in items})
                if all(i.secure for _, i in items):
                    code = "WEB-COOKIE-NO-SECURE-SESSION" if session else "WEB-COOKIE-NO-SECURE"
                    ctx.verified(code, response.url, name, sources=sources)
                if session and all(i.httponly for _, i in items):
                    ctx.verified(
                        "WEB-COOKIE-NO-HTTPONLY-SESSION", response.url, name, sources=sources
                    )
                if session and all(
                    (i.samesite or "").lower() in ("lax", "strict") for _, i in items
                ):
                    ctx.verified(
                        "WEB-COOKIE-NO-SAMESITE-SESSION", response.url, name, sources=sources
                    )
            if not info.secure and not plain_http:
                code = "WEB-COOKIE-NO-SECURE-SESSION" if session else "WEB-COOKIE-NO-SECURE"
                ctx.add(
                    code,
                    location=response.url,
                    evidence=evidence,
                    params=params,
                    confidence=session or Confidence.HIGH,
                )
            if session and not info.httponly and not _CSRF.search(name):
                ctx.add(
                    "WEB-COOKIE-NO-HTTPONLY-SESSION",
                    location=response.url,
                    evidence=evidence,
                    params=params,
                    confidence=session,
                )
            if session and info.samesite is None:
                ctx.add(
                    "WEB-COOKIE-NO-SAMESITE-SESSION",
                    location=response.url,
                    evidence=evidence,
                    params=params,
                    confidence=session,
                )
            if (
                info.samesite
                and info.samesite.lower() == "none"
                and not info.secure
                and not plain_http
            ):
                ctx.add(
                    "WEB-COOKIE-SAMESITE-NONE-INSECURE",
                    location=response.url,
                    evidence=evidence,
                    params=params,
                )
            if len(ctx.findings) == before:
                clean.append(name)
        if clean:
            ctx.ok(f"Cookies без зауважень: {', '.join(clean)}")
