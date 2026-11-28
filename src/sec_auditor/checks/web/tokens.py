"""JWT у cookies головної сторінки: алгоритм підпису, строк дії, підозрілі поля.

Пасивно: токен видав нам сам сайт як звичайному відвідувачу. Ми лише декодуємо base64-частини
заголовка й корисного навантаження (це не розшифрування — вони не зашифровані).

Заборонено й ніколи не робиться (розділ 1 ТЗ):
* підробляти токен (alg=none, чужий підпис) і надсилати його серверу — це обхід автентифікації;
* підбирати секрет HMAC-підпису — це підбір паролів.

Значення токена й полів НЕ зберігаються: у доказі лише назва cookie, алгоритм, назви полів,
строк дії й довжина токена.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Any

from sec_auditor.checks.base import Check, register
from sec_auditor.core.errors import CheckSkipped
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Confidence, Evidence, Severity
from sec_auditor.net.http import HttpResponseData
from sec_auditor.targets import TargetKind

_JWT = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*$")
SENSITIVE_CLAIMS = re.compile(r"pass(word|wd)?|secret|ssn|card|cvv|pin$|api[_-]?key|private", re.I)
MAX_LIFETIME_S = 30 * 86_400


@dataclass
class JwtFacts:
    cookie: str
    alg: str
    claims: list[str] = field(default_factory=list)  # лише НАЗВИ полів
    lifetime_s: int | None = None  # exp − iat (якщо обидва є)
    has_exp: bool = False
    length: int = 0


def _b64json(part: str) -> Any:
    padded = part + "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))


def decode_jwt(cookie: str, value: str) -> JwtFacts | None:
    """Факти про JWT або None, якщо значення — не JWT. Саме значення не повертається."""
    if not _JWT.match(value):
        return None
    head, payload, _ = value.split(".")
    try:
        header = _b64json(head)
        body = _b64json(payload)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or "alg" not in header or not isinstance(body, dict):
        return None
    exp, iat = body.get("exp"), body.get("iat")
    lifetime = None
    if isinstance(exp, (int, float)) and isinstance(iat, (int, float)):
        lifetime = int(exp - iat)
    return JwtFacts(
        cookie=cookie,
        alg=str(header.get("alg"))[:20],
        claims=sorted(str(k)[:40] for k in body)[:30],
        lifetime_s=lifetime,
        has_exp=isinstance(exp, (int, float)),
        length=len(value),
    )


def jwt_cookies(response: HttpResponseData) -> list[JwtFacts]:
    found: list[JwtFacts] = []
    for header in response.headers.get_list("set-cookie"):
        pair = header.split(";", 1)[0]
        if "=" not in pair:
            continue
        name, value = pair.split("=", 1)
        facts = decode_jwt(name.strip(), value.strip().strip('"'))
        if facts is not None:
            found.append(facts)
    return found


@register
class JwtCheck(Check):
    id = "web.jwt"
    name = "JWT-токени в cookies"
    category = Category.WEB
    severity = Severity.HIGH
    target_kinds = frozenset({TargetKind.WEB, TargetKind.API})
    description = "алгоритм підпису, строк дії й підозрілі поля JWT, які сайт видає відвідувачу"
    why_safe = (
        "Лише декодую токен, який сайт сам видав. Не підробляю його, не надсилаю назад і не "
        "підбираю ключ. Значення токена не зберігаю."
    )
    codes = ("WEB-JWT-ALG-NONE", "WEB-JWT-SENSITIVE-CLAIMS", "WEB-JWT-LONG-LIFETIME")

    async def run(self, ctx: CheckContext) -> None:
        ctx.step("Шукаю JWT-токени в cookies і перевіряю їхні параметри")
        responses: list[HttpResponseData] = []
        for root in (await ctx.https_root(), await ctx.http_root()):
            responses += root.exchange.responses
        if not responses:
            raise CheckSkipped("Головна сторінка недоступна — нема чого аналізувати")
        ctx.limit("Токени, які видаються лише після входу, не перевірялися")
        seen: set[str] = set()
        for response in responses:
            for facts in jwt_cookies(response):
                if facts.cookie in seen:
                    continue
                seen.add(facts.cookie)
                self._analyze(ctx, response, facts)
        if not seen:
            ctx.ok("Головна сторінка не видає JWT у cookies")

    def _analyze(self, ctx: CheckContext, response: HttpResponseData, facts: JwtFacts) -> None:
        evidence = [
            Evidence(
                source=response.source,
                summary=(
                    f"cookie {facts.cookie}: JWT, alg={facts.alg}, поля: {', '.join(facts.claims)}"
                ),
                data={"length": facts.length, "alg": facts.alg, "claims": facts.claims},
                request_ids=[response.request_id],
            )
        ]
        params = {"name": facts.cookie, "alg": facts.alg, "url": response.url}
        location = f"{response.url} (cookie {facts.cookie})"
        problems = False
        if facts.alg.lower() == "none":
            problems = True
            ctx.add(
                "WEB-JWT-ALG-NONE",
                location=location,
                evidence=evidence,
                params=params,
                # Чи ПРИЙМАЄ сервер непідписані токени — не перевіряємо (це вже обхід автентифікації).
                confidence=Confidence.MEDIUM,
            )
        sensitive = [c for c in facts.claims if SENSITIVE_CLAIMS.search(c)]
        if sensitive:
            problems = True
            ctx.add(
                "WEB-JWT-SENSITIVE-CLAIMS",
                location=location,
                evidence=evidence,
                params={**params, "claims": ", ".join(sensitive)},
                confidence=Confidence.MEDIUM,
            )
        too_long = facts.lifetime_s is not None and facts.lifetime_s > MAX_LIFETIME_S
        if not facts.has_exp or too_long:
            problems = True
            lifetime = (
                "без строку дії (немає exp)"
                if not facts.has_exp
                else f"діє {facts.lifetime_s // 86_400} дн."  # type: ignore[operator]
            )
            ctx.add(
                "WEB-JWT-LONG-LIFETIME",
                location=location,
                evidence=evidence,
                params={**params, "lifetime": lifetime},
            )
        if not problems:
            ctx.ok(f"JWT у cookie {facts.cookie}: підписаний ({facts.alg}), строк дії обмежено")
