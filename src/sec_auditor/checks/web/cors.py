"""CORS: чи дозволяє сайт будь-якому чужому домену читати свої відповіді.

Безпечний активний режим. Звичайний GET з вигаданим заголовком Origin — так робить браузер,
коли сторінка з іншого сайту звертається до цього. Cookies ми не надсилаємо (клієнт технічно
не вміє), тож даних жодного користувача не отримуємо — лише читаємо заголовки відповіді.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from sec_auditor.checks.base import Check, PlannedRequest, register
from sec_auditor.checks.web.page import home_page, is_third_party
from sec_auditor.core.errors import CheckSkipped
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import (
    Category,
    Confidence,
    Evidence,
    EvidenceLevel,
    Intensity,
    Mode,
    Severity,
)
from sec_auditor.net.http import HttpResponseData
from sec_auditor.targets import Target, TargetKind

MAX_URLS = 3


def _is_api_like(path: str) -> bool:
    return path.startswith(("/api", "/graphql", "/v1/", "/v2/")) or path.endswith(".json")


def _cors(response: HttpResponseData) -> tuple[str | None, bool]:
    acao = response.headers.get("access-control-allow-origin")
    creds = response.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
    return (acao.strip() if acao else None), creds


@register
class CorsCheck(Check):
    id = "web.cors"
    name = "CORS: хто може читати відповіді сайту"
    category = Category.WEB
    severity = Severity.HIGH
    mode = Mode.SAFE_ACTIVE
    target_kinds = frozenset({TargetKind.WEB, TargetKind.API})
    min_intensity = Intensity.DEEP
    description = "чи не дозволяє сайт довільному чужому домену читати свої відповіді (CORS)"
    why_safe = (
        "Звичайні GET-запити з вигаданим заголовком Origin — так робить браузер. Cookies не "
        "надсилаю, тож нічиїх даних не отримую: лише читаю заголовки відповіді."
    )
    safe_proof = (
        "В Origin — вигаданий домен sa<маркер>.invalid: зона .invalid за RFC 2606 не існує й "
        "нікуди не веде. Доказ — сервер повернув саме цей домен в Access-Control-Allow-Origin. "
        "Відповідь сторінки ми не використовуємо й не зберігаємо — лише заголовки CORS."
    )
    codes = (
        "WEB-CORS-ORIGIN-REFLECTED-CREDS",
        "WEB-CORS-NULL-ORIGIN-CREDS",
        "WEB-CORS-ORIGIN-REFLECTED",
    )

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        return [
            PlannedRequest(
                "http",
                f"GET {target.display} і до {MAX_URLS - 1} API-адрес з головної з Origin: "
                "https://saМАРКЕР.invalid",
                "чи відбиває сервер чужий Origin",
            ),
            PlannedRequest(
                "http",
                "GET ... з Origin: null (якщо попередній не відбито)",
                "чи довіряє origin null",
            ),
        ]

    async def run(self, ctx: CheckContext) -> None:
        page = await home_page(ctx)
        observations = await ctx.page_observations()
        if not observations:
            raise CheckSkipped("Головна сторінка недоступна — нема що перевіряти")
        urls = [observations[0].url]
        if page is not None:
            for res in page.of_kind("link"):
                path = urlsplit(res.url).path
                if (
                    not is_third_party(ctx, res)
                    and _is_api_like(path)
                    and ctx.scan.scope.allows_url(res.url)
                    and res.url.split("?")[0] not in {u.split("?")[0] for u in urls}
                ):
                    urls.append(res.url)
        clean = 0
        for url in urls[:MAX_URLS]:
            if await self._probe(ctx, url):
                clean += 1
        if clean == len(urls[:MAX_URLS]):
            ctx.ok("Сайт не дозволяє довільним чужим доменам читати відповіді (CORS закритий)")

    async def _probe(self, ctx: CheckContext, url: str) -> bool:
        """True — проблем немає."""
        path = urlsplit(url).path or "/"
        origin = f"https://{ctx.marker()}.invalid"
        ctx.step(f"Перевіряю CORS для {path}: чи відбивається чужий Origin")
        exchange = await ctx.http_get(
            url,
            "чи відбиває сервер вигаданий Origin (CORS)",
            headers={"origin": origin},
            follow_redirects=False,
        )
        response = exchange.final
        if response is None:
            return True
        acao, creds = _cors(response)
        if acao == origin:
            code = "WEB-CORS-ORIGIN-REFLECTED-CREDS" if creds else "WEB-CORS-ORIGIN-REFLECTED"
            ctx.add(
                code,
                location=url,
                evidence=[
                    Evidence(
                        source=response.source,
                        summary=(
                            f"Origin: {origin} → Access-Control-Allow-Origin: {acao}"
                            + ("; Access-Control-Allow-Credentials: true" if creds else "")
                        ),
                        data={"origin": origin, "credentials": creds, "status": response.status},
                        request_ids=[response.request_id],
                        is_poc=True,
                    )
                ],
                params={"path": path, "origin": origin},
                level=EvidenceLevel.PROVEN,
            )
            return False

        exchange = await ctx.http_get(
            url,
            "чи довіряє сервер Origin: null (CORS)",
            headers={"origin": "null"},
            follow_redirects=False,
        )
        response = exchange.final
        if response is None:
            return True
        acao, creds = _cors(response)
        if acao == "null" and creds:
            ctx.add(
                "WEB-CORS-NULL-ORIGIN-CREDS",
                location=url,
                evidence=[
                    Evidence(
                        source=response.source,
                        summary="Origin: null → Access-Control-Allow-Origin: null; credentials: true",
                        request_ids=[response.request_id],
                    )
                ],
                params={"path": path},
                confidence=Confidence.HIGH,
            )
            return False
        return True
