"""HTTP-методи: які методи сервер оголошує як дозволені.

Безпечний активний режим. Один запит OPTIONS — «які методи ви підтримуєте?». Самі небезпечні
методи (PUT, DELETE, TRACE...) ми НЕ надсилаємо ніколи: HTTP-клієнт технічно вміє лише
GET, HEAD і OPTIONS. Тому чи справді метод працює — невідомо, і впевненість низька.
"""

from __future__ import annotations

from sec_auditor.checks.base import Check, PlannedRequest, register
from sec_auditor.core.errors import CheckSkipped
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Confidence, Evidence, Intensity, Mode, Severity
from sec_auditor.targets import Target, TargetKind

DANGEROUS = (
    "PUT",
    "DELETE",
    "PATCH",
    "TRACE",
    "TRACK",
    "CONNECT",
    "PROPFIND",
    "PROPPATCH",
    "MKCOL",
    "COPY",
    "MOVE",
    "LOCK",
    "UNLOCK",
)


@register
class HttpMethodsCheck(Check):
    id = "web.methods"
    name = "HTTP-методи"
    category = Category.WEB
    severity = Severity.LOW
    mode = Mode.SAFE_ACTIVE
    target_kinds = frozenset({TargetKind.WEB, TargetKind.API})
    min_intensity = Intensity.DEEP
    description = "чи не оголошує сервер методи, що змінюють дані (PUT, DELETE) або TRACE"
    why_safe = "Один запит OPTIONS. Небезпечні методи не надсилаються ніколи."
    safe_proof = (
        "Лише OPTIONS — стандартний запит «які методи дозволено», він нічого не змінює. Доказ — "
        "заголовок Allow у відповіді. Перевірити, чи метод справді працює, можна було б лише "
        "надіславши його, а це заборонено, тому рівень — «Виявлено»."
    )
    codes = ("WEB-METHODS-DANGEROUS",)

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        return [PlannedRequest("http", f"OPTIONS {target.display}/", "які методи оголошує сервер")]

    async def run(self, ctx: CheckContext) -> None:
        observations = await ctx.page_observations()
        if not observations:
            raise CheckSkipped("Головна сторінка недоступна — нема що перевіряти")
        url = observations[0].url
        ctx.step("Питаю сервер, які HTTP-методи він дозволяє (OPTIONS)")
        exchange = await ctx.http_get(
            url, "дізнатися дозволені методи (OPTIONS)", method="OPTIONS", follow_redirects=False
        )
        response = exchange.final
        if response is None:
            raise CheckSkipped("Сервер не відповів на OPTIONS")
        allow = response.headers.get("allow", "")
        methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
        if not methods:
            ctx.ok(f"Сервер не перелічує дозволених методів (HTTP {response.status})")
            return
        risky = [m for m in DANGEROUS if m in methods]
        if not risky:
            ctx.ok(f"Оголошено лише безпечні методи: {', '.join(sorted(methods))}")
            return
        ctx.add(
            "WEB-METHODS-DANGEROUS",
            location=url,
            evidence=[
                Evidence(
                    source=response.source,
                    summary=f"OPTIONS → Allow: {allow}",
                    request_ids=[response.request_id],
                )
            ],
            params={"methods": ", ".join(risky), "allow": allow},
            confidence=Confidence.LOW,
        )
        ctx.limit("Чи справді ці методи працюють, не перевірялось: їх надсилання заборонено")
