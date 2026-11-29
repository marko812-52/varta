"""HTTPS і перенаправлення з HTTP на HTTPS."""

from __future__ import annotations

import asyncio

from sec_auditor.checks.base import Check, PlannedRequest, register
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Confidence, Evidence, Intensity, Severity
from sec_auditor.net.http import REDIRECT_CODES, HttpExchange
from sec_auditor.targets import Target, TargetKind

RETRY_DELAY_S = 2.0


@register
class HttpsCheck(Check):
    id = "web.https"
    name = "HTTPS і перенаправлення"
    category = Category.WEB
    severity = Severity.MEDIUM
    target_kinds = frozenset({TargetKind.WEB})
    description = "чи працює HTTPS і чи перенаправляє http:// на https://"
    why_safe = (
        "Відкриваю головну сторінку через http:// і https:// — так само, як браузер. "
        "Нічого не надсилаю і не змінюю."
    )
    codes = (
        "WEB-HTTPS-UNAVAILABLE",
        "WEB-HTTP-NO-REDIRECT",
        "WEB-HTTP-REDIRECT-TEMPORARY",
        "WEB-HTTP-REDIRECT-INSECURE-HOP",
        "WEB-REDIRECT-OUT-OF-SCOPE",
    )

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        return [
            PlannedRequest(
                "http", f"GET {target.base_url('https')}", "головна сторінка через HTTPS"
            ),
            PlannedRequest(
                "http",
                f"GET {target.base_url('http')} (+ до 5 редиректів у межах scope)",
                "чи є перенаправлення на HTTPS",
            ),
        ]

    async def run(self, ctx: CheckContext) -> None:
        ctx.step("Відкриваю сайт через HTTPS і HTTP")
        https = await ctx.https_root()
        http = await ctx.http_root()

        https_ok = https.ok
        if not https_ok:
            https_ok = await self._report_https_unavailable(ctx, https.url, https.exchange)

        if http.ok:
            await self._analyze_http(ctx, http.url, http.exchange)
        elif https_ok:
            ctx.ok(
                "Незашифрована версія сайту (порт 80) не відповідає — на HTTP відвідувачі не потраплять."
            )

        # Редиректи за межі scope — лише примітка (туди ми не ходимо).
        destinations = {
            ex.blocked_redirect
            for ex in (https.exchange, http.exchange)
            if ex.blocked_redirect is not None
        }
        for destination in sorted(destinations):
            ctx.add(
                "WEB-REDIRECT-OUT-OF-SCOPE",
                location=ctx.target.base_url("https"),
                evidence=[
                    Evidence(source="scope", summary=f"Location: {destination} — поза scope")
                ],
                params={"destination": destination, "scope": ", ".join(ctx.scan.scope.describe())},
            )

    async def _report_https_unavailable(
        self, ctx: CheckContext, url: str, exchange: HttpExchange
    ) -> bool:
        first_error = exchange.error
        # Друга незалежна спроба через кілька секунд: короткочасний збій мережі — не вразливість.
        ctx.step("HTTPS не відповів — повторюю спробу, щоб уникнути хибного спрацьовування")
        await asyncio.sleep(RETRY_DELAY_S)
        retry = await ctx.http_get(
            url, "повторна спроба HTTPS (захист від хибного спрацьовування)", verify=False
        )
        if retry.responses:
            ctx.step("HTTPS запрацював з другої спроби — це був тимчасовий збій")
            return True
        errors = [e for e in (first_error, retry.error) if e is not None]
        if errors and all(e.kind == "timeout" for e in errors):
            # Лише таймаути — це «не вдалося перевірити», а не доказ, що HTTPS немає
            # (реальний прогін: globo.com двічі не встиг відповісти й отримав хибну Medium).
            ctx.limit(
                f"HTTPS ({url}) двічі не відповів вчасно — наявність HTTPS не перевірено; "
                "спробуйте пізніше"
            )
            return False
        evidence: list[Evidence] = []
        for err in (first_error, retry.error):
            if err is not None:
                source = f"http#{err.request_id}" if err.request_id else f"http:{len(evidence)}"
                evidence.append(Evidence(source=source, summary=f"GET {url}: {err.message}"))
        if not evidence:
            evidence.append(Evidence(source="http:none", summary=f"GET {url}: немає відповіді"))
        message = first_error.message if first_error else "немає відповіді"
        ctx.add(
            "WEB-HTTPS-UNAVAILABLE",
            location=url,
            evidence=evidence,
            params={"host": ctx.target.display, "error": message},
        )
        return False

    async def _analyze_http(self, ctx: CheckContext, url: str, exchange: HttpExchange) -> None:
        chain = exchange.responses
        first = chain[0]
        urls = [r.url for r in chain]
        if exchange.blocked_redirect:
            urls.append(exchange.blocked_redirect)
        https_index = next((i for i, u in enumerate(urls) if u.startswith("https://")), None)

        if first.status in REDIRECT_CODES and https_index is not None:
            ctx.ok(f"HTTP перенаправляє на HTTPS (код {first.status}).")
            if first.status in (302, 303, 307):
                ctx.add(
                    "WEB-HTTP-REDIRECT-TEMPORARY",
                    location=url,
                    evidence=[
                        Evidence(
                            source=first.source,
                            summary=f"GET {url} → {first.status}",
                            request_ids=[first.request_id],
                        )
                    ],
                    params={"status": first.status, "host": ctx.target.display},
                )
            insecure_hops = [u for u in urls[1:https_index] if u.startswith("http://")]
            if insecure_hops:
                ctx.add(
                    "WEB-HTTP-REDIRECT-INSECURE-HOP",
                    location=url,
                    evidence=[
                        Evidence(
                            source=r.source,
                            summary=f"{r.url} → {r.status}",
                            request_ids=[r.request_id],
                        )
                        for r in chain
                    ],
                    params={"chain": " → ".join(urls), "host": ctx.target.display},
                )
            return

        final = chain[-1]
        if final.scheme == "http" and final.status < 400:
            # Підтверджуємо другим незалежним запитом, перш ніж звинувачувати сайт.
            confirm = await ctx.http_get(
                final.url,
                "повторна перевірка: чи справді немає редиректу на HTTPS",
                follow_redirects=False,
            )
            evidence = [
                Evidence(
                    source=final.source,
                    summary=f"GET {final.url} → {final.status} без редиректу на HTTPS",
                    request_ids=[final.request_id],
                )
            ]
            confidence = Confidence.HIGH
            again = confirm.final
            if again is not None and again.status not in REDIRECT_CODES and again.status < 400:
                evidence.append(
                    Evidence(
                        source=again.source,
                        summary=f"повторно: GET {again.url} → {again.status}",
                        request_ids=[again.request_id],
                    )
                )
            else:
                # Друга відповідь інша (балансувальник?) — лишаємо «Виявлено» з меншою впевненістю.
                confidence = Confidence.MEDIUM
            ctx.add(
                "WEB-HTTP-NO-REDIRECT",
                location=final.url,
                evidence=evidence,
                params={"status": final.status, "host": ctx.target.display},
                confidence=confidence,
            )
        else:
            ctx.step(f"HTTP відповідає кодом {final.status} без перенаправлення на HTTPS")
