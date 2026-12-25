"""Open redirect: чи перенаправляє сайт на будь-яку адресу з параметра.

Безпечний активний режим. Параметри беремо лише з посилань і GET-форм головної сторінки,
схожих на «куди повернутися» (next, url, redirect, return...). «Небезпечні» посилання
(вихід, видалення) пропускаються ще на етапі збору — як і для перевірки XSS.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from varta.checks.base import Check, PlannedRequest, register
from varta.checks.web.page import home_page
from varta.checks.web.reflection import Candidate, collect_candidates
from varta.core.errors import CheckSkipped
from varta.engine.context import CheckContext
from varta.models import Category, Evidence, EvidenceLevel, Intensity, Mode, Severity
from varta.net.http import REDIRECT_CODES
from varta.targets import Target, TargetKind

MAX_PARAMS = {Intensity.DEEP: 4, Intensity.MAX: 8}
REDIRECT_PARAM = re.compile(
    r"^(next|url|uri|redirect(_?(ur[il]|to))?|redir|return(_?(to|ur[il]))?|returnto|continue|"
    r"dest(ination)?|goto|go|target|to|back(_?url)?|forward|out|r|u|link|callback)$",
    re.I,
)


def is_redirect_param(cand: Candidate) -> bool:
    if REDIRECT_PARAM.match(cand.name):
        return True
    value = dict(cand.params).get(cand.name, "")
    return value.startswith(("http://", "https://", "//")) and "redir" in cand.base.lower()


@register
class OpenRedirectCheck(Check):
    id = "web.redirect"
    name = "Open redirect (безпечний маркер)"
    category = Category.WEB
    severity = Severity.MEDIUM
    mode = Mode.SAFE_ACTIVE
    target_kinds = frozenset({TargetKind.WEB})
    min_intensity = Intensity.DEEP
    description = "чи перенаправляє сайт на довільну чужу адресу, передану в параметрі"
    why_safe = (
        "GET-запити до адрес, які вже є на сторінці. За редиректом не переходжу — лише читаю, "
        "куди сервер збирався відправити."
    )
    safe_proof = (
        "У параметр підставляється https://saМАРКЕР.invalid/ — домен у зоні .invalid (RFC 2606) "
        "гарантовано не існує. Ми НЕ йдемо за редиректом: доказ — заголовок Location з нашим "
        "маркером. Нікого нікуди не перенаправлено, даних не прочитано."
    )
    codes = ("WEB-OPEN-REDIRECT",)

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        limit = MAX_PARAMS.get(intensity, MAX_PARAMS[Intensity.DEEP])
        return [
            PlannedRequest(
                "http",
                f"GET <посилання з головної {target.display} з параметрами next/url/redirect…>"
                f"=https://saМАРКЕР.invalid/ (до {limit} параметрів, без переходу)",
                "чи перенаправляє сайт на довільну адресу",
            )
        ]

    async def run(self, ctx: CheckContext) -> None:
        page = await home_page(ctx)
        if page is None:
            raise CheckSkipped(
                "Головна сторінка недоступна або не HTML — нема з чого брати параметри"
            )
        limit = MAX_PARAMS.get(ctx.intensity, MAX_PARAMS[Intensity.DEEP])
        candidates, _ = collect_candidates(
            page.response.text(), page.url, ctx.scan.scope.allows_url, 50
        )
        candidates = [c for c in candidates if is_redirect_param(c)][:limit]
        if not candidates:
            raise CheckSkipped(
                "На головній сторінці немає параметрів перенаправлення (next, url…)",
                applicable=False,
            )
        vulnerable = 0
        for cand in candidates:
            for template in ("https://{host}/", "//{host}/"):
                host = f"{ctx.marker()}.invalid"
                payload = template.format(host=host)
                ctx.step(f"Перевіряю {cand.label}: куди перенаправить сайт")
                response = (
                    await ctx.http_get(
                        cand.url_with(payload),
                        f"безпечний доказ open redirect у {cand.name}: домен .invalid, без переходу",
                        follow_redirects=False,
                    )
                ).final
                if response is None or response.status not in REDIRECT_CODES:
                    continue
                location = response.headers.get("location", "")
                if urlsplit(urljoin(response.url, location)).hostname != host:
                    continue
                vulnerable += 1
                ctx.add(
                    "WEB-OPEN-REDIRECT",
                    location=cand.label,
                    evidence=[
                        Evidence(
                            source=response.source,
                            summary=f"GET {cand.label}={payload} → HTTP {response.status}, Location: {location}",
                            data={
                                "param": cand.name,
                                "marker": host,
                                "status": response.status,
                                "reproduce": cand.url_with(payload),
                            },
                            request_ids=[response.request_id],
                            is_poc=True,
                        )
                    ],
                    params={
                        "param": cand.name,
                        "path": urlsplit(cand.base).path or "/",
                        "url": cand.url_with(payload),
                    },
                    level=EvidenceLevel.PROVEN,
                )
                break
            else:
                ctx.ok(f"{cand.label}: на чужу адресу не перенаправляє")
        if not vulnerable:
            ctx.ok("Параметри перенаправлення не ведуть на довільні чужі адреси")
