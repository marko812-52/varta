"""Фінгерпринт: які технології на сайті, чи немає серед них відомо вразливих або застарілих.

Звідки беремо версії (усе — те, що бачить браузер звичайного відвідувача):
* заголовки Server / X-Powered-By;
* `<meta name="generator">`;
* адреси скриптів (`jquery-1.12.4.min.js`, `.../jquery/3.4.1/...`, `bootstrap@4.3.1`);
* банер на початку скрипта з того самого сайту (`/*! jQuery v1.12.4`) — лише перші 4 КБ,
  і лише якщо версії немає в адресі.

Зіставлення з CVE — за вбудованою таблицею (офлайн, без ключів і платних сервісів). Таблиця
навмисно невелика й перевірена вручну. Повна база OSV використовується для папки проєкту
(`audit code`, етап 5): там точні версії з lock-файлів, а з сайту версію видно лише приблизно.

Чесне застереження: дистрибутиви Linux часто латають старі версії, не змінюючи номера
(backport). Тому для серверного ПЗ ми кажемо «версія без підтримки», а не «є CVE», і ставимо
середню впевненість.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from sec_auditor.checks.base import Check, PlannedRequest, register
from sec_auditor.checks.web.page import PageInfo, home_page, is_third_party
from sec_auditor.core.errors import CheckSkipped
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Confidence, Evidence, Intensity, Severity
from sec_auditor.net.http import HttpResponseData
from sec_auditor.targets import Target, TargetKind

Version = tuple[int, ...]
MAX_BANNER_FETCHES = 3
BANNER_BYTES = 4096


def parse_version(text: str) -> Version:
    """`"3.4"` → (3, 4, 0). Доповнюємо нулями: інакше (3, 4) < (3, 4, 0) і «3.4» вважалась би старшою."""
    parts = [int(p) for p in text.split(".")[:3] if p.isdigit()]
    return tuple(parts + [0] * (3 - len(parts)))


def fmt(version: Version) -> str:
    return ".".join(str(p) for p in version)


@dataclass(frozen=True)
class KnownIssue:
    """Діапазон версій [since, before) з відомими вразливостями."""

    since: Version
    before: Version
    cves: tuple[str, ...]
    what: str  # коротко, що це за вразливість

    def affects(self, version: Version) -> bool:
        return self.since <= version < self.before


# Клієнтські бібліотеки: CVE з NVD/GitHub Advisory, діапазони — з офіційних повідомлень.
VULNERABLE_LIBS: dict[str, tuple[KnownIssue, ...]] = {
    "jQuery": (
        KnownIssue((0,), (1, 9, 0), ("CVE-2012-6708",), "XSS через $(рядок з HTML)"),
        KnownIssue((0,), (3, 0, 0), ("CVE-2015-9251",), "XSS у відповідях крос-доменних AJAX"),
        KnownIssue((0,), (3, 4, 0), ("CVE-2019-11358",), "prototype pollution у $.extend"),
        KnownIssue(
            (1, 2, 0),
            (3, 5, 0),
            ("CVE-2020-11022", "CVE-2020-11023"),
            "XSS у .html()/htmlPrefilter",
        ),
    ),
    "jQuery UI": (
        KnownIssue(
            (0,),
            (1, 13, 0),
            ("CVE-2021-41182", "CVE-2021-41183", "CVE-2021-41184"),
            "XSS у параметрах віджетів",
        ),
        KnownIssue((0,), (1, 13, 2), ("CVE-2022-31160",), "XSS у checkboxradio"),
    ),
    "Bootstrap": (
        KnownIssue(
            (0,),
            (3, 4, 0),
            ("CVE-2018-14040", "CVE-2018-14042", "CVE-2018-20676", "CVE-2018-20677"),
            "XSS через data-атрибути",
        ),
        KnownIssue((0,), (3, 4, 1), ("CVE-2019-8331",), "XSS у tooltip/popover"),
        KnownIssue(
            (4, 0, 0),
            (4, 1, 2),
            ("CVE-2018-14040", "CVE-2018-14041", "CVE-2018-14042"),
            "XSS через data-атрибути",
        ),
        KnownIssue((4, 0, 0), (4, 3, 1), ("CVE-2019-8331",), "XSS у tooltip/popover"),
    ),
    "Lodash": (
        KnownIssue(
            (0,),
            (4, 17, 21),
            ("CVE-2021-23337", "CVE-2020-28500"),
            "впровадження коду в template, ReDoS",
        ),
    ),
}


@dataclass(frozen=True)
class EndOfLife:
    product: str
    before: Version  # версії, старші за цю, більше не отримують оновлень безпеки
    since: str  # з якої дати (для пояснення)


# Серверне ПЗ, що за даними виробника більше не отримує оновлень безпеки (на листопад 2026).
END_OF_LIFE: tuple[EndOfLife, ...] = (
    EndOfLife("PHP", (8, 2), "PHP 8.1 — з 31.12.2025, старіші — раніше"),
    EndOfLife("Apache httpd", (2, 4), "гілка 2.2 — з 2017 року"),
    EndOfLife("Microsoft IIS", (10,), "IIS 8.5 (Windows Server 2012 R2) — з 10.10.2023"),
    EndOfLife("OpenSSL", (3, 0), "OpenSSL 1.1.1 — з 11.09.2023"),
    EndOfLife("AngularJS", (2,), "AngularJS 1.x — з 31.12.2021"),
)

# Регулярні вирази для адрес скриптів. Важливо: jQuery не повинен зловити jQuery UI.
_V = r"(\d+\.\d+(?:\.\d+)?)"
URL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("jQuery UI", re.compile(rf"jquery[-.]?ui[-.@/]{_V}|/jqueryui/{_V}/", re.I)),
    (
        "jQuery",
        re.compile(
            rf"jquery(?![-.]?ui)(?:[-.@]|\.min\.js\?ver=|\.js\?ver=){_V}|/jquery/{_V}/", re.I
        ),
    ),
    ("Bootstrap", re.compile(rf"bootstrap[-.@]{_V}|/(?:twitter-)?bootstrap/{_V}/", re.I)),
    (
        "AngularJS",
        re.compile(r"angular(?:js)?[-.@](1\.\d+\.\d+)|/angular\.js/(1\.\d+\.\d+)/", re.I),
    ),
    ("Lodash", re.compile(rf"lodash(?:\.js)?[-.@/]{_V}", re.I)),
)
BANNER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("jQuery UI", re.compile(r"jQuery UI - v(\d+\.\d+\.\d+)")),
    ("jQuery", re.compile(r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)")),
    ("Bootstrap", re.compile(r"Bootstrap v(\d+\.\d+\.\d+)")),
    ("AngularJS", re.compile(r"AngularJS v(1\.\d+\.\d+)")),
)
_LIB_NAME_HINT = re.compile(r"jquery|bootstrap|angular|lodash", re.I)
HEADER_PRODUCTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PHP", re.compile(r"PHP/(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("Apache httpd", re.compile(r"Apache/(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("nginx", re.compile(r"nginx/(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("Microsoft IIS", re.compile(r"Microsoft-IIS/(\d+\.\d+)", re.I)),
    ("OpenSSL", re.compile(r"OpenSSL/(\d+\.\d+\.\d+)", re.I)),
    ("ASP.NET", re.compile(r"ASP\.NET", re.I)),
    ("Express", re.compile(r"^Express$", re.I)),
)
GENERATORS = re.compile(
    r"(WordPress|Joomla!?|Drupal|TYPO3|Wix\.com|Squarespace|Ghost|Hugo|Jekyll|Gatsby|Next\.js|"
    r"Shopify|Bitrix|OpenCart|PrestaShop|Magento)\s*([\d.]*)",
    re.I,
)
# Ознаки режиму налагодження, що видно всім відвідувачам.
DEBUG_HEADERS = ("x-debug-token-link", "x-debug-token")
DEBUG_BODY_MARKERS = (
    ("Symfony Web Debug Toolbar", re.compile(r"sf-toolbar|id=\"sfwdt", re.I)),
    ("PHP DebugBar (Laravel)", re.compile(r"phpdebugbar", re.I)),
    ("Django Debug Toolbar", re.compile(r"id=\"djDebug\"", re.I)),
)


@dataclass
class Tech:
    product: str
    version: Version | None
    where: str  # звідки дізналися
    source: str  # ідентифікатор спостереження
    request_id: int
    # Версія так, як її показав сайт: «Drupal 8», а не доповнене нулями «8.0.0».
    shown: str = ""

    @property
    def version_text(self) -> str:
        return self.shown or (fmt(self.version) if self.version else "")

    @property
    def label(self) -> str:
        return f"{self.product} {self.version_text}" if self.version else self.product


def techs_from_headers(response: HttpResponseData) -> list[Tech]:
    found: list[Tech] = []
    for header in ("server", "x-powered-by"):
        value = response.headers.get(header, "")
        for product, pattern in HEADER_PRODUCTS:
            match = pattern.search(value)
            if match:
                raw = match.group(1) if match.groups() else ""
                found.append(
                    Tech(
                        product,
                        parse_version(raw) if raw else None,
                        f"заголовок {header}",
                        response.source,
                        response.request_id,
                        shown=raw,
                    )
                )
    return found


def techs_from_page(page: PageInfo) -> list[Tech]:
    found: list[Tech] = []
    r = page.response
    for generator in page.generators:
        match = GENERATORS.search(generator)
        if match:
            raw = match.group(2).strip(".")
            found.append(
                Tech(
                    match.group(1),
                    parse_version(raw) if raw else None,
                    "meta generator",
                    r.source,
                    r.request_id,
                    shown=raw,
                )
            )
    for res in page.resources:
        if res.tag not in ("script", "link"):
            continue
        for product, pattern in URL_PATTERNS:
            match = pattern.search(res.url)
            if match:
                raw = next(g for g in match.groups() if g)
                found.append(
                    Tech(
                        product,
                        parse_version(raw),
                        f"адреса {res.url}",
                        r.source,
                        r.request_id,
                        shown=raw,
                    )
                )
                break
    return found


def known_issues(tech: Tech) -> list[KnownIssue]:
    if tech.version is None:
        return []
    return [i for i in VULNERABLE_LIBS.get(tech.product, ()) if i.affects(tech.version)]


def end_of_life(tech: Tech) -> EndOfLife | None:
    if tech.version is None:
        return None
    for eol in END_OF_LIFE:
        if eol.product == tech.product and tech.version < eol.before:
            return eol
    return None


@register
class FingerprintCheck(Check):
    id = "web.fingerprint"
    name = "Технології, застарілі версії й налагодження"
    category = Category.WEB
    severity = Severity.MEDIUM
    target_kinds = frozenset({TargetKind.WEB})
    description = (
        "які технології видно на сайті, чи немає серед них бібліотек з відомими CVE "
        "або ПЗ без оновлень безпеки, чи не ввімкнено режим налагодження"
    )
    why_safe = (
        "Аналізую головну сторінку й заголовки. Якщо версії немає в адресі скрипта, читаю "
        "лише перші 4 КБ цього скрипта з того самого сайту — як браузер."
    )
    codes = ("WEB-TECH-VULNERABLE-LIB", "WEB-TECH-EOL", "WEB-DEBUG-EXPOSED", "WEB-TECH-INVENTORY")

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        return [
            PlannedRequest(
                "http",
                f"GET <до {MAX_BANNER_FETCHES} скриптів бібліотек з {target.display}> (перші 4 КБ)",
                "визначити версію бібліотеки, якщо її немає в адресі",
            )
        ]

    async def run(self, ctx: CheckContext) -> None:
        ctx.step("Визначаю технології та їхні версії")
        observations = await ctx.page_observations()
        if not observations:
            raise CheckSkipped("Головна сторінка недоступна — нема чого аналізувати")
        page = await home_page(ctx)
        techs: list[Tech] = []
        for response in observations[:1]:
            techs += techs_from_headers(response)
        if page is not None:
            techs += techs_from_page(page)
            techs += await self._banners(ctx, page, techs)
        self._debug(ctx, observations[0], page)

        # Одна технологія може трапитись кілька разів — лишаємо першу з найточнішою версією.
        unique: dict[str, Tech] = {}
        for tech in techs:
            current = unique.get(tech.product)
            if current is None or (current.version is None and tech.version is not None):
                unique[tech.product] = tech
        if not unique:
            ctx.ok("Сайт не розкриває, на яких технологіях працює")
            return

        clean = True
        for tech in unique.values():
            evidence = [
                Evidence(
                    source=tech.source,
                    summary=f"{tech.label} — {tech.where}",
                    request_ids=[tech.request_id],
                )
            ]
            issues = known_issues(tech)
            if issues:
                clean = False
                cves = sorted({c for i in issues for c in i.cves})
                fixed = fmt(max(i.before for i in issues))
                ctx.add(
                    "WEB-TECH-VULNERABLE-LIB",
                    location=page.url if page else observations[0].url,
                    evidence=evidence,
                    params={
                        "name": tech.product,
                        "version": tech.version_text,
                        "cves": ", ".join(cves),
                        "issues": "; ".join(f"{i.what} ({', '.join(i.cves)})" for i in issues),
                        "fixed": fixed,
                    },
                    confidence=Confidence.MEDIUM,
                )
            eol = end_of_life(tech)
            if eol is not None:
                clean = False
                ctx.add(
                    "WEB-TECH-EOL",
                    location=observations[0].url,
                    evidence=evidence,
                    params={
                        "name": tech.product,
                        "version": tech.version_text,
                        "since": eol.since,
                    },
                    confidence=Confidence.MEDIUM,
                )
        labels = sorted(t.label for t in unique.values())
        ctx.add(
            "WEB-TECH-INVENTORY",
            location=observations[0].url,
            evidence=[
                Evidence(
                    source=observations[0].source,
                    summary="; ".join(f"{t.label} ({t.where})" for t in unique.values())[:500],
                    request_ids=[observations[0].request_id],
                )
            ],
            params={"technologies": ", ".join(labels)},
        )
        if clean:
            ctx.ok("Серед знайдених технологій немає відомо вразливих версій із нашої таблиці")
        ctx.limit(
            "Зіставлення з CVE — за вбудованою таблицею популярних бібліотек; повну базу OSV "
            "застосовує перевірка папки проєкту («перевір папку …», `audit code`)"
        )

    async def _banners(self, ctx: CheckContext, page: PageInfo, known: list[Tech]) -> list[Tech]:
        """Версія з банера скрипта — лише для бібліотек без версії в адресі, з того самого сайту."""
        have = {t.product for t in known if t.version}
        found: list[Tech] = []
        candidates = [
            r
            for r in page.resources
            if r.tag == "script"
            and not is_third_party(ctx, r)
            and _LIB_NAME_HINT.search(urlsplit(r.url).path.rsplit("/", 1)[-1])
            and ctx.scan.scope.allows_url(r.url)
        ]
        for res in candidates[:MAX_BANNER_FETCHES]:
            exchange = await ctx.http_get(
                res.url,
                "прочитати банер бібліотеки (перші 4 КБ), щоб дізнатися версію",
                headers={"range": f"bytes=0-{BANNER_BYTES - 1}"},
                max_body=BANNER_BYTES,
                follow_redirects=False,
            )
            response = exchange.final
            if response is None or response.status not in (200, 206):
                continue
            head = response.body[:BANNER_BYTES].decode("utf-8", errors="replace")
            for product, pattern in BANNER_PATTERNS:
                match = pattern.search(head)
                if match and product not in have:
                    have.add(product)
                    found.append(
                        Tech(
                            product,
                            parse_version(match.group(1)),
                            f"банер у {urlsplit(res.url).path}",
                            response.source,
                            response.request_id,
                            shown=match.group(1),
                        )
                    )
                    break
        return found

    def _debug(self, ctx: CheckContext, response: HttpResponseData, page: PageInfo | None) -> None:
        signs: list[str] = [
            f"заголовок {h}" for h in DEBUG_HEADERS if response.headers.get(h) is not None
        ]
        if page is not None:
            body = page.response.text()
            signs += [name for name, pattern in DEBUG_BODY_MARKERS if pattern.search(body)]
        if not signs:
            return
        ctx.add(
            "WEB-DEBUG-EXPOSED",
            location=response.url,
            evidence=[
                Evidence(
                    source=response.source,
                    summary="ознаки режиму налагодження: " + ", ".join(signs),
                    request_ids=[response.request_id],
                )
            ],
            params={"signs": ", ".join(signs)},
        )
