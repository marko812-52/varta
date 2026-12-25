"""SQL-ін'єкції — лише безпечний доказ через повідомлення про помилку бази даних.

Безпечний активний режим. Для кожного параметра з посилань і GET-форм головної сторінки:
1. звичайне значення — у відповіді немає помилки бази (контроль);
2. значення + одна лапка `'` — з'являється повідомлення про синтаксичну помилку SQL;
3. значення + дві лапки `''` — помилка зникає.
Поява помилки від непарної лапки й зникнення від парної на незалежних запитах =
«Підтверджено»: введення потрапляє в SQL-запит без екранування.

Чого ми НЕ робимо ніколи: UNION, підзапити, читання таблиць, затримки (SLEEP/WAITFOR —
це навантаження на базу), умови на кшталт OR 1=1 (вони могли б розширити дію запиту).
«Доведено» для SQL-ін'єкції ми не ставимо свідомо: будь-який сильніший доказ уже означав би
керування запитом до чужої бази.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from varta.checks.base import Check, PlannedRequest, register
from varta.checks.web.page import home_page
from varta.checks.web.reflection import collect_candidates
from varta.core.errors import CheckSkipped
from varta.engine.context import CheckContext
from varta.models import (
    Category,
    Confidence,
    Evidence,
    EvidenceLevel,
    Intensity,
    Mode,
    Severity,
)
from varta.targets import Target, TargetKind

MAX_PARAMS = {Intensity.DEEP: 8, Intensity.MAX: 16}

# Повідомлення СУБД про синтаксичну помилку. Шукаємо лише їх — не вміст бази.
DB_ERRORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "MySQL / MariaDB",
        re.compile(
            r"You have an error in your SQL syntax|mysql_fetch_|Warning: mysqli?_|MySqlException|"
            r"com\.mysql\.jdbc|MariaDB server version for the right syntax",
            re.I,
        ),
    ),
    (
        "PostgreSQL",
        re.compile(
            r"pg_query\(\)|PSQLException|PG::SyntaxError|unterminated quoted string at or near|"
            r"syntax error at or near",
            re.I,
        ),
    ),
    (
        "SQLite",
        re.compile(
            r"sqlite3\.OperationalError|SQLITE_ERROR|SQLite3?::|System\.Data\.SQLite|"
            r"unrecognized token:|near &quot;.{0,40}&quot;: syntax error|near \".{0,40}\": syntax error",
            re.I,
        ),
    ),
    (
        "Microsoft SQL Server",
        re.compile(
            r"Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL "
            r"Server|\[SQL Server\]|System\.Data\.SqlClient\.SqlException|Incorrect syntax near",
            re.I,
        ),
    ),
    (
        "Oracle",
        re.compile(r"ORA-0(0933|1756|0921|1740)|quoted string not properly terminated", re.I),
    ),
    (
        "SQL (загальне)",
        re.compile(r"SQLSTATE\[\w+\]|Syntax error .{0,40} in query expression", re.I),
    ),
)


def db_error(text: str) -> str | None:
    for name, pattern in DB_ERRORS:
        if pattern.search(text):
            return name
    return None


@register
class SqlInjectionCheck(Check):
    id = "web.sqli"
    name = "SQL-ін'єкції (безпечний доказ)"
    category = Category.WEB
    severity = Severity.CRITICAL
    mode = Mode.SAFE_ACTIVE
    target_kinds = frozenset({TargetKind.WEB, TargetKind.API})
    min_intensity = Intensity.DEEP
    description = "чи не потрапляє введений у параметр текст у SQL-запит без екранування"
    why_safe = (
        "GET-запити до адрес, які вже є на сторінці, з однією або двома лапками в параметрі. "
        "Лапка не змінює й не читає даних. Ніяких затримок, UNION чи читання таблиць."
    )
    safe_proof = (
        "Одинарна лапка (') ламає синтаксис SQL-запиту: база відмовляється його виконувати й "
        "повертає помилку — нічого не прочитано й не змінено. Дві лапки ('') — коректний рядок, "
        "помилка зникає. Ця різниця на двох незалежних запитах і є доказом («Підтверджено»). "
        "Далі не йдемо: сильніший доказ означав би керування запитом до чужої бази."
    )
    codes = ("WEB-SQLI-ERROR",)

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        limit = MAX_PARAMS.get(intensity, MAX_PARAMS[Intensity.DEEP])
        return [
            PlannedRequest(
                "http",
                f"GET <посилання й GET-форми з головної {target.display}>: значення, значення', "
                f"значення'' (до {limit} параметрів)",
                "чи з'являється помилка бази від непарної лапки",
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
            page.response.text(), page.url, ctx.scan.scope.allows_url, limit
        )
        if not candidates:
            raise CheckSkipped(
                "На головній сторінці немає посилань з параметрами чи GET-форм", applicable=False
            )
        found = 0
        for cand in candidates:
            value = dict(cand.params).get(cand.name, "") or "1"
            ctx.step(f"Перевіряю {cand.label}: контрольний запит")
            base = (
                await ctx.http_get(
                    cand.url_with(value), f"контроль для {cand.name}", follow_redirects=False
                )
            ).final
            if base is None:
                continue
            if db_error(base.text()):
                ctx.limit(f"{cand.label}: помилка бази є й без лапки — висновку не роблю")
                continue
            ctx.step(f"Перевіряю {cand.label}: одна лапка")
            odd = (
                await ctx.http_get(
                    cand.url_with(value + "'"),
                    f"безпечний доказ SQLi у {cand.name}: одна лапка",
                    follow_redirects=False,
                )
            ).final
            engine = db_error(odd.text()) if odd is not None else None
            if odd is None or engine is None:
                continue
            ctx.step(f"Перевіряю {cand.label}: дві лапки")
            even = (
                await ctx.http_get(
                    cand.url_with(value + "''"),
                    f"безпечний доказ SQLi у {cand.name}: дві лапки",
                    follow_redirects=False,
                )
            ).final
            evidence = [
                Evidence(
                    source=odd.source,
                    summary=f"{cand.label}={value}' → HTTP {odd.status}, повідомлення про помилку {engine}",
                    data={"param": cand.name, "engine": engine, "status": odd.status},
                    request_ids=[odd.request_id],
                )
            ]
            confirmed = even is not None and db_error(even.text()) is None
            if confirmed and even is not None:
                evidence.append(
                    Evidence(
                        source=even.source,
                        summary=f"{cand.label}={value}'' → HTTP {even.status}, помилки немає",
                        data={"param": cand.name, "status": even.status},
                        request_ids=[even.request_id],
                    )
                )
            found += 1
            ctx.add(
                "WEB-SQLI-ERROR",
                location=cand.label,
                evidence=evidence,
                params={
                    "param": cand.name,
                    "path": urlsplit(cand.base).path or "/",
                    "engine": engine,
                    "url": cand.url_with(value + "'"),
                },
                level=EvidenceLevel.CONFIRMED if confirmed else EvidenceLevel.DETECTED,
                confidence=Confidence.HIGH if confirmed else Confidence.MEDIUM,
            )
        if not found:
            ctx.ok(
                f"Параметри ({len(candidates)}) не видають помилок бази даних на лапку — "
                "ознак SQL-ін'єкцій немає"
            )
            ctx.limit(
                "Перевірено лише прояв через повідомлення про помилку; «сліпі» ін'єкції без "
                "повідомлень цей безпечний метод не бачить"
            )
