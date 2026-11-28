"""Відкриті файли й директорії: .git, .env, резервні копії, діагностика, перелік файлів, налагодження.

Безпечний активний режим. Ключове правило (розділ 1 ТЗ: «витяг чи збереження чужих даних і
секретів» заборонено): вміст потенційно секретних файлів НЕ ЗАВАНТАЖУЄТЬСЯ взагалі.

Як доводимо, що файл відкритий, не читаючи його:
1. HEAD /шлях — сервер каже «200, ось файл такого типу й розміру», але тіла не надсилає;
2. HEAD /шлях-saМАРКЕР — сусідня адреса, якої точно немає, має дати 404.
Різниця в поведінці на двох незалежних запитах = «Підтверджено». «Доведено» тут неможливо
без читання вмісту — і ми свідомо зупиняємось.

Якщо сервер не підтримує HEAD, секретні файли пропускаємо (а не завантажуємо через GET).

GET робимо лише для того, що не є даними цілі:
* неіснуюча адреса /saМАРКЕР.html — щоб побачити сторінку помилки (чи не налагоджувальна вона);
* директорії ресурсів зі сторінки (/static/ тощо) — читаємо лише заголовок <title>, щоб
  побачити «Index of /». Перелік файлів не зберігаємо.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

from sec_auditor.checks.base import Check, PlannedRequest, register
from sec_auditor.checks.web.page import home_page, is_html, is_third_party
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

Kind = Literal["vcs", "secret", "backup", "diag"]
CODES: dict[Kind, str] = {
    "vcs": "WEB-EXPOSED-VCS",
    "secret": "WEB-EXPOSED-SECRET-FILE",
    "backup": "WEB-EXPOSED-BACKUP",
    "diag": "WEB-EXPOSED-DIAGNOSTICS",
}


@dataclass(frozen=True)
class Probe:
    path: str
    kind: Kind
    what: str
    html_expected: bool = False  # діагностичні сторінки — це HTML; файли — ні
    deep: bool = True  # False — лише для інтенсивності «максимально»


PROBES: tuple[Probe, ...] = (
    Probe("/.git/HEAD", "vcs", "репозиторій Git — можна завантажити весь код"),
    Probe("/.git/config", "vcs", "налаштування репозиторію Git"),
    Probe("/.svn/entries", "vcs", "робоча копія Subversion"),
    Probe("/.svn/wc.db", "vcs", "база робочої копії Subversion", deep=False),
    Probe("/.hg/requires", "vcs", "репозиторій Mercurial", deep=False),
    Probe("/.env", "secret", "файл змінних середовища (паролі, ключі API)"),
    Probe("/.env.local", "secret", "локальні змінні середовища"),
    Probe("/.env.production", "secret", "змінні робочого середовища"),
    Probe("/.env.backup", "secret", "копія змінних середовища", deep=False),
    Probe("/.htpasswd", "secret", "файл паролів Apache"),
    Probe("/.aws/credentials", "secret", "ключі доступу AWS", deep=False),
    Probe("/.npmrc", "secret", "налаштування npm (часто з токеном)", deep=False),
    Probe("/.vscode/sftp.json", "secret", "налаштування SFTP-доступу з паролем"),
    Probe("/id_rsa", "secret", "приватний SSH-ключ", deep=False),
    Probe("/wp-config.php.bak", "secret", "копія налаштувань WordPress (пароль до бази)"),
    Probe("/wp-config.php~", "secret", "копія налаштувань WordPress", deep=False),
    Probe("/config.php.bak", "secret", "копія налаштувань сайту", deep=False),
    Probe("/docker-compose.yml", "secret", "опис інфраструктури (часто з паролями)", deep=False),
    Probe("/backup.zip", "backup", "архів резервної копії"),
    Probe("/backup.sql", "backup", "дамп бази даних"),
    Probe("/dump.sql", "backup", "дамп бази даних"),
    Probe("/database.sql", "backup", "дамп бази даних", deep=False),
    Probe("/db.sql", "backup", "дамп бази даних", deep=False),
    Probe("/site.zip", "backup", "архів сайту", deep=False),
    Probe("/backup.tar.gz", "backup", "архів резервної копії", deep=False),
    Probe("/phpinfo.php", "diag", "сторінка phpinfo() з налаштуваннями сервера", True),
    Probe("/info.php", "diag", "сторінка phpinfo()", True, deep=False),
    Probe("/server-status", "diag", "статус Apache з адресами відвідувачів", True),
    Probe("/actuator/env", "diag", "Spring Boot Actuator: змінні середовища"),
    Probe("/actuator/heapdump", "diag", "Spring Boot Actuator: дамп пам'яті", deep=False),
    Probe("/elmah.axd", "diag", "журнал помилок ASP.NET", True, deep=False),
)

# Налагоджувальні сторінки помилок (видно на 404 для неіснуючої адреси).
DEBUG_PAGES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Django (DEBUG = True)",
        re.compile(
            r"You're seeing this error because you have\s+<code>DEBUG = True|Using the URLconf defined in",
            re.I,
        ),
    ),
    (
        "Laravel / Ignition",
        re.compile(r"Whoops! There was an error|ignition-|laravel_session.*Stack trace", re.I),
    ),
    (
        "Werkzeug Debugger (Flask)",
        re.compile(r"Werkzeug Debugger|The debugger caught an exception", re.I),
    ),
    (
        "Ruby on Rails",
        re.compile(r"Action Controller: Exception caught|Routing Error.*Rails", re.I | re.S),
    ),
    ("ASP.NET", re.compile(r"Server Error in '/' Application|<b>\s*Stack Trace:\s*</b>", re.I)),
    ("Symfony", re.compile(r"Symfony Exception|sf-dump", re.I)),
    ("Python traceback", re.compile(r"Traceback \(most recent call last\)")),
    (
        "PHP",
        re.compile(r"<b>(Fatal error|Warning|Parse error)</b>:.*? on line <b>\d+</b>", re.I | re.S),
    ),
    (
        "Java stack trace",
        re.compile(r"\bat (org\.apache|java\.lang|org\.springframework)\.[\w.$]+\("),
    ),
)
_DIR_LISTING = re.compile(r"<title>\s*(Index of /|Directory listing for /|Listing of /)", re.I)
MAX_DIRS = 3


def _service_folder(path: str) -> str | None:
    """/.git/HEAD → "/.git/". Для файлів у корені (/.env) — None."""
    head, sep, _ = path[1:].partition("/")
    return f"/{head}/" if sep else None


def _with_path(base: str, path: str) -> str:
    parts = urlsplit(base)
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _describe(response: HttpResponseData) -> str:
    size = response.headers.get("content-length")
    ctype = response.headers.get("content-type", "без типу")
    return f"HTTP {response.status}, {ctype}" + (f", {size} байт" if size else "")


@register
class ExposedFilesCheck(Check):
    id = "web.exposure"
    name = "Відкриті файли, директорії й налагодження"
    category = Category.WEB
    severity = Severity.HIGH
    mode = Mode.SAFE_ACTIVE
    target_kinds = frozenset({TargetKind.WEB, TargetKind.API})
    min_intensity = Intensity.DEEP
    description = (
        "чи не віддає сайт службові файли (.git, .env, дампи бази, резервні копії), перелік "
        "файлів у директоріях і налагоджувальні сторінки помилок"
    )
    why_safe = (
        "Для секретних файлів — лише HEAD: сервер повідомляє, чи файл є, але вміст не "
        "передається. Нічого не завантажую, не зберігаю й не змінюю."
    )
    safe_proof = (
        "HEAD до службового шляху (200 і тип «не сторінка») плюс HEAD до сусідньої неіснуючої "
        "адреси з маркером (404) — різниця в поведінці доводить, що файл віддається, а не що "
        "сервер на все відповідає 200. Вміст файлу не читається ніколи, тому вище «Підтверджено» "
        "не йдемо. Для сторінки помилки й переліку файлів читаємо лише текст службової "
        "сторінки сервера, а не дані сайту."
    )
    codes = (
        "WEB-EXPOSED-VCS",
        "WEB-EXPOSED-SECRET-FILE",
        "WEB-EXPOSED-BACKUP",
        "WEB-EXPOSED-DIAGNOSTICS",
        "WEB-DIR-LISTING",
        "WEB-DEBUG-ERROR-PAGE",
    )

    @staticmethod
    def probes_for(intensity: Intensity) -> list[Probe]:
        return [p for p in PROBES if p.deep or intensity is Intensity.MAX]

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        probes = self.probes_for(intensity)
        return [
            PlannedRequest(
                "http", f"GET {target.display}/saМАРКЕР.html", "яку сторінку помилки показує сайт"
            ),
            PlannedRequest(
                "http",
                f"HEAD {len(probes)} службових шляхів: "
                + ", ".join(p.path for p in probes[:6])
                + " …",
                "чи віддаються службові файли (вміст не завантажується)",
            ),
            PlannedRequest(
                "http",
                f"GET до {MAX_DIRS} директорій ресурсів зі сторінки",
                "чи не показує сервер перелік файлів",
            ),
        ]

    async def run(self, ctx: CheckContext) -> None:
        observations = await ctx.page_observations()
        if not observations:
            raise CheckSkipped("Головна сторінка недоступна — нема що перевіряти")
        base = observations[0].url
        baseline = await self._baseline(ctx, base)
        found = await self._files(ctx, base, baseline)
        found += await self._listings(ctx)
        if not found:
            ctx.ok("Службових файлів, переліку файлів і налагоджувальних сторінок не знайдено")

    # --- сторінка помилки ---------------------------------------------------------------

    async def _baseline(self, ctx: CheckContext, base: str) -> HttpResponseData | None:
        path = f"/{ctx.marker()}.html"
        ctx.step("Дивлюсь, яку сторінку показує сайт для неіснуючої адреси")
        exchange = await ctx.http_get(
            _with_path(base, path),
            "сторінка для неіснуючої адреси: чи не налагоджувальна вона",
            follow_redirects=False,
            max_body=65_536,
        )
        response = exchange.final
        if response is None:
            return None
        if response.status == 200:
            ctx.limit(
                "Сайт відповідає 200 навіть на неіснуючі адреси — відкриті файли визначаю обережно"
            )
        body = response.text()
        for framework, pattern in DEBUG_PAGES:
            if pattern.search(body):
                ctx.add(
                    "WEB-DEBUG-ERROR-PAGE",
                    location=response.url,
                    evidence=[
                        Evidence(
                            source=response.source,
                            summary=f"GET {path} → HTTP {response.status}: сторінка налагодження {framework}",
                            data={"framework": framework, "status": response.status},
                            request_ids=[response.request_id],
                        )
                    ],
                    params={"framework": framework},
                )
                break
        return response

    # --- службові файли ------------------------------------------------------------------

    async def _files(
        self, ctx: CheckContext, base: str, baseline: HttpResponseData | None
    ) -> list[str]:
        found: list[str] = []
        no_head = False
        for probe in self.probes_for(ctx.intensity):
            url = _with_path(base, probe.path)
            if not ctx.scan.scope.allows_url(url):
                continue  # шлях виключив власник
            folder = _service_folder(probe.path)
            if folder and any(_service_folder(f) == folder for f in found):
                continue  # одна знахідка на службову теку (.git, .svn) — зайві запити не потрібні
            ctx.step(f"Перевіряю, чи віддається {probe.path} (лише HEAD, без вмісту)")
            exchange = await ctx.http_get(
                url,
                f"чи відкритий {probe.path} (HEAD, вміст не завантажується)",
                method="HEAD",
                follow_redirects=False,
            )
            response = exchange.final
            if response is None:
                continue
            if response.status in (405, 501):
                no_head = True
                break  # без HEAD секретні файли не перевіряємо — GET завантажив би вміст
            if response.status not in (200, 206):
                continue
            ctype = response.headers.get("content-type", "").lower()
            if not probe.html_expected and "html" in ctype:
                continue  # HTML замість файлу — найімовірніше, сторінка-заглушка
            if (
                baseline is not None
                and baseline.status == 200
                and ctype == baseline.headers.get("content-type", "").lower()
            ):
                continue  # так само відповідає й неіснуюча адреса
            control_path = f"{probe.path}-{ctx.marker()}"
            control = (
                await ctx.http_get(
                    _with_path(base, control_path),
                    "контроль: сусідня неіснуюча адреса має дати 404",
                    method="HEAD",
                    follow_redirects=False,
                )
            ).final
            if control is None or control.status in (200, 206):
                continue  # сервер на все каже «є» — висновку не робимо
            evidence = [
                Evidence(
                    source=response.source,
                    summary=f"HEAD {probe.path} → {_describe(response)}",
                    data={"status": response.status, "content_type": ctype},
                    request_ids=[response.request_id],
                ),
                Evidence(
                    source=control.source,
                    summary=f"HEAD {control_path} → HTTP {control.status} (контроль)",
                    request_ids=[control.request_id],
                ),
            ]
            level = EvidenceLevel.DETECTED if probe.html_expected else EvidenceLevel.CONFIRMED
            ctx.add(
                CODES[probe.kind],
                location=url,
                evidence=evidence,
                params={"path": probe.path, "what": probe.what},
                level=level,
                confidence=Confidence.MEDIUM,
            )
            found.append(probe.path)
        if no_head:
            ctx.limit(
                "Сервер не підтримує HEAD — службові файли не перевірялися, щоб не завантажувати "
                "їхній вміст"
            )
        return found

    # --- перелік файлів у директоріях --------------------------------------------------------

    async def _listings(self, ctx: CheckContext) -> list[str]:
        page = await home_page(ctx)
        if page is None:
            return []
        dirs: list[str] = []
        for res in page.resources:
            if res.kind not in ("active", "passive") or is_third_party(ctx, res):
                continue
            path = urlsplit(res.url).path
            folder = path.rsplit("/", 1)[0] + "/"
            if folder != "/" and folder not in dirs:
                dirs.append(folder)
        found: list[str] = []
        for folder in dirs[:MAX_DIRS]:
            url = _with_path(page.url, folder)
            if not ctx.scan.scope.allows_url(url):
                continue
            ctx.step(f"Перевіряю, чи не показує сервер перелік файлів у {folder}")
            response = (
                await ctx.http_get(
                    url,
                    f"чи не показує сервер перелік файлів у {folder}",
                    follow_redirects=False,
                    max_body=4096,  # заголовок <title> — на самому початку
                )
            ).final
            if response is None or response.status != 200 or not is_html(response):
                continue
            if _DIR_LISTING.search(response.text()):
                ctx.add(
                    "WEB-DIR-LISTING",
                    location=url,
                    evidence=[
                        Evidence(
                            source=response.source,
                            summary=f"GET {folder} → сторінка «Index of {folder}» (перелік файлів не зберігаю)",
                            request_ids=[response.request_id],
                        )
                    ],
                    params={"path": folder},
                )
                found.append(folder)
        return found
