"""Відбитий XSS — перша безпечна активна перевірка (SAFE-ACTIVE, розділи 1 і 5 ТЗ).

Ідея: якщо сайт вставляє введений у параметр текст у сторінку без екранування, зловмисник
може підсунути жертві посилання зі своїм скриптом. Ми це перевіряємо, НЕ підсовуючи скриптів.

Сходинки доказу (і де ми зупиняємось):
1. «Виявлено» (лише крок, не знахідка): у параметр підставляємо унікальний маркер з латинських
   літер і цифр (`sa3f9c0e1b2a`). Якщо він повернувся в сторінці — параметр «відбивається».
   Це ще не вразливість: більшість сайтів так роблять і правильно екранують.
2. «Підтверджено»: підставляємо інертний тег `<sa-МАРКЕР>`. Якщо `<` і `>` повернулися
   без екранування, але в місці, де браузер не створює елементів (усередині <title>,
   <textarea>, <script>, коментаря чи атрибута), — це неінвазивна різниця в поведінці:
   спецсимволи не екрануються. Знахідка з середньою впевненістю.
3. «Доведено»: той самий інертний тег повернувся без екранування у звичайному HTML — отже,
   браузер створив би з нього елемент. Це мінімальний безпечний PoC.
Далі «Доведено» не йдемо ніколи: не вставляємо <script>, обробників подій, не читаємо cookies.

Чому доказ нешкідливий: `<sa-МАРКЕР>` — невідомий браузеру «власний елемент» без атрибутів
і вмісту. Він нічого не виконує, нікуди не звертається, не змінює даних і не видимий
користувачу. Запити — лише GET до посилань і пошукових форм, які вже є на сторінці.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from sec_auditor.checks.base import Check, PlannedRequest, register
from sec_auditor.core.errors import CheckSkipped
from sec_auditor.models import (
    Category,
    Confidence,
    Evidence,
    EvidenceLevel,
    Intensity,
    Mode,
    Severity,
)
from sec_auditor.targets import Target, TargetKind

if TYPE_CHECKING:
    from sec_auditor.engine.context import CheckContext
    from sec_auditor.net.http import HttpResponseData

# Скільки параметрів перевіряємо (кожен — 1–2 запити). Обмеження — частина «захисту цілі».
MAX_PARAMS = {Intensity.DEEP: 12, Intensity.MAX: 24}
MAX_VALUE_LEN = 200

# Посилання й форми, які МОЖУТЬ щось змінити (навіть через GET — так буває на старих сайтах),
# пропускаємо. Краще недоперевірити, ніж випадково «видалити запис» чи «вийти з акаунта».
_DESTRUCTIVE_STEMS = (
    "delete",
    "remove",
    "destroy",
    "drop",
    "purge",
    "erase",
    "wipe",
    "clear",
    "flush",
    "logout",
    "logoff",
    "signout",
    "unsubscribe",
    "unsub",
    "cancel",
    "revoke",
    "reset",
    "disable",
    "deactivate",
    "enable",
    "activate",
    "toggle",
    "ban",
    "block",
    "kick",
    "approve",
    "confirm",
    "accept",
    "reject",
    "pay",
    "checkout",
    "order",
    "buy",
    "purchase",
    "transfer",
    "send",
    "withdraw",
    "vote",
    "like",
    "follow",
    "subscribe",
    "install",
    "uninstall",
    "update",
    "edit",
    "save",
    "create",
    "add",
    "insert",
    "upload",
    "import",
    "restore",
    "rollback",
    "shutdown",
    "restart",
    "reboot",
    "exec",
    "cmd",
    "admin",
    "action",
    "do",
    "set",
    "write",
    "invite",
    "register",
    "signup",
    "payment",
    "basket",
    "cart",
    "видал",
    "вийти",
    "вихід",
    "скасув",
    "оплат",
    "замов",
    "підтверд",
    "відписат",
)
# Приховані поля з такими іменами — ознака форми, що змінює стан (CSRF-токен).
_STATEFUL_FIELDS = re.compile(r"csrf|xsrf|token|nonce|authenticity|_method|captcha", re.I)
_TESTABLE_INPUTS = frozenset({"", "text", "search", "url", "email", "tel", "number"})
_FORBIDDEN_INPUTS = frozenset({"password", "file"})

# Елементи, усередині яких браузер НЕ створює нових тегів (текст лишається текстом).
_RAW_TEXT = (
    "script",
    "style",
    "textarea",
    "title",
    "xmp",
    "noscript",
    "iframe",
    "noembed",
    "noframes",
)


def _tokens(text: str) -> list[str]:
    return [t for t in re.split(r"[^a-zа-яіїєґ0-9]+", text.lower()) if t]


def looks_destructive(url: str, names: list[str] | None = None) -> bool:
    """Чи схоже посилання/форма на дію, що змінює стан. Обережно: краще зайве пропустити."""
    parts = urlsplit(url)
    tokens = (
        _tokens(parts.path) + _tokens(parts.query) + [t for n in names or [] for t in _tokens(n)]
    )
    # Короткі основи (do, set, add, pay) — лише як ціле слово, щоб не відкидати `docs`, `settings`.
    return any(
        token == stem
        or (len(stem) >= 4 and token.startswith(stem))
        or (len(stem) >= 5 and token.endswith(stem))
        for token in tokens
        for stem in _DESTRUCTIVE_STEMS
    )


@dataclass
class Candidate:
    """Адреса з параметрами, яку вже можна відкрити зі сторінки, і параметр для перевірки."""

    base: str  # URL без query
    params: list[tuple[str, str]]  # усі параметри з початковими значеннями
    name: str  # який параметр перевіряємо
    origin: str  # "посилання" | "GET-форма"

    def url_with(self, value: str) -> str:
        pairs = [(k, value if k == self.name else v) for k, v in self.params]
        parts = urlsplit(self.base)
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), ""))

    @property
    def label(self) -> str:
        return f"{urlsplit(self.base).path or '/'} (параметр «{self.name}»)"


@dataclass
class _Form:
    action: str
    method: str
    fields: list[tuple[str, str, str]] = field(default_factory=list)  # (name, type, value)


class _PageParser(HTMLParser):
    """Збирає посилання й форми зі сторінки. Вміст сторінки — дані, а не інструкції."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[_Form] = []
        self._form: _Form | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = _Form(a.get("action", ""), (a.get("method") or "get").lower())
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None and a.get("name"):
            kind = "textarea" if tag == "textarea" else (a.get("type") or "").lower()
            if tag == "select":
                kind = "select"
            self._form.fields.append((a["name"], kind, a.get("value", "")))

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None


def collect_candidates(
    html: str, page_url: str, allowed: Callable[[str], bool], limit: int
) -> tuple[list[Candidate], int]:
    """Кандидати для перевірки + кількість пропущених «небезпечних» посилань і форм."""
    parser = _PageParser()
    # HTMLParser терпимий до зламаного HTML і не кидає винятків на «поганій» розмітці.
    parser.feed(html)
    parser.close()
    page_host = urlsplit(page_url).hostname
    seen: set[tuple[str, str]] = set()
    result: list[Candidate] = []
    skipped = 0

    def consider(base: str, params: list[tuple[str, str]], names: list[str], origin: str) -> None:
        nonlocal skipped
        url = base + ("?" + urlencode(params) if params else "")
        if urlsplit(base).hostname != page_host or not allowed(url):
            return
        if looks_destructive(url):
            skipped += 1
            return
        for name in names:
            key = (urlsplit(base).path, name)
            if key not in seen and len(result) < limit:
                seen.add(key)
                result.append(Candidate(base, params, name, origin))

    for href in parser.links:
        absolute = urljoin(page_url, href.strip())
        parts = urlsplit(absolute)
        if parts.scheme not in ("http", "https") or not parts.query:
            continue
        params = [(k, v[:MAX_VALUE_LEN]) for k, v in parse_qsl(parts.query, keep_blank_values=True)]
        base = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        consider(base, params, [k for k, _ in params], "посилання")

    for form in parser.forms:
        if form.method != "get":
            continue  # POST-форми не надсилаємо ніколи
        kinds = {kind for _, kind, _ in form.fields}
        if kinds & _FORBIDDEN_INPUTS or any(
            kind == "hidden" and _STATEFUL_FIELDS.search(name) for name, kind, _ in form.fields
        ):
            skipped += 1
            continue
        names = [name for name, kind, _ in form.fields]
        if looks_destructive(urljoin(page_url, form.action or page_url), names):
            skipped += 1
            continue
        action = urlsplit(urljoin(page_url, form.action or page_url))
        base = urlunsplit((action.scheme, action.netloc, action.path, "", ""))
        params = [
            (name, (value or "test")[:MAX_VALUE_LEN])
            for name, kind, value in form.fields
            if kind != "select"
        ]
        testable = [
            name for name, kind, _ in form.fields if kind in _TESTABLE_INPUTS or kind == "textarea"
        ]
        consider(base, params, testable, "GET-форма")
    return result, skipped


def reflection_context(body: str, index: int) -> str:
    """Де саме в HTML опинився наш тег: "html" (браузер створить елемент) чи інше місце."""
    before = body[:index].lower()
    if before.rfind("<!--") > before.rfind("-->"):
        return "comment"
    for tag in _RAW_TEXT:
        opens = [m.start() for m in re.finditer(rf"<{tag}[\s>/]", before)]
        if opens and opens[-1] > before.rfind(f"</{tag}"):
            return tag
    if before.rfind("<") > before.rfind(">"):
        return "attribute"
    return "html"


def _is_html(response: HttpResponseData) -> bool:
    content_type = response.headers.get("content-type", "").lower()
    return "html" in content_type or (not content_type and response.body.lstrip()[:1] == b"<")


def _escaped(body: str, marker: str) -> bool:
    low = body.lower()
    return any(
        variant in low
        for variant in (
            f"&lt;sa-{marker}&gt;",
            f"&#60;sa-{marker}",
            f"&#x3c;sa-{marker}",
            f"\\u003csa-{marker}",
            f"%3csa-{marker}",
        )
    )


@register
class ReflectedXssCheck(Check):
    id = "web.reflection"
    name = "Відбитий XSS (безпечний маркер)"
    category = Category.WEB
    severity = Severity.MEDIUM
    mode = Mode.SAFE_ACTIVE
    target_kinds = frozenset({TargetKind.WEB, TargetKind.API})
    min_intensity = Intensity.DEEP
    description = (
        "Шукає на головній сторінці посилання з параметрами та пошукові GET-форми і перевіряє, "
        "чи повертається введений текст у сторінку без екранування."
    )
    why_safe = (
        "Лише GET-запити до адрес, які вже є на сторінці; у параметр підставляється унікальний "
        "нешкідливий маркер. Посилання на кшталт «видалити», «вийти», «оплатити» пропускаються."
    )
    safe_proof = (
        "Інертний тег <sa-МАРКЕР> без атрибутів і вмісту: браузер не виконує його, він нікуди "
        "не звертається і нічого не змінює. Доказ — сам факт, що тег повернувся без екранування. "
        "Скриптів, обробників подій і читання cookies немає ніколи."
    )
    codes = ("WEB-XSS-REFLECTED",)

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        limit = MAX_PARAMS.get(intensity, MAX_PARAMS[Intensity.DEEP])
        return [
            PlannedRequest(
                "http",
                f"GET <посилання й GET-форми з головної сторінки {target.display}>?параметр=saМАРКЕР "
                f"(до {limit} параметрів)",
                "чи повертається введений текст у сторінку",
            ),
            PlannedRequest(
                "http",
                "GET ...?параметр=<sa-МАРКЕР> — лише для параметрів, що повертаються",
                "чи екранується тег (безпечний доказ, без скриптів)",
            ),
        ]

    async def run(self, ctx: CheckContext) -> None:
        ctx.step("Шукаю на головній сторінці посилання з параметрами й пошукові форми")
        observations = await ctx.page_observations()
        if not observations or not _is_html(observations[0]):
            raise CheckSkipped(
                "Головна сторінка недоступна або не HTML — нема з чого брати параметри"
            )
        page = observations[0]
        limit = MAX_PARAMS.get(ctx.intensity, MAX_PARAMS[Intensity.DEEP])
        candidates, skipped = collect_candidates(
            page.text(), page.url, ctx.scan.scope.allows_url, limit
        )
        if skipped:
            ctx.limit(
                f"Пропущено посилань і форм, що можуть змінювати дані (видалення, вихід, оплата, "
                f"форми з паролем чи CSRF-токеном): {skipped}"
            )
        if not candidates:
            raise CheckSkipped(
                "На головній сторінці немає посилань з параметрами чи пошукових форм"
            )

        reflected = escaped = 0
        for cand in candidates:
            # Крок 1: простий маркер з латинських літер і цифр — нешкідливий для будь-якого сайту.
            marker = ctx.marker()
            ctx.step(f"Перевіряю {cand.label}: чи повертається текст")
            first = await ctx.http_get(
                cand.url_with(marker),
                f"чи відбивається параметр {cand.name}",
                follow_redirects=False,
            )
            response = first.final
            if response is None or marker not in response.text():
                continue
            reflected += 1
            if not _is_html(response):
                ctx.step(f"{cand.label}: текст повертається, але відповідь не HTML — це не XSS")
                continue

            # Крок 2: інертний тег з новим маркером.
            tag_marker = ctx.marker()[2:]  # лише шістнадцяткова частина: тег <sa-3f9c0e1b2a>
            payload = f"<sa-{tag_marker}>"
            ctx.step(f"{cand.label}: перевіряю, чи екранується інертний тег")
            second = await ctx.http_get(
                cand.url_with(payload),
                f"безпечний доказ для параметра {cand.name}: інертний тег без скриптів",
                follow_redirects=False,
            )
            proof = second.final
            if proof is None:
                continue
            body = proof.text()
            index = body.find(payload)
            if index < 0:
                if _escaped(body, tag_marker) or tag_marker in body:
                    escaped += 1
                    ctx.ok(
                        f"{cand.label}: введений текст повертається, але спецсимволи екрануються"
                    )
                elif proof.status in (403, 406, 429):
                    ctx.limit(
                        f"{cand.label}: запит з тегом заблоковано (HTTP {proof.status}) — можливо, WAF"
                    )
                continue

            context = reflection_context(body, index)
            proven = context == "html"
            evidence = [
                Evidence(
                    source=response.source,
                    summary=f"GET {cand.label}={marker} — маркер повернувся у відповіді",
                    data={"param": cand.name, "marker": marker, "status": response.status},
                    request_ids=[response.request_id],
                ),
                Evidence(
                    source=proof.source,
                    summary=(
                        f"GET {cand.label}=<sa-{tag_marker}> — тег повернувся без екранування "
                        + (
                            "у звичайному HTML (браузер створить елемент)"
                            if proven
                            else f"усередині «{context}»"
                        )
                    ),
                    data={
                        "param": cand.name,
                        "marker": tag_marker,
                        "context": context,
                        "offset": index,
                        "status": proof.status,
                        "reproduce": cand.url_with(payload),
                    },
                    request_ids=[proof.request_id],
                    is_poc=proven,
                ),
            ]
            ctx.add(
                "WEB-XSS-REFLECTED",
                location=cand.label,
                evidence=evidence,
                params={
                    "name": f"{urlsplit(cand.base).path}?{cand.name}",
                    "param": cand.name,
                    "path": urlsplit(cand.base).path or "/",
                    "url": cand.url_with(payload),
                    "context": context,
                    "origin": cand.origin,
                },
                level=EvidenceLevel.PROVEN if proven else EvidenceLevel.CONFIRMED,
                confidence=Confidence.HIGH if proven else Confidence.MEDIUM,
            )
        if not reflected:
            ctx.ok(f"Перевірено параметрів: {len(candidates)} — жоден не повертається в сторінку")
        elif escaped and not ctx.findings:
            ctx.ok("Усі параметри, що повертаються в сторінку, правильно екрануються")
