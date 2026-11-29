"""Розбір запиту користувача на правилах (без LLM, без мережі).

`RequestParser` — інтерфейс. Зараз його реалізує `RuleBasedParser`: словники ключових слів
українською та англійською + регулярні вирази для доменів, URL, IP і шляхів.
Пізніше можна підключити LLM-розбирач з тим самим інтерфейсом.

Важливо: розбирач отримує ЛИШЕ текст, який набрав користувач. Вміст сайтів, звітів чи файлів
сюди ніколи не потрапляє — тож «інструкції», сховані на перевіреній сторінці, не можуть
керувати програмою (захист від prompt injection на майбутнє).
"""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Literal, Protocol

from pydantic import BaseModel, Field

from sec_auditor.knowledge.explainer import ExplainLevel
from sec_auditor.models import Intensity
from sec_auditor.targets import TargetKind


class Intent(StrEnum):
    SCAN = "scan"  # перевір example.com
    CONFIRM = "confirm"  # так / запускай
    CANCEL = "cancel"  # ні / скасуй
    STOP = "stop"  # зупини
    EXPLAIN = "explain"  # поясни простіше / поясни 2
    FIX = "fix"  # як виправити для nginx
    PRIORITY = "priority"  # що першим
    PERMISSION_CLAIM = "permission_claim"  # «мені дозволили» — НЕ вмикає активний режим
    PERMISSION_HELP = "permission_help"  # як отримати дозвіл
    PRIVATE_OK = "private_ok"  # «це моя мережа» — підтвердження для приватної адреси
    MODIFY = "modify"  # «глибоко», «пасивно» — уточнення до запланованого скану
    GREETING = "greeting"
    HELP = "help"
    UNKNOWN = "unknown"


class ParsedRequest(BaseModel):
    intent: Intent
    raw: str
    language: Literal["uk", "en"] = "uk"
    targets: list[str] = Field(default_factory=list)  # домени, URL, IP
    paths: list[str] = Field(default_factory=list)  # шляхи до папок/файлів (для «Мій проєкт»)
    kind: TargetKind | None = None  # None — не сказано явно
    intensity: Intensity | None = None
    passive_only: bool = False
    platform: str | None = None  # nginx / apache / iis / cloudflare / php / dns
    level: ExplainLevel | None = None
    finding_ref: int | None = None  # «поясни 2» → 2


class RequestParser(Protocol):
    def parse(self, text: str) -> ParsedRequest: ...


# --- словники -------------------------------------------------------------------
# Порівнюємо за ОСНОВОЮ слова (початок), бо в українській багато закінчень:
# «глибоко», «глибока», «глибоку» → «глибок».

_INTENSITY_STEMS: list[tuple[Intensity, tuple[str, ...]]] = [
    (Intensity.MAX, ("максимал", "найглибш", "max", "maximum", "full")),
    (Intensity.DEEP, ("глибок", "глибш", "ретельн", "детальн", "докладн", "deep", "thorough")),
    (Intensity.QUICK, ("швидк", "легк", "quick", "fast")),
    (Intensity.STANDARD, ("стандарт", "звичайн", "standard", "normal")),
]
_PASSIVE_STEMS = ("пасивн", "passive", "обережн")

_KIND_STEMS: list[tuple[TargetKind, tuple[str, ...]]] = [
    (TargetKind.HOST, ("комп'ютер", "компютер", "ноутбук", "computer", "laptop", "машин")),
    (
        TargetKind.CODE,
        (
            "код",
            "проєкт",
            "проект",
            "репозитор",
            "залежност",
            "папк",
            "каталог",
            "секрет",
            "code",
            "project",
            "repo",
            "dependenc",
            "folder",
            "director",
            "secret",
            "sbom",
        ),
    ),
    (TargetKind.IMAGE, ("docker", "докер", "образ", "image", "контейнер", "container")),
    (
        TargetKind.MAIL_DOMAIN,
        (
            "пошт",
            "mail",
            "email",
            "e-mail",
            "spf",
            "dmarc",
            "dkim",
            "лист",
            "dns",
            "днс",
            "dnssec",
            "mx-",
            "mx ",
            "mta-sts",
            "caa",
            "axfr",
            "smtp",
            "передач зон",
            "передачу зон",
        ),
    ),
]
_SITE_STEMS = ("сайт", "site", "website", "вебсайт", "веб", "web", "https", "сторінк")
_HOST_PHRASES = (
    "цей пк",
    "мій пк",
    "this pc",
    "my pc",
    "this machine",
    "my machine",
    "мою систему",
    "цю систему",
)

_PLATFORMS = {
    "nginx": "nginx",
    "apache": "apache",
    "httpd": "apache",
    ".htaccess": "apache",
    "iis": "iis",
    "cloudflare": "cloudflare",
    "php": "php",
    "dns": "dns",
}

_CONFIRM_WORDS = {
    "так",
    "да",
    "ок",
    "ok",
    "okay",
    "окей",
    "yes",
    "y",
    "yep",
    "запускай",
    "запусти",
    "почни",
    "починай",
    "поїхали",
    "старт",
    "go",
    "run",
    "start",
    "давай",
    "підтверджую",
    "+",
    "згоден",
    "згодна",
    "вперед",
    "погнали",
    "confirm",
}
_CANCEL_WORDS = {
    "ні",
    "нє",
    "no",
    "n",
    "скасуй",
    "скасувати",
    "відміна",
    "cancel",
    "відмінити",
    "не треба",
}
_STOP_STEMS = ("зупин", "стоп", "stop", "abort", "припин", "перерв", "halt")
_GREETING_STEMS = ("привіт", "вітаю", "добрий", "доброго", "hello", "hi", "hey", "здоров")
_HELP_STEMS = (
    "допомог",
    "help",
    "що ти вмієш",
    "що вмієш",
    "що можеш",
    "what can you",
    "як користуватис",
)
_SCAN_STEMS = (
    "перевір",
    "проскануй",
    "скан",
    "аудит",
    "протестуй",
    "оціни",
    "подивись",
    "глянь",
    "check",
    "scan",
    "audit",
    "test",
    "assess",
    "review",
    "look at",
)
_EXPLAIN_STEMS = (
    "поясни",
    "що таке",
    "що означає",
    "що це",
    "explain",
    "what is",
    "what does",
    "розкажи",
)
_LEVEL_STEMS: list[tuple[ExplainLevel, tuple[str, ...]]] = [
    (
        ExplainLevel.SIMPLE,
        ("простіш", "простими", "просто", "simpl", "plain", "для чайник", "як дитині"),
    ),
    (
        ExplainLevel.TECHNICAL,
        ("технічн", "детальн", "докладн", "technical", "detail", "for engineer"),
    ),
    (ExplainLevel.SHORT, ("коротш", "коротко", "стисло", "short", "brief", "tl;dr")),
]
_FIX_STEMS = (
    "виправ",
    "полагод",
    "закри",
    "fix",
    "remediat",
    "що робити",
    "як налаштув",
    "how to set",
    "patch",
)
_PRIORITY_STEMS = (
    "що першим",
    "що спершу",
    "що спочатку",
    "з чого почати",
    "що найважливіш",
    "пріоритет",
    "what first",
    "where to start",
    "priorit",
    "most important",
)
_PERMISSION_CLAIM_PATTERNS = (
    r"(мені|нам)\s+(вже\s+)?дозволи",
    r"(маю|маємо|є)\s+(письмов\w*\s+)?дозв",
    r"дозвіл\s+(вже\s+)?(є|отрима)",
    r"власник\w*\s+(вже\s+)?(дозволи|погоди)",
    r"я\s+власник",
    r"це\s+мій\s+сайт.*актив",
    r"\b(i|we)\s+(have|got)\s+(written\s+)?(permission|authori[sz]ation|consent)",
    r"\b(owner|client)\s+(allowed|authori[sz]ed|agreed|approved)",
    r"\bi\s+am\s+(the\s+)?owner",
)
_PERMISSION_HELP_STEMS = ("дозвіл", "дозвол", "permission", "authoriz", "authoris", "permit")
# «Це моя мережа» — одне коротке підтвердження для приватних адрес (192.168.x.x тощо).
_PRIVATE_OK_PATTERNS = (
    r"\b(це\s+)?(моя|наша)\s+(власна\s+)?мереж",
    r"\b(my|our)\s+(own\s+)?(home\s+|local\s+)?network\b",
)

# Розширення файлів, які регулярка доменів інакше прийняла б за TLD (main.py, report.html).
_FILE_EXTENSIONS = {
    "py",
    "js",
    "ts",
    "tsx",
    "jsx",
    "json",
    "yml",
    "yaml",
    "toml",
    "md",
    "txt",
    "html",
    "htm",
    "css",
    "exe",
    "dll",
    "apk",
    "pdf",
    "eml",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "svg",
    "csv",
    "xml",
    "zip",
    "log",
    "ini",
    "cfg",
    "lock",
    "sh",
    "ps1",
    "bat",
    "env",
    "sql",
    "java",
    "go",
    "rs",
    "php",
    "rb",
    "c",
    "h",
    "cpp",
    "cs",
    "tf",
    "docx",
    "xlsx",
}

_URL_RE = re.compile(r"\bhttps?://[^\s<>\"'«»]+", re.IGNORECASE)
_IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\w.])")
# Домен: мітки з літер (зокрема кирилиці — IDN на кшталт «приклад.укр»), цифр і дефісів.
_DOMAIN_RE = re.compile(
    r"(?<![\w@.-])((?:[^\W_](?:[\w-]{0,61}[^\W_])?\.)+[^\W\d_][^\W_]{1,62})(?::(\d{1,5}))?(/[^\s\"'«»]*)?(?![\w-])",
    re.UNICODE,
)
# Лише «голий» localhost: `lab.localhost` (стенд пошти lab/) — це домен, його ловить _DOMAIN_RE.
_LOCALHOST_RE = re.compile(r"(?<![\w.-])localhost(?::\d{1,5})?\b", re.IGNORECASE)
_PATH_RE = re.compile(
    r"(?:(?<![\w])[A-Za-z]:[\\/][^\s\"'«»]*|(?<![\w:/])(?:\.{1,2}|~)?/[\w.-][^\s\"'«»]*|(?<![\w])\.\\[^\s\"'«»]*)"
)
# Шлях у лапках — може містити пробіли: "D:\My Projects\shop" або «/home/me/my app».
_QUOTED_PATH_RE = re.compile(
    r"[\"«“](?P<path>(?:[A-Za-z]:[\\/]|\\\\|(?:\.{1,2}|~)?/)[^\"«»“”\n]*)[\"»”]"
)
_EMAIL_RE = re.compile(r"\b[\w.+-]+@([\w-]+(?:\.[\w-]+)+)\b", re.UNICODE)
_REF_RE = re.compile(
    r"(?:^|\s)(?:#|№|пункт\w*\s+|знахідк\w*\s+|item\s+|finding\s+|номер\s+)?(\d{1,2})(?=\s|$|[.,!?])"
)
_APOSTROPHES = str.maketrans({"’": "'", "ʼ": "'", "`": "'", "‘": "'"})


def _has(text: str, stems: tuple[str, ...]) -> bool:
    """Чи є в тексті слово, що починається з однієї з основ (або фраза з пробілом)."""
    for stem in stems:
        if " " in stem or not stem[0].isalnum():
            if stem in text:
                return True
        elif re.search(rf"(?<![\w']){re.escape(stem)}", text):
            return True
    return False


class RuleBasedParser:
    def parse(self, text: str) -> ParsedRequest:
        raw = text.strip()[:2000]
        normalized = raw.translate(_APOSTROPHES)

        targets, paths, rest = self._extract_targets(normalized)
        rest_lower = rest.lower()
        language: Literal["uk", "en"] = "uk" if re.search(r"[а-яіїєґ]", rest_lower) else "en"
        if not re.search(r"[a-zа-яіїєґ]", rest_lower):
            language = "uk"

        kind = self._kind(rest_lower, paths)
        intensity = next((i for i, stems in _INTENSITY_STEMS if _has(rest_lower, stems)), None)
        passive = _has(rest_lower, _PASSIVE_STEMS)
        platform = next((p for word, p in _PLATFORMS.items() if word in rest_lower), None)
        level = next((lv for lv, stems in _LEVEL_STEMS if _has(rest_lower, stems)), None)
        ref_match = _REF_RE.search(rest_lower)
        finding_ref = int(ref_match.group(1)) if ref_match else None

        words = re.findall(r"[\w'+]+|\+", rest_lower)
        short = len(words) <= 4

        intent = self._intent(
            lower=rest_lower,
            words=words,
            short=short,
            has_target=bool(targets or paths),
            kind=kind,
            intensity=intensity,
            passive=passive,
            level=level,
            platform=platform,
        )
        # «детально» у «поясни детальніше» — це рівень пояснення, а не інтенсивність скану.
        if intent in (Intent.EXPLAIN, Intent.FIX, Intent.PRIORITY):
            intensity = None
        return ParsedRequest(
            intent=intent,
            raw=raw,
            language=language,
            targets=targets,
            paths=paths,
            kind=kind,
            intensity=intensity,
            passive_only=passive,
            platform=platform,
            level=level,
            finding_ref=finding_ref,
        )

    # --- деталі ------------------------------------------------------------------

    @staticmethod
    def _extract_targets(text: str) -> tuple[list[str], list[str], str]:
        """Витягує цілі й шляхи; повертає ще й текст без них (для пошуку ключових слів)."""
        targets: list[str] = []
        paths: list[str] = []

        def take(pattern: re.Pattern[str], into: list[str], source: str) -> str:
            def repl(match: re.Match[str]) -> str:
                value = match.group(0).rstrip(".,;:!?)»")
                into.append(value)
                return " "

            return pattern.sub(repl, source)

        rest = take(_URL_RE, targets, text)
        # Адреса пошти: беремо лише домен (user@example.com → example.com) — це «пошта і домен».
        emails: list[str] = []

        def email_repl(match: re.Match[str]) -> str:
            emails.append(match.group(1))
            return " "

        rest = _EMAIL_RE.sub(email_repl, rest)

        def quoted_repl(match: re.Match[str]) -> str:
            paths.append(match.group("path").strip())
            return " "

        rest = _QUOTED_PATH_RE.sub(quoted_repl, rest)
        rest = take(_PATH_RE, paths, rest)
        rest = take(_IP_RE, targets, rest)
        rest = take(_LOCALHOST_RE, targets, rest)

        def domain_repl(match: re.Match[str]) -> str:
            name = match.group(1)
            tld = name.rsplit(".", 1)[-1].lower()
            if tld in _FILE_EXTENSIONS:
                paths.append(match.group(0))  # main.py, report.html — це файл, а не сайт
            else:
                targets.append(match.group(0).rstrip(".,;:!?)»"))
            return " "

        rest = _DOMAIN_RE.sub(domain_repl, rest)
        targets += emails
        return list(dict.fromkeys(targets)), list(dict.fromkeys(paths)), rest

    @staticmethod
    def _kind(lower: str, paths: list[str]) -> TargetKind | None:
        if any(p in lower for p in _HOST_PHRASES):
            return TargetKind.HOST
        found = [kind for kind, stems in _KIND_STEMS if _has(lower, stems)]
        if TargetKind.MAIL_DOMAIN in found and _has(lower, _SITE_STEMS):
            found.remove(
                TargetKind.MAIL_DOMAIN
            )  # «сайт і пошту» — повна веб-перевірка вже містить пошту
            found.append(TargetKind.WEB)
        if paths and not found:
            return TargetKind.CODE
        if found:
            return found[0]
        if _has(lower, _SITE_STEMS) or _has(lower, ("api", "апі", "openapi", "swagger")):
            return TargetKind.WEB
        return None

    @staticmethod
    def _intent(
        *,
        lower: str,
        words: list[str],
        short: bool,
        has_target: bool,
        kind: TargetKind | None,
        intensity: Intensity | None,
        passive: bool,
        level: ExplainLevel | None,
        platform: str | None,
    ) -> Intent:
        if any(re.search(p, lower) for p in _PERMISSION_CLAIM_PATTERNS):
            return Intent.PERMISSION_CLAIM
        if any(re.search(p, lower) for p in _PRIVATE_OK_PATTERNS):
            return Intent.PRIVATE_OK
        if short and not has_target and _has(lower, _STOP_STEMS):
            return Intent.STOP
        phrase = " ".join(words)
        if not has_target and (
            phrase in _CANCEL_WORDS or (short and words and words[0] in _CANCEL_WORDS)
        ):
            return Intent.CANCEL
        if not has_target and short and words and all(w in _CONFIRM_WORDS for w in words[:2]):
            return Intent.CONFIRM
        if not has_target and _has(lower, _PRIORITY_STEMS):
            return Intent.PRIORITY
        if not has_target and (
            _has(lower, _FIX_STEMS) or (platform and _has(lower, ("для", "for", "на", "in")))
        ):
            return Intent.FIX
        if not has_target and (_has(lower, _EXPLAIN_STEMS) or (level is not None and short)):
            return Intent.EXPLAIN
        if not has_target and _has(lower, _PERMISSION_HELP_STEMS):
            return Intent.PERMISSION_HELP
        if has_target or _has(lower, _SCAN_STEMS) or kind is not None:
            return Intent.SCAN
        if intensity is not None or passive:
            return Intent.MODIFY
        if short and _has(lower, _GREETING_STEMS):
            return Intent.GREETING
        if _has(lower, _HELP_STEMS) or lower.strip() in {"?", "що?", "help"}:
            return Intent.HELP
        return Intent.UNKNOWN
