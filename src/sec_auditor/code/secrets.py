"""Пошук секретів у тексті: відомі формати ключів + ентропія з винятками.

**Значення секретів ніколи не зберігаються** — ні у звіті, ні в аудит-лозі, ні в подіях на
екрані. Знайдений рядок живе лише в пам'яті, поки рахується його відбиток:
`HMAC-SHA256(сіль, значення)`, перші 16 шістнадцяткових символів. Сіль — випадкова, своя на
кожному встановленні (`secret-salt` у профілі користувача), тож відбиток дозволяє помітити той самий ключ у двох
файлах чи комітах, але не дозволяє «вгадати» ключ перебором за звітом.

**Знайдені ключі ніколи не перевіряються на справжніх сервісах** (ETHICS.md). Там, де формат має
контрольну суму (токени GitHub `ghp_…` тощо), вона перевіряється офлайн: збіглася — рівень
«Підтверджено» (формат справжній; чи діє токен — не перевіряється), ні — «Виявлено» з низькою
впевненістю й приміткою «контрольна сума не збігається». Для решти форматів — «Виявлено».

**Жоден збіг формату не зникає без сліду**: якщо фільтр вирішив, що це приклад із документації,
заглушка чи хеш, причина й місце (файл:рядок, без значення) потрапляють у `ScanStats.skipped`,
а перевірка показує їх у звіті окремим рядком.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import contextlib
import hashlib
import hmac
import json
import math
import os
import re
import secrets as _random
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

# Позначки в рядку, що вимикають знахідку (усвідомлений виняток власника коду).
SUPPRESS_MARKERS = (
    "sec-auditor: ignore",
    "sec-auditor:ignore",
    "pragma: allowlist secret",
    "gitleaks:allow",
)
# Теки з тестами, прикладами й документацією: там багато навмисно «фальшивих» ключів.
TEST_DIRS = frozenset(
    {
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "fixtures",
        "fixture",
        "testdata",
        "test-data",
        "examples",
        "example",
        "samples",
        "docs",
        "doc",
        "mocks",
        "__mocks__",
    }
)
# Файли, у яких «ентропійний» пошук дав би лише шум (хеші цілісності, мінімізований код).
NO_GENERIC_NAMES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "uv.lock",
        "pipfile.lock",
        "cargo.lock",
        "composer.lock",
        "gemfile.lock",
        "go.sum",
        "pdm.lock",
        "bun.lock",
    }
)
NO_GENERIC_SUFFIXES = (".min.js", ".min.css", ".map", ".svg", ".lock", ".sum", ".snap")
CODE_SUFFIXES = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".rb",
        ".php",
        ".cs",
        ".swift",
        ".scala",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".dart",
        ".lua",
        ".pl",
        ".sh",
        ".ps1",
        ".vue",
        ".svelte",
    }
)

_BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


# --- контрольні суми ---------------------------------------------------------------------------


def base62(number: int, width: int = 6) -> str:
    digits = ""
    while number:
        number, rest = divmod(number, 62)
        digits = _BASE62[rest] + digits
    return digits.rjust(width, "0")


def github_checksum_ok(token: str) -> bool:
    """Токен GitHub нового формату (з 2021): префікс + 30 випадкових символів + 6 символів
    контрольної суми — CRC32 цих 30 символів у base62 (github.blog, «Behind GitHub's new
    authentication token formats»). Перевірка офлайн: на GitHub нічого не надсилається."""
    _prefix, sep, rest = token.partition("_")
    if not sep or len(rest) != 36:
        return False
    body, checksum = rest[:30], rest[30:]
    return base62(zlib.crc32(body.encode("ascii"))) == checksum


def _jwt_ok(token: str) -> bool:
    """Структура JWT: перша частина — base64url від JSON із полем `alg`."""
    head = token.split(".", 1)[0]
    try:
        data = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return False
    return isinstance(data, dict) and "alg" in data


# --- детектори ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Detector:
    id: str
    code: str  # код знахідки в каталозі
    label: str  # як назвати у звіті
    pattern: re.Pattern[str]
    group: int = 1  # яка група регулярного виразу — сам секрет
    keywords: tuple[str, ...] = ()  # швидкий фільтр: без цих підрядків регулярку не запускаємо
    checksum: Callable[[str], bool] | None = None  # офлайн-перевірка контрольної суми
    structure: Callable[[str], bool] | None = None  # перевірка структури (не контрольна сума)


def _re(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


DETECTORS: tuple[Detector, ...] = (
    Detector(
        "private_key",
        "SEC-PRIVATE-KEY",
        "приватний ключ",
        # Тіло — будь-які символи (дефіс — лише не як початок «-----»), не більше 16 КБ між BEGIN і END (лінійний пошук
        # без вкладених повторень, тобто без ReDoS). Що це справді base64, перевіряє scan_text.
        _re(
            r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?)-----"
            r"((?:[^-]|-(?!----)){64,16384}?)-----END"
        ),
        group=2,
        keywords=("private key",),
    ),
    Detector(
        "github_token",
        "SEC-GITHUB-TOKEN",
        "токен GitHub",
        _re(r"\b(gh[pousr]_[A-Za-z0-9]{36})\b"),
        keywords=("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
        checksum=github_checksum_ok,
    ),
    Detector(
        "github_fine_grained",
        "SEC-GITHUB-TOKEN",
        "токен GitHub (fine-grained)",
        _re(r"\b(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b"),
        keywords=("github_pat_",),
    ),
    # Старі токени GitHub (до 2021) — 40 шістнадцяткових символів без префікса. Так само виглядає
    # будь-який SHA-1 (коміт git!), тому шукаємо лише з контекстом: назва змінної про GitHub і
    # токен (`GITHUB_TOKEN = "…"`, `gh_pat: …`) або токен в адресі `https://<токен>@github.com`.
    # Назва — у групі `key`: `github_token_sha` чи `gh_key_id` — це хеш/ідентифікатор, не секрет.
    Detector(
        "github_legacy",
        "SEC-GITHUB-TOKEN",
        "токен GitHub (старий формат, 40 hex)",
        _re(
            r"(?i)(?<![a-z0-9])(?P<key>(?:github|gh)[\w.-]{0,30}?"
            r"(?:token|pat(?![a-z])|key|secret|auth(?!or)|passw(?:or)?d|pwd|credentials?)[\w.-]{0,20}?)"
            r"[\"']?\s*(?:=>|:=|[:=])\s*[\"']?([0-9a-f]{40})(?![0-9a-z])"
        ),
        group=2,
        keywords=("github", "gh"),
    ),
    Detector(
        "github_legacy_url",
        "SEC-GITHUB-TOKEN",
        "токен GitHub (старий формат, 40 hex) в адресі",
        _re(
            r"(?i)https?://(?:[^\s:/@'\"`<>]{1,64}:)?([0-9a-f]{40})@"
            r"(?:[a-z0-9-]{1,63}\.){0,5}github(?:usercontent)?\.com\b"
        ),
        keywords=("github",),
    ),
    Detector(
        "gitlab_token",
        "SEC-GITLAB-TOKEN",
        "токен GitLab",
        _re(r"\b(glpat-[0-9A-Za-z_-]{20})(?![0-9A-Za-z_-])"),
        keywords=("glpat-",),
    ),
    Detector(
        "aws_access_key",
        "SEC-AWS-KEY",
        "ключ доступу AWS (Access Key ID)",
        _re(r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b"),
        keywords=("akia", "asia", "abia", "acca"),
    ),
    Detector(
        "aws_secret_key",
        "SEC-AWS-KEY",
        "секретний ключ AWS (Secret Access Key)",
        _re(
            r"(?i)aws[\w.-]{0,25}?(?:secret|private)[\w.-]{0,25}?[\"']?\s*(?:[:=]|=>)\s*[\"']?"
            r"([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"
        ),
        keywords=("aws",),
    ),
    Detector(
        "google_api_key",
        "SEC-GOOGLE-API-KEY",
        "ключ Google API",
        _re(r"\b(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])"),
        keywords=("aiza",),
    ),
    Detector(
        "google_oauth_secret",
        "SEC-GOOGLE-OAUTH",
        "секрет OAuth-клієнта Google",
        _re(r"\b(GOCSPX-[0-9A-Za-z_-]{28})(?![0-9A-Za-z_-])"),
        keywords=("gocspx-",),
    ),
    Detector(
        "slack_token",
        "SEC-SLACK-TOKEN",
        "токен Slack",
        _re(r"\b(xox[baprs]-\d{6,}-[0-9A-Za-z-]{8,})\b"),
        keywords=("xox",),
    ),
    Detector(
        "slack_webhook",
        "SEC-SLACK-WEBHOOK",
        "вебхук Slack",
        _re(
            r"(https://hooks\.slack\.com/(?:services|workflows|triggers)/T[A-Z0-9]{6,}/[A-Z0-9]{6,}/[A-Za-z0-9]{16,})"
        ),
        keywords=("hooks.slack.com",),
    ),
    Detector(
        "stripe_live",
        "SEC-STRIPE-LIVE",
        "робочий ключ Stripe",
        _re(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,99})\b"),
        keywords=("_live_",),
    ),
    Detector(
        "stripe_test",
        "SEC-STRIPE-TEST",
        "тестовий ключ Stripe",
        _re(r"\b((?:sk|rk)_test_[0-9a-zA-Z]{24,99})\b"),
        keywords=("_test_",),
    ),
    Detector(
        "npm_token",
        "SEC-NPM-TOKEN",
        "токен npm",
        _re(r"\b(npm_[A-Za-z0-9]{36})\b"),
        keywords=("npm_",),
    ),
    Detector(
        "pypi_token",
        "SEC-PYPI-TOKEN",
        "токен PyPI",
        _re(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})"),
        keywords=("pypi-ageicHlwaS5vcmc".lower(),),
    ),
    Detector(
        "telegram_bot",
        "SEC-TELEGRAM-BOT",
        "токен Telegram-бота",
        _re(r"\b(\d{8,10}:AA[0-9A-Za-z_-]{33})(?![0-9A-Za-z_-])"),
        keywords=(":aa",),
    ),
    Detector(
        "jwt",
        "SEC-JWT",
        "JWT-токен",
        _re(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"),
        keywords=("eyj",),
        structure=_jwt_ok,
    ),
    Detector(
        "url_password",
        "SEC-URL-PASSWORD",
        "пароль в адресі підключення",
        _re(
            r"\b([a-z][a-z0-9+.-]{1,20})://([^\s:/@'\"`<>{}]{1,64}):([^\s@'\"`<>/{}]{1,200})@([A-Za-z0-9.-]+)",
            re.I,
        ),
        group=3,
        keywords=("://",),
    ),
)

# Ключі «ентропійного» пошуку: назви змінних, у яких зазвичай секрети.
# Назва ключа починається лише на межі «слова» (lookbehind) і має обмежену довжину: інакше в
# довгому рядку без пробілів (base64, мініфікований код) регулярка перебирала б O(n³) варіантів.
ASSIGN_RE = re.compile(
    r"""(?ix)
    (?<![a-z0-9_.-])
    (?P<key>[a-z0-9_.-]{0,40}?(?:secret|token|passw(?:or)?d|passwd|pwd|api[_-]?key|apikey|access[_-]?key
        |auth[_-]?key|client[_-]?secret|private[_-]?key|credentials?)[a-z0-9_.-]{0,40})
    ["']?\s*(?:=>|:=|[:=])\s*
    (?P<q>["'`]?)(?P<value>[^\s"'`,;#]{6,200})(?P=q)
    """
)
_PLACEHOLDER_WORDS = (
    "example",
    "sample",
    "dummy",
    "changeme",
    "change_me",
    "change-me",
    "placeholder",
    "your",
    "xxx",
    "redacted",
    "todo",
    "fixme",
    "null",
    "none",
    "undefined",
    "insert",
    "replace",
    "fake",
    "test",
    "secret",
    "password",
    "token",
    "default",
    "empty",
    "demo",
    "<",
    ">",
    "****",
)
_DYNAMIC_MARKERS = (
    "${",
    "{{",
    "%(",
    "process.env",
    "os.environ",
    "getenv",
    "env(",
    "env[",
    "vault:",
    "arn:aws:",
)
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_URL_PASSWORD_PLACEHOLDERS = {
    "password",
    "pass",
    "passwd",
    "pwd",
    "secret",
    "changeme",
    "xxx",
    "****",
    "user",
    "username",
    "admin",
}


_PEM_BODY = re.compile(r"[A-Za-z0-9+/=:-]+")
# Загальновідомі приклади з документації, які трапляються в README й туторіалах. Зберігаємо
# лише SHA-256, а не самі рядки: у репозиторії не має бути нічого схожого на ключ.
KNOWN_EXAMPLES_SHA256 = frozenset(
    {
        "7f75367e7881255134e1375e723d1dea8ad5f6a4fdb79d938df1f1754a830606",  # JWT з jwt.io (John Doe)
    }
)


def is_known_example(value: str) -> bool:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest() in KNOWN_EXAMPLES_SHA256


def shannon_entropy(value: str) -> float:
    """Ентропія Шеннона в бітах на символ: «aaaa» → 0, випадковий base64 → близько 5–6."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


def _is_dynamic(value: str) -> bool:
    """Значення підставляється під час роботи (`${DB_PASS}`, `process.env.X`) — це не секрет."""
    lowered = value.lower()
    return any(m in lowered for m in _DYNAMIC_MARKERS) or lowered[:1] in "$%{<[(@*"


def _is_trivial(value: str) -> bool:
    return len(set(value)) <= 2 or value.isdigit() or _UUID.match(value) is not None


# Назви, що означають НЕ секрет, а його хеш, контрольну суму чи ідентифікатор: `password_hash`,
# `token_digest`, `integrity`, `access_key_id`. Лише для загального правила за ентропією —
# відомі формати ключів (ghp_, AKIA…) знаходимо незалежно від назви змінної.
_NOT_SECRET_KEY = re.compile(
    r"(?:hash(?:ed)?|digest|checksum|integrity|fingerprint|etag|sha\d*|md5|uuid|guid)(?:$|[_.-])|(?:^|[_.-])(?:id|ids)$",
    re.I,
)


# Вираз, а не рядок: виклик методу `Math.random().toString(36)`, `fmt.Sprint(rand.Int63())`,
# `crypto.randomBytes(32)` — у прикладах коду в YAML/Markdown, де лапок може й не бути.
_CODE_CALL = re.compile(r"[A-Za-z_$][\w$]{0,40}(?:\.[A-Za-z_$][\w$]{0,40}){1,8}\(")


def _is_placeholder(value: str) -> bool:
    """Для «ентропійного» пошуку: заглушки на кшталт `your_api_key_here`, `changeme`, `xxx`."""
    lowered = value.lower()
    if _is_dynamic(value) or _is_trivial(value):
        return True
    if any(word in lowered for word in _PLACEHOLDER_WORDS) or "…" in value or "..." in value:
        return True
    if "приховано" in lowered or "‹" in value:
        # Наш власний маркер маскування (redact.MASK): інакше сканування папки зі звітами
        # sec-auditor бачило «POSTGRES_PASSWORD: ‹приховано›» як пароль (знайдено на реальному прогоні).
        return True
    if _CODE_CALL.match(value):
        return True
    return re.fullmatch(r"[A-Za-z_]+(\.[A-Za-z_]+)+", value) is not None  # self.password, cfg.key


# --- результат ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Hit:
    """Одна знахідка в тексті. `fingerprint` — замість значення; самого значення тут немає."""

    detector: Detector
    fingerprint: str
    length: int
    rel: str
    line: int
    validated: bool  # контрольна сума перевірена офлайн і збіглася
    in_test_dir: bool
    generic: bool = False  # знайдено за ентропією, а не за форматом
    entropy: float = 0.0
    commit: str | None = None  # для історії git
    checksum_failed: bool = False  # формат має контрольну суму, і вона НЕ збіглася

    @property
    def location(self) -> str:
        return f"{self.rel}:{self.line}"


GENERIC = Detector("generic", "SEC-GENERIC", "схожий на секрет рядок", ASSIGN_RE, group=0)


class Fingerprinter:
    """HMAC зі своїм випадковим ключем цього встановлення (`<профіль>/secret-salt`).

    Ключ створюється один раз (32 випадкові байти з `secrets`) і лежить у профілі користувача,
    а не в теці проєкту чи поточній теці (`paths.profile_dir`).
    """

    def __init__(self, salt: bytes) -> None:
        self._salt = salt

    @classmethod
    def for_dir(cls, key_dir: Path) -> Fingerprinter:
        path = key_dir / "secret-salt"
        try:
            salt = bytes.fromhex(path.read_text(encoding="ascii").strip())
        except (FileNotFoundError, ValueError, OSError):
            salt = b""
        if len(salt) < 16:
            salt = _random.token_bytes(32)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(salt.hex(), encoding="ascii")
            with contextlib.suppress(OSError):  # на Windows права файлу — через ACL профілю
                os.chmod(path, 0o600)
        return cls(salt)

    def __call__(self, value: str) -> str:
        return hmac.new(self._salt, value.encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def path_flags(rel: str) -> tuple[bool, bool, bool]:
    """(тестова тека?, дозволено «ентропійний» пошук?, файл коду — вимагати лапки?)."""
    path = PurePosixPath(rel.lower())
    in_test = any(part in TEST_DIRS for part in path.parts[:-1]) or path.name.startswith(
        ("test_", "test.")
    )
    name = path.name
    generic = not (name in NO_GENERIC_NAMES or name.endswith(NO_GENERIC_SUFFIXES) or in_test)
    return in_test, generic, path.suffix in CODE_SUFFIXES


# Чому збіг відкинуто (ключ → текст для звіту). Значення не зберігаємо — лише причину й місце.
SKIP_REASONS: dict[str, str] = {
    "suppressed": "позначка «sec-auditor: ignore» (чи «pragma: allowlist secret») у рядку",
    "doc_example": "відомий приклад із документації (AWS «…EXAMPLE», JWT з jwt.io)",
    "abbreviated": "скорочений чи неповний приклад приватного ключа («...», не base64)",
    "placeholder": "заглушка чи підстановка (changeme, ${VAR}, os.environ[…], «password»)",
    "not_secret_name": "назва каже, що це хеш чи ідентифікатор (*_hash, *_sha, *_id)",
    "structure": "схоже на JWT, але заголовок не розбирається",
}
_SKIP_PLACES = 5  # скільки місць на причину показувати у звіті


@dataclass
class ScanStats:
    suppressed: int = 0  # пропущено за позначкою в рядку
    bad_checksum: int = 0  # формат токена є, сума не збігається → «Виявлено», низька впевненість
    skipped: dict[str, int] = field(default_factory=dict)  # причина → скільки збігів відкинуто
    skipped_places: dict[str, list[str]] = field(default_factory=dict)  # причина → перші місця

    def skip(self, reason: str, place: str) -> None:
        """Збіг відкинуто фільтром — лишаємо слід: причину й місце (без значення)."""
        if reason not in SKIP_REASONS:
            raise ValueError(f"невідома причина: {reason}")
        if reason == "suppressed":
            self.suppressed += 1
        self.skipped[reason] = self.skipped.get(reason, 0) + 1
        places = self.skipped_places.setdefault(reason, [])
        if place not in places and len(places) < _SKIP_PLACES:
            places.append(place)


def scan_text(
    text: str,
    rel: str,
    fingerprint: Callable[[str], str],
    *,
    stats: ScanStats | None = None,
    line_map: list[int] | None = None,
    commit: str | None = None,
) -> list[Hit]:
    """Шукає секрети в тексті. `line_map` — справжні номери рядків (для фрагментів з історії git)."""
    stats = stats or ScanStats()
    in_test, allow_generic, code_file = path_flags(rel)
    lowered = text.lower()
    starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def line_of(offset: int) -> int:
        index = bisect.bisect_right(starts, offset) - 1
        return line_map[index] if line_map and index < len(line_map) else index + 1

    def line_text(offset: int) -> str:
        index = bisect.bisect_right(starts, offset) - 1
        end = starts[index + 1] if index + 1 < len(starts) else len(text)
        return text[starts[index] : end]

    hits: list[Hit] = []
    taken: list[tuple[int, int]] = []

    def overlaps(span: tuple[int, int]) -> bool:
        return any(span[0] < e and s < span[1] for s, e in taken)

    def skip(reason: str, offset: int, span: tuple[int, int] | None = None) -> None:
        line = line_of(offset)
        stats.skip(reason, f"{rel}:{line} (коміт {commit[:10]})" if commit else f"{rel}:{line}")
        if span is not None:
            taken.append(span)  # і не показувати той самий рядок удруге як «схожий на секрет»

    for det in DETECTORS:
        if det.keywords and not any(k in lowered for k in det.keywords):
            continue
        for match in det.pattern.finditer(text):
            span = match.span()
            if overlaps(span):
                continue
            value = match.group(det.group)
            if any(m in line_text(span[0]).lower() for m in SUPPRESS_MARKERS):
                skip("suppressed", span[0], span)
                continue
            if det.id == "private_key":
                raw = match.group(det.group)
                value = re.sub(r"\\[nr]|[\s\"',+]", "", raw)
                if "..." in raw or not _PEM_BODY.fullmatch(value):
                    skip("abbreviated", span[0])  # скорочений приклад ключа з «...» або не base64
                    continue
                if len(value) < 64 or _is_trivial(value[:40]):
                    skip("abbreviated", span[0])
                    continue
            elif det.id == "url_password":
                if (
                    value.lower() in _URL_PASSWORD_PLACEHOLDERS
                    or _is_dynamic(value)
                    or _is_trivial(value)
                ):
                    skip(
                        "placeholder", span[0], span
                    )  # postgres://user:password@localhost — приклад
                    continue
                value = f"{value}@{match.group(4).lower()}"
            elif det.id.startswith("aws") and "EXAMPLE" in value:
                skip(
                    "doc_example", span[0], span
                )  # приклад із документації AWS (AKIAIOSFODNN7EXAMPLE)
                continue
            elif det.id == "github_legacy" and _NOT_SECRET_KEY.search(match.group("key")):
                skip("not_secret_name", span[0], span)  # github_token_sha = <40 hex> — це хеш
                continue
            if det.structure is not None and not det.structure(value):
                skip("structure", span[0])
                continue
            if is_known_example(value):
                skip(
                    "doc_example", span[0], span
                )  # приклад із документації (jwt.io), а не чийсь ключ
                continue
            validated = checksum_failed = False
            if det.checksum is not None and _is_trivial(value.partition("_")[2][:30]):
                skip("placeholder", span[0], span)  # ghp_xxxxxxxx… — заглушка з документації
                continue
            if det.checksum is not None:
                # Зламана сума — найімовірніше, не виданий токен (обрізаний, змінений, вигаданий),
                # але НЕ мовчимо: «Виявлено» з низькою впевненістю, а рішення — за людиною.
                validated = det.checksum(value)
                checksum_failed = not validated
                if checksum_failed:
                    stats.bad_checksum += 1
            taken.append(span)
            hits.append(
                Hit(
                    detector=det,
                    fingerprint=fingerprint(value),
                    length=len(value),
                    rel=rel,
                    line=line_of(span[0]),
                    validated=validated,
                    in_test_dir=in_test,
                    commit=commit,
                    checksum_failed=checksum_failed,
                )
            )

    if allow_generic and any(
        k in lowered for k in ("secret", "token", "pass", "pwd", "key", "credential")
    ):
        for match in ASSIGN_RE.finditer(text):
            span = match.span("value")
            if overlaps(match.span()):
                continue
            key, quote_char, value = match.group("key"), match.group("q"), match.group("value")
            if code_file and not quote_char:
                continue  # у коді без лапок це змінна чи вираз (`token = get_token()`), а не рядок
            if any(m in line_text(span[0]).lower() for m in SUPPRESS_MARKERS):
                skip("suppressed", span[0])
                continue
            if _is_placeholder(value) or value.lower() in key.lower():
                skip("placeholder", span[0])
                continue
            if _NOT_SECRET_KEY.search(key):
                skip(
                    "not_secret_name", span[0]
                )  # хеш, сума чи ідентифікатор (UUID відсіює _is_trivial)
                continue
            entropy = shannon_entropy(value)
            is_password = re.search(r"pass|pwd", key, re.I) is not None
            hexlike = re.fullmatch(r"[0-9a-fA-F]+", value) is not None
            strong = (len(value) >= 16 and entropy >= 3.5) or (
                hexlike and len(value) >= 32 and entropy >= 3.0
            )
            if not strong and not (is_password and len(value) >= 6 and entropy >= 2.5):
                continue
            taken.append(match.span())
            hits.append(
                Hit(
                    detector=GENERIC,
                    fingerprint=fingerprint(value),
                    length=len(value),
                    rel=rel,
                    line=line_of(span[0]),
                    validated=False,
                    in_test_dir=in_test,
                    generic=True,
                    entropy=round(entropy, 2),
                    commit=commit,
                )
            )
    return hits
