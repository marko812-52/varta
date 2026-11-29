"""Склад залежностей проєкту: з яких маніфестів і lock-файлів, які пакети й версії.

Терміни:
* **маніфест** — що просить проєкт (`package.json`, `pyproject.toml`): часто діапазони `^4.17`;
* **lock-файл** — що насправді встановлено (`package-lock.json`, `uv.lock`): точні версії й хеші.
Вразливості шукаємо для точних версій, тож lock-файл завжди важливіший за маніфест.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from urllib.parse import quote, urlsplit, urlunsplit

from sec_auditor.core.text import printable


class Ecosystem(StrEnum):
    """Назви збігаються з назвами екосистем у базі OSV (https://ossf.github.io/osv-schema/)."""

    PYPI = "PyPI"
    NPM = "npm"
    GO = "Go"
    CARGO = "crates.io"
    MAVEN = "Maven"
    RUBYGEMS = "RubyGems"
    PACKAGIST = "Packagist"

    @property
    def purl_type(self) -> str:
        return {
            "PyPI": "pypi",
            "npm": "npm",
            "Go": "golang",
            "crates.io": "cargo",
            "Maven": "maven",
            "RubyGems": "gem",
            "Packagist": "composer",
        }[self.value]

    @property
    def deps_dev(self) -> str | None:
        """Назва системи в deps.dev (дати релізів) або None, якщо там її немає."""
        return {
            "PyPI": "pypi",
            "npm": "npm",
            "Go": "go",
            "crates.io": "cargo",
            "Maven": "maven",
            "RubyGems": "rubygems",
        }.get(self.value)


def normalize_name(ecosystem: Ecosystem, name: str) -> str:
    """Канонічна назва для порівнянь: `PyYAML` і `pyyaml` — той самий пакет PyPI (PEP 503)."""
    if ecosystem is Ecosystem.PYPI:
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem in (Ecosystem.PACKAGIST, Ecosystem.NPM):
        return name.lower()
    return name


def safe_url(url: str | None) -> str | None:
    """Адреса без облікових даних, параметрів і фрагмента — лише так вона потрапляє у звіт.

    `https://user:<токен>@npm.example.com/x?auth=…` → `https://npm.example.com/x`. Токени приватних
    реєстрів — теж секрети, і їх не можна зберігати навіть у звіті.
    """
    if not url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<некоректна адреса>"
    if not parts.scheme or not parts.netloc:
        return url.split("?", 1)[0].split("#", 1)[0]
    try:
        host = parts.hostname or ""
        port = parts.port
    except ValueError:  # «порт» насправді частина пароля з «#» — нічого з netloc не беремо
        return "<некоректна адреса>"
    netloc = f"{host}:{port}" if port else host
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


# «схема://логін:пароль@» і «?параметри» всередині будь-якого рядка (специфікація залежності,
# версія git-залежності з lock-файлу): userinfo й параметри прибираємо, решту лишаємо як є.
_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,20}://)[^/@\s'\"]{1,256}@")
_USERINFO_BARE = re.compile(r"(?<![\w/])[^\s/@:'\"]{1,128}:[^\s/@'\"]{1,256}@(?=[A-Za-z0-9.-]+)")
_QUERY = re.compile(r"(://[^\s?#'\"]{1,2048})\?[^\s#'\"]{0,4096}")


def safe_spec(text: str) -> str:
    """Рядок залежності без облікових даних і параметрів адрес.

    `git+https://deploy:<токен>@git.example.com/x.git#abc` → `git+https://git.example.com/x.git#abc`.
    Без цього пароль з requirements.txt чи package.json потрапив би у звіт і SBOM разом зі
    «специфікацією версії».
    """
    text = _USERINFO_BARE.sub("", text)  # «user:pass@host» навіть без «схема://»
    if "://" not in text:
        return text
    return _QUERY.sub(r"\1", _USERINFO.sub(r"\1", text))


def url_has_credentials(url: str | None) -> bool:
    if not url:
        return False
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return bool(parts.password or (parts.username and parts.username not in ("git",)))


@dataclass
class Dependency:
    ecosystem: Ecosystem
    name: str
    version: str | None  # точна версія (з lock-файлу або `==`), None — лише діапазон
    manifest: str  # відносний шлях файлу, з якого пакет
    spec: str = ""  # як записано: ">=1.0", "^4.17.0"
    line: int | None = None
    direct: bool | None = None  # пряма залежність (None — невідомо)
    dev: bool = False
    source: str = "registry"  # registry | git | url | path
    source_url: str | None = None  # уже без облікових даних (safe_url)
    pinned_ref: bool = True  # для git: чи закріплено конкретний коміт
    hashes: list[tuple[str, str]] = field(default_factory=list)  # (алгоритм, hex)
    install_script: bool = False  # пакет виконує код під час встановлення (npm)
    deprecated: str | None = None  # повідомлення реєстру «пакет застарів»
    published: datetime | None = None  # коли вийшла ця версія (якщо відомо з lock-файлу)

    def __post_init__(self) -> None:
        # Один захист для всіх парсерів: облікові дані з адрес не доживають навіть до звіту.
        # І типи: зі зламаного JSON «версія» може бути числом чи списком — приводимо до рядка,
        # щоб один дивний пакет не зламав порівняння версій для решти.
        self.name = printable(safe_spec(str(self.name))[:300])
        self.spec = printable(safe_spec(str(self.spec or ""))[:500])
        if self.version is not None:
            self.version = printable(safe_spec(str(self.version))[:200]) or None
        self.source_url = (
            safe_url(self.source_url)
            if self.source_url and "://" in self.source_url
            else self.source_url
        )

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.ecosystem.value, normalize_name(self.ecosystem, self.name), self.version or "")

    @property
    def display(self) -> str:
        return f"{self.name} {self.version}" if self.version else f"{self.name} {self.spec}".strip()

    @property
    def purl(self) -> str:
        """Package URL (https://github.com/package-url/purl-spec) — так пакет названо в SBOM."""
        eco = self.ecosystem
        name = self.name
        namespace = ""
        if eco is Ecosystem.NPM and name.startswith("@") and "/" in name:
            scope, name = name.split("/", 1)
            namespace = quote(scope, safe="") + "/"
        elif eco is Ecosystem.MAVEN and ":" in name:
            group, name = name.split(":", 1)
            namespace = quote(group, safe=".") + "/"
        elif eco in (Ecosystem.GO, Ecosystem.PACKAGIST) and "/" in name:
            head, name = name.rsplit("/", 1)
            namespace = "/".join(quote(p, safe=".") for p in head.split("/")) + "/"
        elif eco is Ecosystem.PYPI:
            name = normalize_name(eco, name)
        version = f"@{quote(self.version, safe='.+-')}" if self.version else ""
        return f"pkg:{eco.purl_type}/{namespace}{quote(name, safe='.-_')}{version}"


@dataclass
class RegistryRef:
    """Звідки менеджер пакетів бере пакети (або як перевіряє TLS)."""

    url: str  # уже без облікових даних
    manifest: str
    option: str  # "index-url" | "extra-index-url" | "trusted-host" | "registry" | "source"
    line: int | None = None
    insecure_tls: bool = False  # перевірку сертифіката вимкнено (verify_ssl = false тощо)


@dataclass
class Manifest:
    path: str  # відносно кореня проєкту
    kind: str  # "requirements.txt", "package-lock.json", ...
    ecosystem: Ecosystem
    is_lock: bool
    registries: list[RegistryRef] = field(default_factory=list)
    install_scripts: dict[str, str] = field(default_factory=dict)  # власні скрипти package.json
    unpinned: list[str] = field(default_factory=list)  # пакети без точної версії
    unhashed: int = 0  # скільки записів без хешу цілісності (там, де він має бути)
    has_hash_mode: bool = False  # requirements.txt з --hash (pip --require-hashes)


@dataclass
class Inventory:
    root: str
    manifests: list[Manifest] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)  # що не вдалося розібрати й чому

    def resolved(self) -> list[Dependency]:
        """Пакети з точними версіями, без дублікатів (той самий пакет у кількох файлах).

        Якщо пакет є і в lock-файлі, і в `requirements.txt` з `==`, лишаємо запис з lock-файлу.
        """
        lock_paths = {m.path for m in self.manifests if m.is_lock}
        best: dict[tuple[str, str, str], Dependency] = {}
        for dep in self.dependencies:
            if not dep.version or dep.source == "path":
                continue
            current = best.get(dep.key)
            if current is None or (
                dep.manifest in lock_paths and current.manifest not in lock_paths
            ):
                best[dep.key] = dep
        return sorted(best.values(), key=lambda d: (d.ecosystem.value, d.name.lower(), d.version))

    def unresolved(self) -> list[Dependency]:
        """Пакети без точної версії (діапазон, git-гілка), яких немає серед `resolved()`.

        Для SBOM: склад проєкту — це й вони, навіть якщо точна версія стане відомою лише під
        час встановлення. Пакет, що вже є в lock-файлі з версією, вдруге не додаємо.
        """
        known = {(d.ecosystem.value, normalize_name(d.ecosystem, d.name)) for d in self.resolved()}
        best: dict[tuple[str, str], Dependency] = {}
        for dep in self.dependencies:
            if dep.version or dep.source == "path":
                continue
            key = (dep.ecosystem.value, normalize_name(dep.ecosystem, dep.name))
            if key not in known:
                best.setdefault(key, dep)
        return sorted(best.values(), key=lambda d: (d.ecosystem.value, d.name.lower()))

    def ecosystems(self) -> list[Ecosystem]:
        found = {m.ecosystem for m in self.manifests}
        return [e for e in Ecosystem if e in found]
