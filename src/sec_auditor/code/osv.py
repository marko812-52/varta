"""Відомі вразливості пакетів з бази OSV (https://osv.dev, формат https://ossf.github.io/osv-schema/).

Три джерела з однаковим інтерфейсом `VulnSource`:
* `OnlineOsv` — запити до api.osv.dev, лише зі згоди (див. `consent.py`);
* `OfflineOsv` — локальний індекс SQLite, який будує `audit deps update-db` (див. `osv_db.py`);
* у тестах — заглушка з тим самим інтерфейсом, без мережі.

**Чому онлайн-клієнт — окремий від HTTP-клієнта сканера.** HTTP-клієнт сканера звертається до
цілей перевірки й тому технічно вміє лише GET/HEAD/OPTIONS. OSV — не ціль, а публічна база
вразливостей, і пошук пакетів у ній — це `POST /v1/querybatch` з JSON. Тому для неї є свій
клієнт з жорсткими межами: лише хост `api.osv.dev`, лише дві адреси (`/v1/querybatch` і
`/v1/vulns/<id>`), тіло запиту будується з типізованих полів (назва, екосистема, версія) — ні
шляхів, ні вмісту файлів туди передати неможливо. Перед кожним запитом — згода, стоп, бюджет,
ліміт швидкості; кожен запит — у аудит-лозі (кількість пакетів і SHA-256 тіла, а не самі назви).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import sqlite3
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar, Protocol
from urllib.parse import quote

import httpx

from sec_auditor.code.consent import ConsentStore
from sec_auditor.code.inventory import Dependency, Ecosystem, normalize_name
from sec_auditor.code.online import ExternalClient
from sec_auditor.code.versions import VersionError, compare
from sec_auditor.core.errors import NetworkError
from sec_auditor.models import Severity
from sec_auditor.net.base import NetworkGuard
from sec_auditor.scoring.cvss import CvssError, base_score, severity_from_score

OSV_HOST = "api.osv.dev"
QUERY_BATCH = 1000  # максимум запитів в одному /v1/querybatch (обмеження OSV)
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,80}$")
_DB_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "moderate": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
}


@dataclass
class Advisory:
    """Одна вразливість, що стосується конкретного пакета й версії."""

    id: str
    aliases: list[str]
    summary: str
    severity: Severity
    cvss_vector: str | None  # CVSS 3.x з бази; None — рівень узято з оцінки бази або типовий
    severity_source: str  # звідки рівень: «CVSS 3.1 з бази», «оцінка GitHub», «не вказано»
    fixed: list[str]  # версії, у яких виправлено (для цього пакета)
    url: str
    malicious: bool = False  # MAL-…: пакет шкідливий сам по собі
    unmaintained: bool = False  # RustSec «informational: unmaintained» — не вразливість
    withdrawn: bool = False

    @property
    def cve(self) -> list[str]:
        return [a for a in [self.id, *self.aliases] if a.startswith("CVE-")]

    @property
    def label(self) -> str:
        cves = [c for c in self.cve if c != self.id]
        return f"{self.id} ({', '.join(cves)})" if cves else self.id


def _osv_version(dep: Dependency) -> str:
    """Версія так, як її записує OSV: для Go — без префікса «v»."""
    version = dep.version or ""
    return version.lstrip("v") if dep.ecosystem is Ecosystem.GO else version


def _matching_affected(record: dict[str, Any], dep: Dependency) -> list[dict[str, Any]]:
    wanted = normalize_name(dep.ecosystem, dep.name)
    result = []
    for affected in record.get("affected") or []:
        package = affected.get("package") or {}
        ecosystem = str(package.get("ecosystem", ""))
        if ecosystem.split(":", 1)[0] != dep.ecosystem.value:
            continue
        if normalize_name(dep.ecosystem, str(package.get("name", ""))) == wanted:
            result.append(affected)
    return result


def _in_range(dep: Dependency, events: list[dict[str, str]]) -> bool:
    """Алгоритм з osv-schema: події сортуються за версією, остання «пройдена» вирішує."""
    version = _osv_version(dep)

    def key(event: dict[str, str]) -> tuple[int, str]:
        value = next(iter(event.values()))
        return (0, "") if value == "0" else (1, value)

    def cmp(a: str, b: str) -> int:
        return compare(dep.ecosystem, a, b)

    # Сортування з функцією порівняння версій екосистеми ("0" — найменша).
    ordered = sorted(
        (e for e in events if isinstance(e, dict) and e),
        key=lambda e: _SortKey(key(e), dep.ecosystem),
    )
    affected = False
    for event in ordered:
        kind, value = next(iter(event.items()))
        if kind == "introduced":
            if value == "0" or cmp(version, value) >= 0:
                affected = True
        elif kind == "fixed":
            if cmp(version, value) >= 0:
                affected = False
        elif kind == "last_affected":
            if cmp(version, value) > 0:
                affected = False
        elif kind == "limit" and cmp(version, value) >= 0:
            affected = False
    return affected


class _SortKey:
    """Ключ сортування подій: «0» перед усім, далі — порядок версій екосистеми."""

    def __init__(self, key: tuple[int, str], ecosystem: Ecosystem) -> None:
        self.key = key
        self.ecosystem = ecosystem

    def __lt__(self, other: _SortKey) -> bool:
        if self.key[0] != other.key[0]:
            return self.key[0] < other.key[0]
        try:
            return compare(self.ecosystem, self.key[1], other.key[1]) < 0
        except VersionError:
            return self.key[1] < other.key[1]


def affects(record: dict[str, Any], dep: Dependency) -> bool:
    """Чи стосується запис OSV саме цієї версії пакета (локальна перевірка, офлайн-режим)."""
    if not dep.version or record.get("withdrawn"):
        return False
    version = _osv_version(dep)
    for affected in _matching_affected(record, dep):
        if version in [str(v) for v in affected.get("versions") or []]:
            return True
        for rng in affected.get("ranges") or []:
            if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue  # GIT-діапазони описують коміти, а не версії пакетів
            try:
                if _in_range(dep, rng.get("events") or []):
                    return True
            except VersionError:
                continue
    return False


def _severity(
    record: dict[str, Any], affected: list[dict[str, Any]]
) -> tuple[Severity, str | None, str]:
    entries = list(record.get("severity") or [])
    for item in affected:
        entries += list(item.get("severity") or [])
    for entry in entries:
        score = str(entry.get("score", ""))
        if str(entry.get("type", "")) == "CVSS_V3" and score.startswith("CVSS:3"):
            try:
                value = base_score(score)
            except CvssError:
                continue
            return severity_from_score(value), score, f"CVSS {score[5:8]} з бази"
    labels = [str((record.get("database_specific") or {}).get("severity", ""))]
    for item in affected:
        labels.append(str((item.get("database_specific") or {}).get("severity", "")))
        labels.append(str((item.get("ecosystem_specific") or {}).get("severity", "")))
    for label in labels:
        sev = _DB_SEVERITY.get(label.strip().lower())
        if sev is not None:
            return sev, None, f"оцінка бази ({label.strip().upper()})"
    has_v4 = any(str(e.get("type", "")) == "CVSS_V4" for e in entries)
    note = (
        "у базі лише CVSS 4.0 — типово Medium"
        if has_v4
        else "рівень у базі не вказано — типово Medium"
    )
    return Severity.MEDIUM, None, note


def advisory_for(record: dict[str, Any], dep: Dependency) -> Advisory | None:
    """Запис OSV → `Advisory` для конкретного пакета (None — запис його не стосується)."""
    vid = str(record.get("id", ""))
    if not _ID_RE.match(vid):
        return None
    affected = _matching_affected(record, dep)
    if not affected:
        return None
    fixed: list[str] = []
    for item in affected:
        for rng in item.get("ranges") or []:
            for event in rng.get("events") or []:
                if isinstance(event, dict) and "fixed" in event:
                    fixed.append(str(event["fixed"]))
    severity, vector, source = _severity(record, affected)
    malicious = vid.startswith("MAL-")
    if malicious:
        severity, vector, source = Severity.CRITICAL, None, "шкідливий пакет (MAL-)"
    informational = str((record.get("database_specific") or {}).get("informational", "")).lower()
    for item in affected:
        informational = (
            informational
            or str((item.get("database_specific") or {}).get("informational", "")).lower()
        )
    summary = str(record.get("summary") or record.get("details") or "").strip().splitlines()
    return Advisory(
        id=vid,
        aliases=[str(a) for a in record.get("aliases") or [] if _ID_RE.match(str(a))][:10],
        summary=(summary[0] if summary else "")[:200],
        severity=severity,
        cvss_vector=vector,
        severity_source=source,
        fixed=list(dict.fromkeys(fixed)),
        url=f"https://osv.dev/vulnerability/{quote(vid)}",
        malicious=malicious,
        unmaintained=informational == "unmaintained",
        withdrawn=bool(record.get("withdrawn")),
    )


@dataclass
class LookupResult:
    advisories: dict[tuple[str, str, str], list[Advisory]] = field(default_factory=dict)
    limits: list[str] = field(default_factory=list)
    checked: int = 0  # скільки пакетів перевірено
    approximate: set[str] = field(default_factory=set)  # екосистеми зі спрощеним порівнянням


class VulnSource(Protocol):
    label: str

    def database_info(self) -> dict[str, str]: ...

    async def lookup(self, deps: list[Dependency]) -> LookupResult: ...


# --- онлайн: api.osv.dev --------------------------------------------------------------------

QUERY_KEYS = frozenset({"package", "version"})
PACKAGE_KEYS = frozenset({"name", "ecosystem"})


def check_query(query: dict[str, Any]) -> None:
    """Остання лінія захисту: у запиті до OSV рівно назва, екосистема й версія — рядки, без шляхів."""
    package = query.get("package")
    if set(query) != QUERY_KEYS or not isinstance(package, dict) or set(package) != PACKAGE_KEYS:
        raise ValueError("запит до OSV має містити лише package.name, package.ecosystem і version")
    for value in (package["name"], package["ecosystem"], query["version"]):
        if not isinstance(value, str) or len(value) > 300 or "\n" in value:
            raise ValueError("назва, екосистема й версія пакета мають бути короткими рядками")


class OnlineOsv:
    """Клієнт api.osv.dev із запобіжниками сканера (див. `online.ExternalClient`)."""

    label = "OSV.dev (онлайн)"
    # Білий список: метод + шлях (повний збіг). Нічого іншого клієнт не надішле.
    ALLOWED: ClassVar[tuple[tuple[str, str], ...]] = (
        ("POST", r"/v1/querybatch"),
        ("GET", r"/v1/vulns/[A-Za-z0-9._:%-]+"),
    )

    def __init__(
        self,
        guard: NetworkGuard,
        consent: ConsentStore,
        *,
        cache_dir: Path | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        max_details: int = 300,
    ) -> None:
        self.guard = guard
        self.consent = consent
        self.cache_dir = cache_dir
        self.transport = transport
        self.max_details = max_details
        self.requests = 0

    def database_info(self) -> dict[str, str]:
        return {"OSV": f"онлайн, {OSV_HOST} (стан бази на момент скану)"}

    @staticmethod
    def build_query(dep: Dependency) -> dict[str, Any]:
        """Тіло одного запиту: ЛИШЕ назва, екосистема й версія. Більше полів немає."""
        query = {
            "package": {"name": dep.name, "ecosystem": dep.ecosystem.value},
            "version": _osv_version(dep),
        }
        check_query(query)
        return query

    def _cache_path(self, vid: str) -> Path | None:
        if self.cache_dir is None:
            return None
        return self.cache_dir / f"{hashlib.sha256(vid.encode()).hexdigest()[:32]}.json"

    def _cached(self, vid: str, modified: str) -> dict[str, Any] | None:
        path = self._cache_path(vid)
        if path is None:
            return None
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError, OSError):
            return None
        fresh = str(record.get("modified", "")) >= modified if isinstance(record, dict) else False
        return record if fresh and record.get("id") == vid else None

    def _store(self, record: dict[str, Any]) -> None:
        path = self._cache_path(str(record.get("id", "")))
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")

    async def lookup(self, deps: list[Dependency]) -> LookupResult:
        result = LookupResult(checked=len(deps))
        if not deps:
            return result
        ids_by_dep: dict[tuple[str, str, str], list[tuple[str, str]]] = {}
        records: dict[str, dict[str, Any]] = {}
        async with ExternalClient(
            "osv", self.ALLOWED, self.guard, self.consent, transport=self.transport
        ) as client:
            for start in range(0, len(deps), QUERY_BATCH):
                chunk = deps[start : start + QUERY_BATCH]
                data = await client.request(
                    "POST",
                    "/v1/querybatch",
                    body={"queries": [self.build_query(d) for d in chunk]},
                    why="знайти відомі вразливості версій пакетів",
                    packages=len(chunk),
                )
                results = data.get("results")
                if not isinstance(results, list) or len(results) != len(chunk):
                    # Неповна відповідь: пакети без результату НЕ можна вважати «чистими».
                    raise NetworkError(
                        "protocol", "OSV.dev повернув неповну відповідь — перевірку не завершено"
                    )
                for dep, item in zip(chunk, results, strict=True):
                    item = item if isinstance(item, dict) else {}
                    ids_by_dep[dep.key] = [
                        (str(v.get("id", "")), str(v.get("modified", "")))
                        for v in item.get("vulns") or []
                        if isinstance(v, dict) and _ID_RE.match(str(v.get("id", "")))
                    ]
                    if item.get("next_page_token"):
                        result.limits.append(
                            f"{dep.display}: у OSV дуже багато записів — показано першу сторінку"
                        )
            unique: dict[str, str] = {}
            for pairs in ids_by_dep.values():
                for vid, modified in pairs:
                    unique[vid] = max(modified, unique.get(vid, ""))
            fetched = 0
            for vid, modified in sorted(unique.items()):
                cached = self._cached(vid, modified)
                if cached is not None:
                    records[vid] = cached
                    continue
                if fetched >= self.max_details:
                    continue
                fetched += 1
                record = await client.request(
                    "GET",
                    f"/v1/vulns/{quote(vid, safe='')}",
                    why="отримати опис і рівень вразливості",
                )
                if record.get("id") == vid:
                    records[vid] = record
                    self._store(record)
            self.requests = client.requests
        missing = [vid for vid in unique if vid not in records]
        if missing:
            result.limits.append(
                f"OSV: не завантажено описів записів (ліміт запитів): {len(missing)} — для них рівень типовий"
            )
        for dep in deps:
            found: list[Advisory] = []
            for vid, _ in ids_by_dep.get(dep.key, []):
                # OSV уже звірив версію на своєму боці; локально лише беремо опис і рівень.
                record = records.get(vid) or {
                    "id": vid,
                    "affected": [{"package": {"name": dep.name, "ecosystem": dep.ecosystem.value}}],
                }
                advisory = advisory_for(record, dep)
                if advisory is not None and not advisory.withdrawn:
                    found.append(advisory)
            if found:
                result.advisories[dep.key] = found
        return result


# --- офлайн: локальний знімок -------------------------------------------------------------------


class OfflineOsv:
    """Пошук у локальному індексі (`audit deps update-db`). Жодного мережевого запиту."""

    label = "офлайн-знімок OSV"

    def __init__(self, db_path: Path, *, stop: Callable[[], None] | None = None) -> None:
        self.db_path = db_path
        self._stop = stop or (lambda: None)

    @staticmethod
    def snapshots(db_path: Path) -> dict[str, dict[str, str]]:
        """{екосистема: {"downloaded_at", "records", "sha256", "source"}} — що є в знімку."""
        if not db_path.is_file():
            return {}
        try:
            with sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True) as conn:
                rows = conn.execute("SELECT ecosystem, key, value FROM meta").fetchall()
        except sqlite3.Error:
            return {}
        result: dict[str, dict[str, str]] = {}
        for ecosystem, key, value in rows:
            result.setdefault(str(ecosystem), {})[str(key)] = str(value)
        return result

    def database_info(self) -> dict[str, str]:
        info = {}
        for eco, meta in sorted(self.snapshots(self.db_path).items()):
            info[f"OSV {eco}"] = (
                f"офлайн-знімок від {meta.get('downloaded_at', '?')[:10]}, записів: "
                f"{meta.get('records', '?')}, SHA-256 архіву {meta.get('sha256', '?')[:16]}…"
            )
        return info

    async def lookup(self, deps: list[Dependency]) -> LookupResult:
        return await asyncio.to_thread(self._lookup, deps)

    def _lookup(self, deps: list[Dependency]) -> LookupResult:
        result = LookupResult()
        available = self.snapshots(self.db_path)
        skipped: dict[str, int] = {}
        with sqlite3.connect(f"file:{self.db_path.as_posix()}?mode=ro", uri=True) as conn:
            for dep in deps:
                self._stop()
                eco = dep.ecosystem.value
                if eco not in available:
                    skipped[eco] = skipped.get(eco, 0) + 1
                    continue
                result.checked += 1
                rows = conn.execute(
                    "SELECT v.data FROM affected a JOIN vulns v ON v.ecosystem = a.ecosystem AND v.id = a.id "
                    "WHERE a.ecosystem = ? AND a.name = ?",
                    (eco, normalize_name(dep.ecosystem, dep.name)),
                ).fetchall()
                found: list[Advisory] = []
                for (blob,) in rows:
                    record = json.loads(zlib.decompress(blob))
                    if affects(record, dep):
                        advisory = advisory_for(record, dep)
                        if advisory is not None:
                            found.append(advisory)
                if found:
                    result.advisories[dep.key] = found
                if dep.ecosystem in (Ecosystem.MAVEN, Ecosystem.RUBYGEMS, Ecosystem.PACKAGIST):
                    result.approximate.add(eco)
        for eco, count in sorted(skipped.items()):
            result.limits.append(
                f"{eco}: не перевірено пакетів — {count}: в офлайн-знімку немає цієї екосистеми "
                f"(`audit deps update-db --ecosystem {eco}`)"
            )
        return result
