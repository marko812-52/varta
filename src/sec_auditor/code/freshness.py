"""«Давно не оновлювані» пакети: коли вийшла остання версія.

Пакет, у якого понад два роки немає жодного релізу, найімовірніше, ніхто не підтримує: якщо в ньому
знайдуть вразливість, виправлення може не вийти взагалі. Це не вразливість сама по собі, а ризик
на майбутнє — тому рівень низький.

Два джерела:
* **онлайн, deps.dev** (лише зі згоди `depsdev`) — дати всіх версій пакета. Надсилаємо лише
  екосистему й назву пакета (навіть версію не надсилаємо — порівнюємо на своєму комп'ютері);
* **офлайн** — дата завантаження використаної версії з `uv.lock` (поле upload-time). Це дата
  ВАШОЇ версії, а не останньої, тож висновок обережніший: «ваша версія вийшла N років тому».
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar
from urllib.parse import quote

import httpx

from sec_auditor.code.consent import ConsentStore
from sec_auditor.code.inventory import Dependency
from sec_auditor.code.online import ExternalClient
from sec_auditor.net.base import NetworkGuard

DEPS_DEV_HOST = "api.deps.dev"
STALE_AFTER = timedelta(days=2 * 365)  # останній реліз старший — «давно не оновлюється»
OLD_VERSION_AFTER = timedelta(days=3 * 365)  # для офлайн-підказки про стару версію


@dataclass
class PackageDates:
    latest: datetime | None  # дата найновішого релізу (будь-якої версії)
    latest_version: str | None
    used: datetime | None  # дата використаної версії
    deprecated: bool = False


@dataclass
class FreshnessResult:
    dates: dict[tuple[str, str, str], PackageDates] = field(default_factory=dict)
    checked: int = 0
    unknown: int = 0  # пакети, для яких deps.dev не дав дат релізів
    limits: list[str] = field(default_factory=list)
    online: bool = False


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def dates_from_package(data: dict[str, Any], used_version: str | None) -> PackageDates:
    """Відповідь deps.dev `GetPackage` → дати (окрема функція — щоб тестувати без мережі)."""
    latest: datetime | None = None
    latest_version: str | None = None
    used: datetime | None = None
    deprecated = False
    for item in data.get("versions") or []:
        if not isinstance(item, dict):
            continue
        version = str((item.get("versionKey") or {}).get("version", ""))
        published = _parse_time(item.get("publishedAt"))
        if published is not None and (latest is None or published > latest):
            latest, latest_version = published, version
        if used_version is not None and version.lstrip("v") == used_version.lstrip("v"):
            used = published
            deprecated = bool(item.get("isDeprecated"))
    return PackageDates(latest, latest_version, used, deprecated)


class DepsDevClient:
    """Клієнт api.deps.dev: лише GET однієї адреси `/v3/systems/<система>/packages/<назва>`."""

    label = "deps.dev (онлайн)"
    ALLOWED: ClassVar[tuple[tuple[str, str], ...]] = (
        ("GET", r"/v3/systems/(npm|pypi|go|cargo|maven|rubygems)/packages/[A-Za-z0-9._~%-]+"),
    )

    def __init__(
        self,
        guard: NetworkGuard,
        consent: ConsentStore,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        max_packages: int = 100,
    ) -> None:
        self.guard = guard
        self.consent = consent
        self.transport = transport
        self.max_packages = max_packages

    @staticmethod
    def path_for(dep: Dependency) -> str | None:
        system = dep.ecosystem.deps_dev
        if system is None:
            return None
        # Назва повністю екранується: «@scope/pkg» → «%40scope%2Fpkg», «group:artifact» → «group%3Aartifact».
        return f"/v3/systems/{system}/packages/{quote(dep.name, safe='')}"

    async def lookup(self, deps: list[Dependency]) -> FreshnessResult:
        result = FreshnessResult(online=True)
        supported = [d for d in deps if self.path_for(d) is not None]
        unsupported = len(deps) - len(supported)
        if unsupported:
            result.limits.append(
                f"deps.dev не знає цих екосистем — пропущено пакетів: {unsupported}"
            )
        if len(supported) > self.max_packages:
            result.limits.append(
                f"дати релізів перевірено для перших {self.max_packages} з {len(supported)} пакетів"
            )
            supported = supported[: self.max_packages]
        async with ExternalClient(
            "depsdev", self.ALLOWED, self.guard, self.consent, transport=self.transport
        ) as client:
            for dep in supported:
                path = self.path_for(dep)
                if path is None:  # неможливо: відфільтровано вище; для типізації
                    continue
                data = await client.request(
                    "GET", path, why="дізнатися дату останнього релізу пакета", packages=1
                )
                dates = dates_from_package(data, dep.version) if data else None
                if dates is None or dates.latest is None:
                    result.unknown += 1  # deps.dev не знає пакета чи не дав дат — це не «свіжий»
                    continue
                result.checked += 1
                result.dates[dep.key] = dates
        return result


def offline_dates(deps: list[Dependency]) -> FreshnessResult:
    """Без мережі: лише дати використаних версій, які записав lock-файл (зараз — uv.lock)."""
    result = FreshnessResult()
    for dep in deps:
        if dep.published is not None:
            result.checked += 1
            result.dates[dep.key] = PackageDates(None, None, dep.published)
    return result


def is_stale(dates: PackageDates, now: datetime | None = None) -> bool:
    now = now or datetime.now(UTC)
    return dates.latest is not None and now - dates.latest > STALE_AFTER


def is_old_version(dates: PackageDates, now: datetime | None = None) -> bool:
    now = now or datetime.now(UTC)
    return dates.used is not None and now - dates.used > OLD_VERSION_AFTER


def years(delta: timedelta) -> str:
    """Скільки років «людською»: 2,5 роки → «понад 2 роки»."""
    count = int(delta.days // 365)
    if count % 10 == 1 and count % 100 != 11:
        word = "рік"
    elif count % 10 in (2, 3, 4) and count % 100 not in (12, 13, 14):
        word = "роки"
    else:
        word = "років"
    return f"понад {count} {word}"
