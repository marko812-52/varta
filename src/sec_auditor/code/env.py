"""Спільне середовище перевірок коду однієї папки: дерево файлів, склад залежностей, джерела баз.

Склад залежностей і результат пошуку в OSV обчислюються ОДИН раз і діляться між перевірками
(гігієна, вразливості, свіжість, SBOM) — так само, як головна сторінка сайту в вебперевірках.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, TypeVar

import httpx

from sec_auditor.code.consent import ConsentStore
from sec_auditor.code.deps import build_inventory
from sec_auditor.code.files import ProjectTree
from sec_auditor.code.freshness import DepsDevClient, FreshnessResult, offline_dates
from sec_auditor.code.inventory import Inventory
from sec_auditor.code.osv import LookupResult, OfflineOsv, OnlineOsv, VulnSource
from sec_auditor.code.redact import KnownSecrets, mask_sbom
from sec_auditor.code.sbom import build_sbom
from sec_auditor.code.secrets import Fingerprinter
from sec_auditor.net.base import NetworkGuard
from sec_auditor.paths import profile_dir

T = TypeVar("T")
VulnMode = Literal["online", "offline", "off"]
# Скільки комітів історії git переглядати на кожній інтенсивності (новіші — першими).
MAX_COMMITS = {"quick": 300, "standard": 3000, "deep": 20000, "max": 100000}


@dataclass(frozen=True)
class CodeSettings:
    """Як перевіряти папку. Вирішує планувальник; людина бачить це в плані до запуску."""

    vulns: VulnMode
    vulns_reason: str  # людською: звідки беремо базу вразливостей або чому не перевіряємо
    freshness_online: bool  # дати релізів з deps.dev (лише зі згоди «depsdev»)
    history: bool  # читати історію git
    max_commits: int
    sast: bool = True  # аналіз коду (етап 6)
    iac: bool = True  # Dockerfile, compose, Kubernetes, Terraform, GitHub Actions, nginx/Apache
    baseline: str | None = (
        None  # шлях до baseline поза папкою (інакше — .sec-auditor-baseline.json у ній)
    )

    def as_config(self) -> dict[str, Any]:
        return {
            "vulns": self.vulns,
            "freshness_online": self.freshness_online,
            "git_history": self.history,
            "max_commits": self.max_commits,
            "sast": self.sast,
            "iac": self.iac,
            "baseline": "вказано" if self.baseline else "з папки, якщо є",
        }


class CodeEnv:
    def __init__(
        self,
        root: Path,
        settings: CodeSettings,
        *,
        guard: NetworkGuard,
        consent: ConsentStore,
        data_dir: Path,
        osv_db: Path,
        key_dir: Path | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        vuln_source: VulnSource | None = None,
        freshness_client: DepsDevClient | None = None,
    ) -> None:
        self.root = root
        self.settings = settings
        self.guard = guard
        self.tree = ProjectTree(root, stop=guard.stop.check)
        # Ключ відбитків — у профілі користувача (Settings.key_dir), не поруч із кодом.
        self.fingerprint = Fingerprinter.for_dir(key_dir if key_dir is not None else profile_dir())
        # Відбитки секретів, знайдених у цьому скані: звіт ховає саме ці значення будь-де.
        self.known_secrets = KnownSecrets(self.fingerprint)
        budget = guard.budget.limit
        if vuln_source is not None:  # тести: заглушка замість мережі
            self.vuln_source: VulnSource | None = vuln_source
        elif settings.vulns == "online":
            self.vuln_source = OnlineOsv(
                guard,
                consent,
                cache_dir=data_dir / "osv-cache",
                transport=transport,
                max_details=max(10, budget // 2),
            )
        elif settings.vulns == "offline":
            self.vuln_source = OfflineOsv(osv_db, stop=guard.stop.check)
        else:
            self.vuln_source = None
        self.freshness_client = freshness_client
        if self.freshness_client is None and settings.freshness_online:
            self.freshness_client = DepsDevClient(
                guard, consent, transport=transport, max_packages=max(10, budget // 3)
            )
        self._cache: dict[str, Any] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    async def _cached(self, key: str, factory: Callable[[], Awaitable[T]]) -> T:
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            if key not in self._cache:
                self._cache[key] = await factory()
            value: T = self._cache[key]
            return value

    async def inventory(self) -> Inventory:
        return await self._cached(
            "inventory", lambda: asyncio.to_thread(build_inventory, self.tree)
        )

    async def vulns(self) -> LookupResult | None:
        source = self.vuln_source
        if source is None:
            return None

        async def load() -> LookupResult:
            deps = [d for d in (await self.inventory()).resolved() if d.source == "registry"]
            return await source.lookup(deps)

        return await self._cached("vulns", load)

    async def freshness(self) -> FreshnessResult:
        async def load() -> FreshnessResult:
            deps = [d for d in (await self.inventory()).resolved() if d.source == "registry"]
            if self.freshness_client is None:
                return offline_dates(deps)
            # Давність важлива насамперед для прямих залежностей: їх ви обираєте самі.
            direct = [d for d in deps if d.direct is not False]
            return await self.freshness_client.lookup(direct)

        return await self._cached("freshness", load)

    def database_info(self) -> dict[str, str]:
        info = self.vuln_source.database_info() if self.vuln_source is not None else {}
        if self.freshness_client is not None:
            info["deps.dev"] = "онлайн, api.deps.dev (дати релізів на момент скану)"
        return info

    async def sbom(self) -> dict[str, Any]:
        """SBOM з тим, що вже відомо. Мережевих запитів тут немає: якщо OSV не запитували
        (перевірку вимкнено), у SBOM просто не буде розділу vulnerabilities."""
        inventory = await self.inventory()
        lookup = self._cache.get("vulns")
        advisories = lookup.advisories if isinstance(lookup, LookupResult) else None
        # Назви/purl уже очищені в Dependency; mask_sbom — друга лінія захисту.
        return mask_sbom(
            build_sbom(inventory, advisories, project_name=self.root.name), known=self.known_secrets
        )
