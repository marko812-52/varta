"""Контекст перевірок.

* `ScanContext` — спільний для всіх перевірок однієї цілі: мережеві клієнти, кеш.
  Кеш важливий для «ввічливості»: головну сторінку завантажуємо ОДИН раз, а заголовки,
  cookies і HTTPS-перевірка беруть її звідси.
* `CheckContext` — обгортка для однієї перевірки. Через неї перевірка робить запити
  (режим перевірки підставляється автоматично) і повідомляє знахідки.
"""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypeVar

from varta.checks.base import Check
from varta.code.redact import mask_secrets
from varta.config import DEFAULT_DKIM_SELECTORS
from varta.core.errors import CheckSkipped, ForbiddenAction
from varta.core.permissions import PermissionDecision
from varta.core.scope import Scope
from varta.engine.events import EventLog
from varta.knowledge.catalog import Catalog, condition_id
from varta.models import (
    Category,
    Confidence,
    Evidence,
    EvidenceLevel,
    Finding,
    Intensity,
    Mode,
    Severity,
)
from varta.net.axfr import AxfrResult, GuardedAxfr
from varta.net.base import NetworkGuard, RequestReason
from varta.net.dns import DnsAnswer, GuardedDns
from varta.net.http import GuardedHttpClient, HttpExchange, HttpResponseData
from varta.net.smtp import GuardedSmtp, SmtpResult
from varta.net.tls import GuardedTls, TlsResult, TrustStore
from varta.targets import Target

if TYPE_CHECKING:
    from varta.code.env import CodeEnv

T = TypeVar("T")


@dataclass
class RootFetch:
    """Результат завантаження кореня сайту (`/`) через http:// або https://."""

    url: str
    exchange: HttpExchange

    @property
    def ok(self) -> bool:
        return bool(self.exchange.responses)


class ScanContext:
    def __init__(
        self,
        target: Target,
        scope: Scope,
        *,
        http: GuardedHttpClient,
        dns: GuardedDns,
        tls: GuardedTls,
        guard: NetworkGuard,
        catalog: Catalog,
        intensity: Intensity,
        events: EventLog,
        smtp: GuardedSmtp | None = None,
        axfr: GuardedAxfr | None = None,
        dkim_selectors: tuple[str, ...] = DEFAULT_DKIM_SELECTORS,
        code: CodeEnv | None = None,
    ) -> None:
        self.target = target
        self.scope = scope
        self.http = http
        self.dns = dns
        self.tls = tls
        self.guard = guard
        self.catalog = catalog
        self.intensity = intensity
        self.events = events
        # Активні клієнти для серверів домену. None — у цьому запуску недоступні (тести).
        self.smtp = smtp
        self.axfr = axfr
        self.dkim_selectors = dkim_selectors
        # Перевірка коду: дерево файлів, склад залежностей, бази (None — ціль не папка).
        self.code = code
        self._cache: dict[str, Any] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    async def cached(self, key: str, factory: Callable[[], Awaitable[T]]) -> T:
        """Обчислює значення один раз; паралельні перевірки чекають на той самий результат."""
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            if key not in self._cache:
                self._cache[key] = await factory()
            value: T = self._cache[key]
            return value


class CheckContext:
    def __init__(self, scan: ScanContext, check: Check) -> None:
        self.scan = scan
        self.check = check
        self.findings: list[Finding] = []
        self.verified_absent: dict[str, int] = {}
        self.good: list[str] = []
        self.limits: list[str] = []

    # --- зручні властивості ---------------------------------------------------

    @property
    def target(self) -> Target:
        return self.scan.target

    @property
    def host(self) -> str:
        host = self.scan.target.host
        if host is None:
            raise ValueError("ціль без мережевої адреси")
        return host

    @property
    def intensity(self) -> Intensity:
        return self.scan.intensity

    @property
    def code(self) -> CodeEnv:
        """Середовище перевірки папки проєкту (лише для цілей типу «код»)."""
        if self.scan.code is None:
            raise CheckSkipped("ціль — не папка проєкту")
        return self.scan.code

    def _reason(self, why: str) -> RequestReason:
        # Режим береться з КЛАСУ перевірки — сама перевірка не може його «підмінити».
        return RequestReason(check_id=self.check.id, why=why, mode=self.check.mode)

    # --- мережа ---------------------------------------------------------------

    async def http_get(
        self,
        url: str,
        why: str,
        *,
        method: str = "GET",
        follow_redirects: bool = True,
        verify: bool = True,
        headers: dict[str, str] | None = None,
        max_body: int | None = None,
    ) -> HttpExchange:
        """Запит від імені перевірки. `headers` — лише з білого списку (див. net/http.py)."""
        return await self.scan.http.fetch(
            url,
            self._reason(why),
            method=method,
            follow_redirects=follow_redirects,
            verify=verify,
            headers=headers,
            max_body=max_body,
        )

    async def dns(
        self,
        name: str,
        rdtype: str,
        why: str,
        *,
        public_metadata: bool = False,
        via: str = "primary",
    ) -> DnsAnswer:
        return await self.scan.dns.query(
            name, rdtype, self._reason(why), public_metadata=public_metadata, via=via
        )

    async def dns_flags(
        self,
        name: str,
        rdtype: str,
        why: str,
        *,
        checking_disabled: bool = False,
        via: str = "primary",
    ) -> DnsAnswer:
        """DNS-запит з прапорцем DO (і CD за потреби) — для перевірки DNSSEC."""
        return await self.scan.dns.query(
            name,
            rdtype,
            self._reason(why),
            dnssec=True,
            checking_disabled=checking_disabled,
            via=via,
        )

    def dns_supports_dnssec(self, via: str = "primary") -> bool:
        return self.scan.dns.supports_dnssec(via)

    async def dns_at(self, server: str, ip: str, name: str, rdtype: str, why: str) -> DnsAnswer:
        """Питання про зону цілі напряму її NS-серверу (як це робить будь-який резолвер)."""
        return await self.scan.dns.query_server(server, ip, name, rdtype, self._reason(why))

    @property
    def has_secondary_dns(self) -> bool:
        return self.scan.dns.has_secondary

    @property
    def has_direct_dns(self) -> bool:
        return self.scan.dns.has_direct

    def active_permission(self, host: str) -> PermissionDecision:
        """Чи покриває записаний дозвіл саме цей хост (для попереднього відбору MX/NS).

        Це лише підказка для перевірки, щоб написати у звіт зрозумілу примітку. Мережевий
        шар однаково питає політику ще раз перед кожним з'єднанням.
        """
        guard = self.scan.guard
        return guard.permissions.check_active(host, intensity=guard.intensity)

    async def smtp_probe(self, host: str, ip: str, why: str) -> SmtpResult:
        if self.scan.smtp is None:
            raise CheckSkipped("SMTP-з'єднання в цьому запуску вимкнено")
        return await self.scan.smtp.probe(host, ip, self._reason(why))

    async def axfr(self, server: str, ip: str, zone: str, why: str) -> AxfrResult:
        if self.scan.axfr is None:
            raise CheckSkipped("спроби AXFR у цьому запуску вимкнено")
        return await self.scan.axfr.attempt(server, ip, zone, self._reason(why))

    async def tls(
        self,
        why: str,
        *,
        trust: TrustStore = TrustStore.NONE,
        protocol: str | None = None,
        cipher_group: str | None = None,
    ) -> TlsResult:
        port = self.target.port or 443
        return await self.scan.tls.handshake(
            self.host,
            port,
            self._reason(why),
            trust=trust,
            protocol=protocol,
            cipher_group=cipher_group,
        )

    # --- спільні завантаження (кешуються на рівні ScanContext) ---------------

    async def https_root(self) -> RootFetch:
        """GET https://host/ (з редиректами в межах scope). Сертифікат — див. TLS-перевірку."""

        async def load() -> RootFetch:
            url = self.target.base_url("https")
            reason = RequestReason("shared", "отримати головну сторінку через HTTPS для аналізу")
            exchange = await self.scan.http.fetch(url, reason, verify=True)
            if (
                exchange.error is not None
                and exchange.error.kind == "tls"
                and not exchange.responses
            ):
                # Сертифікат зламаний — все одно аналізуємо заголовки (як браузер після «Продовжити»).
                exchange = await self.scan.http.fetch(url, reason, verify=False)
            return RootFetch(url, exchange)

        return await self.scan.cached("root:https", load)

    async def http_root(self) -> RootFetch:
        """GET http://host/ — щоб побачити, чи є перенаправлення на HTTPS."""

        async def load() -> RootFetch:
            url = self.target.base_url("http")
            reason = RequestReason("shared", "перевірити, чи HTTP перенаправляє на HTTPS")
            exchange = await self.scan.http.fetch(url, reason, verify=True)
            if exchange.error is not None and exchange.error.kind == "tls" and exchange.responses:
                # Редирект на HTTPS є, але сертифікат зламаний — пройдемо останній крок без перевірки.
                last = exchange.responses[-1].headers.get("location")
                if last:
                    exchange = await self.scan.http.fetch(url, reason, verify=False)
            return RootFetch(url, exchange)

        return await self.scan.cached("root:http", load)

    async def page_observations(self) -> list[HttpResponseData]:
        """Фінальні HTTPS-відповіді головної сторінки з НЕЗАЛЕЖНИХ запитів.

        Зазвичай їх дві: прямий https:// і кінець ланцюжка редиректів з http://.
        Дві однакові відповіді на різні запити = «Підтверджено».
        """
        observations: list[HttpResponseData] = []
        for root in (await self.https_root(), await self.http_root()):
            final = root.exchange.final
            if final is not None and final.scheme == "https" and final.status < 400:
                observations.append(final)
        if not observations:
            # Сайт відповідає помилкою (403 від WAF тощо) — аналізуємо, що є, але обережно.
            https = (await self.https_root()).exchange.final
            if https is not None and https.scheme == "https":
                observations.append(https)
        if not observations and self.target.scheme == "http":
            # Користувач явно вказав http:// (типово для localhost і lab/) — аналізуємо HTTP.
            plain = (await self.http_root()).exchange.final
            if plain is not None and plain.status < 400:
                observations.append(plain)
        return observations

    # --- безпечний доказ -----------------------------------------------------------

    def marker(self) -> str:
        """Унікальний нешкідливий маркер для безпечного доказу: `sa` + 10 шістнадцяткових цифр.

        Лише латинські літери й цифри — він не може нічого «виконати» на жодному сайті,
        а випадковість гарантує, що збіг у відповіді не випадковий (захист від хибних
        спрацювань). Доступний лише активним перевіркам.
        """
        if self.check.mode is not Mode.SAFE_ACTIVE:
            raise ForbiddenAction("Маркери безпечного доказу — лише для активних перевірок")
        return f"sa{secrets.token_hex(5)}"

    # --- результати -----------------------------------------------------------

    def step(self, message: str) -> None:
        """Поточний крок людською мовою (видно на екрані «Хід перевірки»)."""
        self.scan.events.emit("step", message, check_id=self.check.id)

    def ok(self, message: str) -> None:
        """Позитивний факт для розділу «Що вже добре»."""
        self.good.append(message)

    def limit(self, message: str) -> None:
        """Обмеження перевірки для розділу «Що не вдалося перевірити»."""
        self.limits.append(message)

    def verified(self, code: str, location: str, key: str = "", *, sources: int) -> None:
        """Зафіксувати позитивну відповідь щодо точної умови для порівняння звітів."""
        if code not in self.check.codes:
            raise ValueError(f"{self.check.id}: код {code} не оголошено в Check.codes")
        self.verified_absent[condition_id(code, location, key)] = sources

    def add(
        self,
        code: str,
        *,
        location: str,
        evidence: list[Evidence],
        params: dict[str, Any] | None = None,
        confidence: Confidence = Confidence.HIGH,
        level: EvidenceLevel | None = None,
        key: str | None = None,
        cvss_vector: str | None = None,
        severity: Severity | None = None,
    ) -> Finding:
        """Створює знахідку з шаблону каталогу.

        Рівень доказу за замовчуванням: «Підтверджено», якщо є ≥2 незалежні спостереження,
        інакше «Виявлено». «Доведено» пасивній перевірці заборонено.
        """
        if code not in self.check.codes:
            raise ValueError(f"{self.check.id}: код {code} не оголошено в Check.codes")
        if level is None:
            sources = {e.source for e in evidence}
            level = EvidenceLevel.CONFIRMED if len(sources) >= 2 else EvidenceLevel.DETECTED
        if level is EvidenceLevel.PROVEN and self.check.mode is Mode.PASSIVE:
            raise ForbiddenAction("Пасивна перевірка не може мати рівень доказу «Доведено»")
        params = params or {}
        # Ключ відбитка: розрізняє, напр., дві cookies чи два заголовки на одній сторінці.
        if key is None:
            key = str(params.get("name") or params.get("header") or params.get("destination") or "")
        finding = self.scan.catalog.build(
            code,
            check_id=self.check.id,
            location=location,
            evidence=evidence,
            params=params,
            confidence=confidence,
            level=level,
            key=key,
            cvss_vector=cvss_vector,
            severity=severity,
        )
        self.findings.append(finding)
        title = finding.title
        if self.check.category is Category.CODE:
            # Подія одразу йде на екран, а повне маскування звіту — після всіх перевірок: тут
            # ховаємо те, що відомо вже зараз (формати, «випадкові» рядки, знайдені секрети).
            known = self.scan.code.known_secrets if self.scan.code is not None else None
            title = mask_secrets(title, known=known)
        self.scan.events.emit(
            "finding", title, check_id=self.check.id, severity=finding.severity.value
        )
        return finding
