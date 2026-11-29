"""Спільні фікстури тестів. Жоден тест не ходить у мережу.

* `make_cert` — справжні X.509-сертифікати, згенеровані бібліотекою cryptography;
* `FakeTls` — замість TLS-рукостискань;
* `FakeResolver` — замість DNS;
* `Site` — `httpx.MockTransport` з маршрутами «URL → відповідь» і журналом запитів.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from sec_auditor.config import Settings
from sec_auditor.core.guard import StopToken
from sec_auditor.engine.events import EventLog
from sec_auditor.engine.planner import Planner, ScanPlan, ScanRequest
from sec_auditor.engine.runner import Scanner
from sec_auditor.models import ScanReport
from sec_auditor.net.tls import TlsResult, TrustStore

# --- загальне -------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _no_retry_delay(monkeypatch: pytest.MonkeyPatch) -> None:
    """Повторна спроба HTTPS у тестах — без 2-секундної паузи."""
    monkeypatch.setattr("sec_auditor.checks.web.https.RETRY_DELAY_S", 0)

    async def no_wait(_seconds: float) -> None:
        await asyncio.sleep(0)

    # Повтори запиту до OSV/deps.dev — теж без справжніх пауз (кількість повторів не змінюємо).
    monkeypatch.setattr("sec_auditor.code.online._sleep", no_wait)


@pytest.fixture(autouse=True)
def _isolated_profile(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Жоден тест не пише в справжній профіль користувача (ключ відбитків, згоди, звіти)."""
    monkeypatch.setenv("SEC_AUDITOR_HOME", str(tmp_path_factory.mktemp("profile")))


@pytest.fixture
def settings(tmp_path: Any) -> Settings:
    # data_dir теж тимчасова: там згоди на OSV/deps.dev, офлайн-знімок. Ключ відбитків — окремо,
    # як і в справжньому встановленні (профіль користувача поза текою проєкту).
    return Settings(
        reports_dir=tmp_path / "reports",
        permits_dir=tmp_path / "permits",
        data_dir=tmp_path / "data",
        key_dir=tmp_path / "profile",
    )


class VirtualClock:
    """Годинник для довгих сканів у тестах: обмежувач швидкості «спить» миттєво, але час рахує.

    Ліміт 5 запитів/с — етична константа, у тестах її не послаблюємо. Натомість очікування
    не реальне: годинник обмежувача просто «перескакує» вперед на потрібний інтервал.
    """

    def __init__(self) -> None:
        self.skipped = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return time.monotonic() + self.skipped

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.skipped += max(seconds, 0.0)
        await asyncio.sleep(0)  # справжня передача керування іншим задачам


class _Proxy:
    def __init__(self, real: Any, **overrides: Any) -> None:
        self._real = real
        self.__dict__.update(overrides)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


@pytest.fixture
def virtual_time(monkeypatch: pytest.MonkeyPatch) -> VirtualClock:
    from sec_auditor.core import guard

    clock = VirtualClock()
    monkeypatch.setattr(guard, "time", _Proxy(time, monotonic=clock.monotonic))
    monkeypatch.setattr(guard, "asyncio", _Proxy(asyncio, sleep=clock.sleep))
    return clock


# --- сертифікати -----------------------------------------------------------------------

_CA_KEY = ec.generate_private_key(ec.SECP256R1())
_CA_NAME = x509.Name(
    [
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test CA"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Test CA R1"),
    ]
)


def make_cert(
    host: str = "example.com",
    *,
    names: list[str] | None = None,
    days_before: int = 10,
    days_after: int = 80,
    self_signed: bool = False,
    key: Any = None,
    hash_alg: Any = None,
) -> bytes:
    """DER-сертифікат. Типово: дійсний 90 днів (10 вже минуло), видавець — тестовий CA."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    sans = names if names is not None else [host, f"www.{host}"]
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject if self_signed else _CA_NAME)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=days_before))
        .not_valid_after(now + dt.timedelta(days=days_after))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in sans]), critical=False)
    )
    cert = builder.sign(key if self_signed else _CA_KEY, hash_alg or hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def weak_rsa_key() -> Any:
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)  # noqa: S505 — навмисно слабкий ключ для тесту


# --- TLS ---------------------------------------------------------------------------------


@dataclass
class FakeTls:
    cert: bytes = field(default_factory=make_cert)
    version: str = "TLSv1.3"
    trusted: bool = True
    verify_code: int | None = None
    verify_error: str | None = None
    legacy: frozenset[str] = frozenset()  # напр. {"TLSv1", "TLSv1.1"} — сервер їх приймає
    weak_ciphers: frozenset[str] = frozenset()  # напр. {"no_fs", "cbc"} — сервер їх приймає
    calls: list[tuple[str, int, str, str | None]] = field(default_factory=list)

    def __call__(
        self,
        host: str,
        port: int,
        trust: TrustStore,
        protocol: str | None,
        timeout: float,
        cipher_group: str | None = None,
    ) -> TlsResult:
        self.calls.append((host, port, trust.value, protocol or cipher_group))
        if cipher_group is not None:
            if cipher_group in self.weak_ciphers:
                name = "AES128-SHA" if cipher_group == "no_fs" else "ECDHE-RSA-AES128-SHA"
                return TlsResult(ok=True, version="TLSv1.2", cipher=name)
            return TlsResult(ok=False, error="no shared cipher", error_kind="refused_protocol")
        if protocol is not None:
            if protocol in self.legacy:
                return TlsResult(ok=True, version=protocol, cipher="ECDHE-RSA-AES128-SHA")
            return TlsResult(ok=False, error="handshake failure", error_kind="refused_protocol")
        if trust is TrustStore.NONE or self.trusted:
            return TlsResult(
                ok=True, version=self.version, cipher="TLS_AES_128_GCM_SHA256", cert_der=self.cert
            )
        return TlsResult(
            ok=False,
            verify_code=self.verify_code,
            verify_error=self.verify_error,
            error="certificate verify failed",
            error_kind="verify",
        )


# --- DNS --------------------------------------------------------------------------------


class FakeResolver:
    """{(ім'я, тип): [записи] | "timeout" | "nodata"}; чого немає — NXDOMAIN."""

    def __init__(self, records: dict[tuple[str, str], list[str] | str] | None = None) -> None:
        self.records = {(n.lower(), t.upper()): v for (n, t), v in (records or {}).items()}
        self.queries: list[tuple[str, str]] = []

    async def resolve(self, name: str, rdtype: str) -> tuple[Any, list[str], str | None]:
        self.queries.append((name, rdtype))
        value = self.records.get((name.lower(), rdtype.upper()))
        if value is None:
            return "nxdomain", [], None
        if isinstance(value, str):
            return value, [], f"симульовано: {value}"
        return "ok", list(value), None


# --- HTTP ------------------------------------------------------------------------------

Route = tuple[int, dict[str, str], str] | Callable[[httpx.Request], httpx.Response]


class Site:
    """Фейковий сайт: маршрути за повним URL. Невідомий URL — «з'єднання відхилено»."""

    def __init__(self, routes: dict[str, Route]) -> None:
        self.routes = routes
        self.requests: list[httpx.Request] = []
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        route = self.routes.get(str(request.url))
        if route is None:
            raise httpx.ConnectError("connection refused", request=request)
        if callable(route):
            return route(request)
        status, headers, body = route
        return httpx.Response(status, headers=headers, text=body)

    @property
    def urls(self) -> list[str]:
        return [str(r.url) for r in self.requests]


GOOD_HEADERS = {
    "content-type": "text/html; charset=utf-8",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=()",
    "x-frame-options": "DENY",
}


def good_site(host: str = "example.com") -> Site:
    return Site(
        {
            f"https://{host}/": (200, GOOD_HEADERS, "<html><body>ok</body></html>"),
            f"http://{host}/": (301, {"location": f"https://{host}/"}, ""),
        }
    )


def good_dns(domain: str = "example.com") -> FakeResolver:
    return FakeResolver(
        {
            (domain, "TXT"): ["v=spf1 mx -all"],
            (f"_dmarc.{domain}", "TXT"): [f"v=DMARC1; p=reject; rua=mailto:dmarc@{domain}"],
        }
    )


# --- запуск скану ------------------------------------------------------------------------


@dataclass
class ScanHarness:
    settings: Settings
    site: Site
    dns: FakeResolver
    tls: FakeTls
    events: EventLog = field(default_factory=EventLog)

    def scanner(self, settings: Settings | None = None, events: EventLog | None = None) -> Scanner:
        return Scanner(
            settings or self.settings,
            events=events or self.events,
            transport=self.site.transport,
            resolver=self.dns,
            confirm_resolver=self.dns,
            handshaker=self.tls,
        )

    def plan(self, *targets: str, **request: Any) -> ScanPlan:
        return Planner(self.settings).build(
            ScanRequest(targets=list(targets or ["example.com"]), **request)
        )

    async def run(self, *targets: str, stop: StopToken | None = None, **request: Any) -> ScanReport:
        return await self.scanner().run(self.plan(*targets, **request), stop)


@pytest.fixture
def harness(settings: Settings) -> ScanHarness:
    return ScanHarness(settings=settings, site=good_site(), dns=good_dns(), tls=FakeTls())


def codes(report: ScanReport) -> set[str]:
    return {f.code for f in report.all_findings()}
