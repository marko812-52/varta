"""Етичні правила (розділ 1 ТЗ) закладені в код. Ці тести перевіряють, що їх не обійти."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest
from pydantic import ValidationError

from sec_auditor.checks.base import Check, register
from sec_auditor.config import Settings
from sec_auditor.core.auditlog import AuditLog
from sec_auditor.core.errors import (
    BudgetExceeded,
    CircuitOpen,
    ForbiddenAction,
    OutOfScope,
    PermissionRequired,
    StopRequested,
    TimeWindowClosed,
)
from sec_auditor.core.guard import CircuitBreaker, HostRateLimiter, RequestBudget, StopToken
from sec_auditor.core.permissions import PassiveOnlyPolicy
from sec_auditor.core.scope import Scope
from sec_auditor.engine.planner import Planner, ScanRequest
from sec_auditor.knowledge.catalog import builtin_catalog
from sec_auditor.models import (
    Category,
    Confidence,
    Evidence,
    EvidenceLevel,
    Intensity,
    Mode,
    Severity,
)
from sec_auditor.net.base import NetworkGuard, RequestReason
from sec_auditor.net.dns import GuardedDns
from sec_auditor.net.http import GuardedHttpClient
from sec_auditor.net.tls import GuardedTls
from sec_auditor.targets import TargetKind, parse_web_target
from tests.conftest import FakeResolver, FakeTls, Site

PASSIVE = RequestReason("test", "тест")
ACTIVE = RequestReason("test", "активна спроба", mode=Mode.SAFE_ACTIVE)


def make_guard(tmp_path: Path, *, budget: int = 100, stop: StopToken | None = None) -> NetworkGuard:
    return NetworkGuard(
        stop=stop or StopToken(),
        budget=RequestBudget(budget),
        breaker=CircuitBreaker(),
        limiter=HostRateLimiter(5, 4),
        audit=AuditLog(tmp_path / "audit.jsonl"),
        permissions=PassiveOnlyPolicy(),
    )


def make_client(
    tmp_path: Path, site: Site, **guard_kwargs: object
) -> tuple[GuardedHttpClient, NetworkGuard]:
    guard = make_guard(tmp_path, **guard_kwargs)  # type: ignore[arg-type]
    scope = Scope.for_target(parse_web_target("example.com"))
    client = GuardedHttpClient(
        scope,
        guard,
        user_agent="test",
        connect_timeout=1,
        read_timeout=1,
        max_body=10_000,
        transport=site.transport,
    )
    return client, guard


def audit_kinds(path: Path) -> list[str]:
    import json

    return [json.loads(line)["kind"] for line in path.read_text(encoding="utf-8").splitlines()]


# --- HTTP ---------------------------------------------------------------------------


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "CONNECT", "TRACE", "post"])
async def test_state_changing_methods_are_forbidden(tmp_path: Path, method: str) -> None:
    site = Site({"https://example.com/": (200, {}, "ok")})
    client, _ = make_client(tmp_path, site)
    with pytest.raises(ForbiddenAction):
        await client.fetch("https://example.com/", PASSIVE, method=method)
    assert site.requests == []  # нічого не надіслано
    await client.aclose()


@pytest.mark.parametrize(
    "url",
    [
        "https://other.com/",
        "https://example.com.evil.net/",
        "https://sub.example.com/",  # піддомени не входять у scope автоматично
        "ftp://example.com/",
        "https://user:pass@example.com/",
        "file:///etc/passwd",
    ],
)
async def test_out_of_scope_urls_are_refused(tmp_path: Path, url: str) -> None:
    site = Site({})
    client, guard = make_client(tmp_path, site)
    with pytest.raises(OutOfScope):
        await client.fetch(url, PASSIVE)
    assert site.requests == []
    guard.audit.close()
    assert "refused" in audit_kinds(tmp_path / "audit.jsonl")
    await client.aclose()


async def test_redirect_out_of_scope_is_not_followed(tmp_path: Path) -> None:
    site = Site({"https://example.com/": (302, {"location": "https://attacker.net/"}, "")})
    client, _ = make_client(tmp_path, site)
    exchange = await client.fetch("https://example.com/", PASSIVE)
    assert exchange.blocked_redirect == "https://attacker.net/"
    assert site.urls == ["https://example.com/"]
    await client.aclose()


async def test_safe_active_without_permission_is_refused(tmp_path: Path) -> None:
    site = Site({"https://example.com/": (200, {}, "ok")})
    client, guard = make_client(tmp_path, site)
    with pytest.raises(PermissionRequired):
        await client.fetch("https://example.com/", ACTIVE)
    assert site.requests == []
    guard.audit.close()
    assert "refused" in audit_kinds(tmp_path / "audit.jsonl")
    await client.aclose()


async def test_budget_exhaustion_stops_requests(tmp_path: Path) -> None:
    site = Site({"https://example.com/": (200, {}, "ok")})
    client, _ = make_client(tmp_path, site, budget=2)
    await client.fetch("https://example.com/", PASSIVE)
    await client.fetch("https://example.com/", PASSIVE)
    with pytest.raises(BudgetExceeded):
        await client.fetch("https://example.com/", PASSIVE)
    assert len(site.requests) == 2
    await client.aclose()


async def test_stop_token_blocks_requests(tmp_path: Path) -> None:
    site = Site({"https://example.com/": (200, {}, "ok")})
    stop = StopToken()
    client, _ = make_client(tmp_path, site, stop=stop)
    stop.request_stop("кнопка «Зупинити»")
    with pytest.raises(StopRequested):
        await client.fetch("https://example.com/", PASSIVE)
    assert site.requests == []
    await client.aclose()


async def test_honest_user_agent_is_sent(tmp_path: Path) -> None:
    site = Site({"https://example.com/": (200, {}, "ok")})
    client, _ = make_client(tmp_path, site)
    await client.fetch("https://example.com/", PASSIVE)
    assert site.requests[0].headers["user-agent"] == "test"
    await client.aclose()
    assert "sec-auditor" in Settings().user_agent


async def test_429_pauses_host(tmp_path: Path) -> None:
    site = Site({"https://example.com/": (429, {"retry-after": "1"}, "slow down")})
    client, _ = make_client(tmp_path, site)
    await client.fetch("https://example.com/", PASSIVE)
    started = time.monotonic()
    await client.fetch("https://example.com/", PASSIVE)
    assert time.monotonic() - started >= 0.9  # друга спроба чекала паузу
    await client.aclose()


# --- DNS і TLS -------------------------------------------------------------------------


async def test_dns_is_limited_to_target_zone(tmp_path: Path) -> None:
    guard = make_guard(tmp_path)
    resolver = FakeResolver({("other.com", "TXT"): ["v=spf1 -all"]})
    dns = GuardedDns(Scope.for_target(parse_web_target("example.com")), guard, resolver, None)
    with pytest.raises(OutOfScope):
        await dns.query("other.com", "A", PASSIVE)
    # Публічні метадані (TXT для ланцюжка SPF include) — дозволені й записуються в лог.
    answer = await dns.query("other.com", "TXT", PASSIVE, public_metadata=True)
    assert answer.ok
    with pytest.raises(OutOfScope):
        await dns.query("other.com", "A", PASSIVE, public_metadata=True)
    assert resolver.queries == [("other.com", "TXT")]


async def test_tls_is_limited_to_scope(tmp_path: Path) -> None:
    guard = make_guard(tmp_path)
    fake = FakeTls()
    tls = GuardedTls(
        Scope.for_target(parse_web_target("example.com")), guard, timeout=1, handshaker=fake
    )
    with pytest.raises(OutOfScope):
        await tls.handshake("evil.net", 443, PASSIVE)
    assert fake.calls == []


# --- запобіжники -----------------------------------------------------------------------


def test_stale_stop_file_is_ignored_and_fresh_one_stops(tmp_path: Path) -> None:
    stop_file = tmp_path / "STOP"
    stop_file.write_text("old", encoding="utf-8")
    old = time.time() - 100
    os.utime(stop_file, (old, old))
    token = StopToken(stop_file=stop_file)
    token.check()  # старий файл від минулого скану не зупиняє новий
    os.utime(stop_file, None)
    with pytest.raises(StopRequested):
        token.check()


def test_audit_stop_reaches_scans_with_another_reports_dir(tmp_path: Path) -> None:
    # Регресія ручної перевірки: скан із `-o іншатека` не бачив reports/STOP і працював далі,
    # хоча `audit stop` обіцяє «зупинити всі запущені скани». Тепер є спільний файл у профілі.
    from typer.testing import CliRunner

    from sec_auditor.cli import app
    from sec_auditor.config import Settings

    scan_settings = Settings(reports_dir=tmp_path / "custom-out")
    token = StopToken(
        stop_file=scan_settings.stop_file, global_stop_file=scan_settings.global_stop_file
    )
    token.check()
    time.sleep(0.02)  # mtime має бути новішим за момент старту
    result = CliRunner().invoke(app, ["stop", "--reports", str(tmp_path / "reports")])
    assert result.exit_code == 0, result.output
    assert not scan_settings.stop_file.exists()  # у теку цього скану нічого не писали…
    with pytest.raises(StopRequested):  # …а скан однаково зупиняється
        token.check()


def test_deadline_closes_time_window() -> None:
    token = StopToken(deadline=time.monotonic() - 1)
    with pytest.raises(TimeWindowClosed):
        token.check()


def test_circuit_breaker_trips_on_failures() -> None:
    breaker = CircuitBreaker()
    for _ in range(5):
        breaker.record("example.com", ok=False, latency_s=0.1)
    with pytest.raises(CircuitOpen):
        breaker.check("example.com")
    breaker.check("other.com")  # інші хости не зачеплені


def test_circuit_breaker_trips_when_target_slows_down() -> None:
    breaker = CircuitBreaker()
    for _ in range(5):
        breaker.record("example.com", ok=True, latency_s=0.2)
    for _ in range(3):
        breaker.record("example.com", ok=True, latency_s=5.0)
    with pytest.raises(CircuitOpen):
        breaker.check("example.com")


def test_hard_limits_cannot_be_raised() -> None:
    with pytest.raises(ValidationError):
        Settings(rate=6)
    with pytest.raises(ValidationError):
        Settings(concurrency=5)


# --- дозволи й рівні доказу ---------------------------------------------------------------


def test_deep_scan_without_permission_stays_passive(settings: Settings) -> None:
    plan = Planner(settings).build(ScanRequest(targets=["example.com"], intensity=Intensity.MAX))
    assert plan.mode is Mode.PASSIVE
    assert all(c.mode is Mode.PASSIVE for t in plan.targets for c in t.checks)
    assert any("дозв" in note for note in plan.notes)


def test_passive_policy_always_denies() -> None:
    decision = PassiveOnlyPolicy().check_active("example.com")
    assert not decision.allowed and "Додати дозвіл" in decision.reason


def test_finding_without_evidence_is_impossible() -> None:
    with pytest.raises(ValueError, match="без доказу"):
        builtin_catalog().build("WEB-HDR-HSTS-MISSING", check_id="t", location="x", evidence=[])


def test_confirmed_requires_two_independent_sources() -> None:
    same = [Evidence(source="http#1", summary="a"), Evidence(source="http#1", summary="b")]
    with pytest.raises(ValueError, match="двох незалежних"):
        builtin_catalog().build(
            "WEB-HDR-HSTS-MISSING",
            check_id="t",
            location="x",
            evidence=same,
            level=EvidenceLevel.CONFIRMED,
        )


def test_proven_requires_poc() -> None:
    with pytest.raises(ValueError, match="PoC"):
        builtin_catalog().build(
            "WEB-HDR-HSTS-MISSING",
            check_id="t",
            location="x",
            evidence=[Evidence(source="a", summary="a"), Evidence(source="b", summary="b")],
            level=EvidenceLevel.PROVEN,
            confidence=Confidence.HIGH,
        )


async def test_passive_check_cannot_claim_proven(harness) -> None:  # type: ignore[no-untyped-def]
    from sec_auditor.checks.web.headers import SecurityHeadersCheck
    from sec_auditor.engine.context import CheckContext, ScanContext
    from sec_auditor.engine.events import EventLog

    guard = make_guard(harness.settings.reports_dir.parent)
    target = parse_web_target("example.com")
    scope = Scope.for_target(target)
    scan = ScanContext(
        target,
        scope,
        http=GuardedHttpClient(
            scope,
            guard,
            user_agent="t",
            connect_timeout=1,
            read_timeout=1,
            max_body=1,
            transport=harness.site.transport,
        ),
        dns=GuardedDns(scope, guard, harness.dns, None),
        tls=GuardedTls(scope, guard, timeout=1, handshaker=harness.tls),
        guard=guard,
        catalog=builtin_catalog(),
        intensity=Intensity.STANDARD,
        events=EventLog(),
    )
    ctx = CheckContext(scan, SecurityHeadersCheck())
    poc = [Evidence(source="a", summary="a", is_poc=True), Evidence(source="b", summary="b")]
    with pytest.raises(ForbiddenAction):
        ctx.add("WEB-HDR-HSTS-MISSING", location="x", evidence=poc, level=EvidenceLevel.PROVEN)


def test_active_check_must_describe_safe_proof() -> None:
    with pytest.raises(TypeError, match="safe_proof"):

        @register
        class Unsafe(Check):
            id = "test.unsafe"
            name = "Небезпечна"
            category = Category.WEB
            severity = Severity.HIGH
            mode = Mode.SAFE_ACTIVE
            target_kinds = frozenset({TargetKind.WEB})
            description = "x"
            why_safe = "x"
            codes = ("WEB-HDR-HSTS-MISSING",)

            async def run(self, ctx):  # type: ignore[no-untyped-def]
                return None


def test_audit_log_tampering_is_detected(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.record("http", method="GET", target="https://example.com/")
    log.record("http", method="GET", target="https://example.com/a")
    log.close()
    assert AuditLog.verify(path)
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[0] = lines[0].replace("https://example.com/", "https://other.com/")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert not AuditLog.verify(path)


# --- етап 5: перевірка коду ------------------------------------------------------------------------
# Три обіцянки з ETHICS.md, закріплені тестами: (1) мережа — лише OSV/deps.dev і лише зі згоди;
# (2) знайдені ключі ніколи не перевіряються на реальних сервісах; (3) значення секретів не
# зберігаються ніде.

CODE_SRC = Path(__file__).resolve().parents[1] / "src" / "sec_auditor"


def _code_scan(settings: Settings, root: Path, transport: object) -> object:
    import asyncio

    from sec_auditor.engine.runner import Scanner
    from sec_auditor.targets import TargetKind

    plan = Planner(settings).build(
        ScanRequest(targets=[str(root)], kind=TargetKind.CODE, vulns="online")
    )
    return asyncio.run(Scanner(settings, external_transport=transport).run(plan))  # type: ignore[arg-type]


def test_code_network_only_osv_and_depsdev_and_only_with_consent(
    settings: Settings, tmp_path: Path
) -> None:
    from lab.code_project import generate
    from sec_auditor.code.consent import ConsentStore
    from tests.osv_stub import ExternalStub

    root = tmp_path / "project"
    generate(root, with_git=False)
    stub = ExternalStub()
    _code_scan(settings, root, stub.transport)
    assert stub.requests == [], "без згоди — жодного запиту"
    store = ConsentStore(settings.data_dir)
    store.grant("osv", via="test")
    store.grant("depsdev", via="test")
    _code_scan(settings, root, stub.transport)
    assert stub.requests, "зі згодою запити мали піти"
    assert {r.url.host for r in stub.requests} <= {"api.osv.dev", "api.deps.dev"}
    # Мережеві клієнти в коді створюються лише у двох місцях: ExternalClient (OSV/deps.dev з
    # білим списком) і завантаження знімка OSV явною командою `update-db`.
    makers = sorted(
        p.relative_to(CODE_SRC).as_posix()
        for p in (CODE_SRC / "code").rglob("*.py")
        if "AsyncClient(" in p.read_text(encoding="utf-8")
    )
    assert makers == ["code/online.py", "code/osv_db.py"]


def test_found_keys_are_never_verified_on_real_services(settings: Settings, tmp_path: Path) -> None:
    """Жодної «перевірки ключа»: ні адрес сервісів у коді, ні запитів зі значенням ключа."""
    from lab.code_project import generate
    from sec_auditor.code.consent import ConsentStore
    from tests.osv_stub import ExternalStub

    # (hooks.slack.com тут немає: він є в самому шаблоні детектора вебхуків Slack.)
    services = ("api.github.com", "sts.amazonaws.com", "api.stripe.com", "slack.com/api",
                "gitlab.com/api", "googleapis.com/oauth", "api.telegram.org", "api.openai.com")  # fmt: skip
    for path in (CODE_SRC / "code").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert not any(s in text for s in services), (
            f"{path.name}: адреса сервісу для перевірки ключа"
        )
    root = tmp_path / "project"
    values = generate(root, with_git=False)
    store = ConsentStore(settings.data_dir)
    store.grant("osv", via="test")
    store.grant("depsdev", via="test")
    stub = ExternalStub()
    _code_scan(settings, root, stub.transport)
    sent = "".join(str(r.url) + r.content.decode("utf-8", "replace") for r in stub.requests)
    for value in (values.github_ok, values.aws_secret, values.stripe_test, values.slack_webhook):
        assert value not in sent


def test_secret_values_are_never_stored(settings: Settings, tmp_path: Path) -> None:
    import dataclasses

    from lab.code_project import generate
    from sec_auditor.code.secrets import Hit

    assert not {"value", "secret", "raw", "match", "text"} & {
        f.name for f in dataclasses.fields(Hit)
    }
    root = tmp_path / "project"
    values = generate(root, with_git=False)
    report = _code_scan(settings, root, None)
    dumped = report.model_dump_json()  # type: ignore[attr-defined]
    stored = dumped + "".join(
        p.read_text(encoding="utf-8", errors="replace")
        for p in settings.data_dir.rglob("*")
        if p.is_file()
    )
    for value in (
        values.github_ok,
        values.aws_secret,
        values.stripe_test,
        values.db_password,
        values.env_secret,
    ):
        assert value not in stored
    assert "SEC-GITHUB-TOKEN" in dumped, "контроль: секрети справді знайдено"
