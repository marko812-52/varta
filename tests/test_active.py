"""Безпечний активний режим (етап 1): дозвіл перевіряється на КОЖНОМУ запиті.

Головне, що доводять ці тести (розділ 2 ТЗ): активна перевірка публічної цілі без дозволу
або поза його межами неможлива — запит не виходить з програми, а в журналі лишається відмова.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest

from lab.app import create_app
from sec_auditor.checks.web.reflection import (
    ReflectedXssCheck,
    collect_candidates,
    looks_destructive,
    reflection_context,
)
from sec_auditor.config import Settings
from sec_auditor.core.auditlog import AuditLog
from sec_auditor.core.errors import ForbiddenAction, PermissionRequired
from sec_auditor.core.guard import CircuitBreaker, HostRateLimiter, RequestBudget, StopToken
from sec_auditor.core.scope import Scope
from sec_auditor.engine.planner import PlanError, Planner, ScanRequest
from sec_auditor.engine.runner import Scanner
from sec_auditor.models import CheckStatus, EvidenceLevel, Intensity, Mode, ScanReport
from sec_auditor.net.base import NetworkGuard, RequestReason
from sec_auditor.net.http import GuardedHttpClient
from sec_auditor.permits.model import Grantor, PermitDraft
from sec_auditor.permits.policy import StandardPolicy
from sec_auditor.permits.store import PermitStore
from sec_auditor.report.html import render_html
from sec_auditor.targets import parse_web_target
from tests.conftest import (
    GOOD_HEADERS,
    FakeResolver,
    FakeTls,
    ScanHarness,
    Site,
    VirtualClock,
)

ACTIVE = RequestReason("test", "активна спроба", mode=Mode.SAFE_ACTIVE)
REPLY = "From: owner@example.com\n\nДозволяю перевірку example.com".encode()


def write_permit(root: Path, **overrides: Any) -> str:
    data: dict[str, Any] = {
        "requested_by": "Аудитор",
        "grantor": Grantor(name="Власник Сайту", email="owner@example.com"),
        "targets": ["example.com"],
        "valid_from": date.today(),
        "emergency_contact": "+380 00",
        "user_attested": True,
    }
    data.update(overrides)
    return PermitStore(root).add(PermitDraft(**data), REPLY, "reply.txt").id


def audit_records(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def guarded_client(
    tmp_path: Path, site: Site, *, intensity: Intensity = Intensity.DEEP
) -> tuple[GuardedHttpClient, NetworkGuard]:
    guard = NetworkGuard(
        stop=StopToken(),
        budget=RequestBudget(100),
        breaker=CircuitBreaker(),
        limiter=HostRateLimiter(50, 4),
        audit=AuditLog(tmp_path / "audit.jsonl"),
        permissions=StandardPolicy(PermitStore(tmp_path / "permits")),
        intensity=intensity,
    )
    scope = Scope.for_target(parse_web_target("example.com"))
    client = GuardedHttpClient(
        scope,
        guard,
        user_agent="t",
        connect_timeout=1,
        read_timeout=1,
        max_body=10_000,
        transport=site.transport,
    )
    return client, guard


# --- рівень HTTP-клієнта: відмова до відправки -----------------------------------------------


async def test_active_request_to_public_host_without_permit_never_leaves(tmp_path: Path) -> None:
    site = Site({"https://example.com/": (200, {}, "ok")})
    client, guard = guarded_client(tmp_path, site)
    with pytest.raises(PermissionRequired, match="Додати дозвіл"):
        await client.fetch("https://example.com/?q=sa0", ACTIVE)
    assert site.requests == []
    guard.audit.close()
    refused = [r for r in audit_records(tmp_path / "audit.jsonl") if r["kind"] == "refused"]
    assert refused and refused[0]["mode"] == "safe_active"
    await client.aclose()


async def test_revocation_stops_the_very_next_active_request(tmp_path: Path) -> None:
    permit_id = write_permit(tmp_path / "permits")
    site = Site(
        {"https://example.com/a": (200, {}, "ok"), "https://example.com/b": (200, {}, "ok")}
    )
    client, guard = guarded_client(tmp_path, site)
    await client.fetch("https://example.com/a", ACTIVE)  # дозвіл діє
    PermitStore(tmp_path / "permits").revoke(permit_id, "стоп від власника")
    with pytest.raises(PermissionRequired, match="відкликано"):
        await client.fetch("https://example.com/b", ACTIVE)
    assert site.urls == ["https://example.com/a"]
    guard.audit.close()
    http = [r for r in audit_records(tmp_path / "audit.jsonl") if r["kind"] == "http"]
    assert http[0]["permit"] == permit_id  # кожен активний запит прив'язаний до дозволу
    await client.aclose()


async def test_permit_limits_are_enforced_per_request(tmp_path: Path) -> None:
    write_permit(tmp_path / "permits", exclusions=["/admin"])
    site = Site({"https://example.com/admin/x": (200, {}, "ok")})
    client, _ = guarded_client(tmp_path, site)
    with pytest.raises(PermissionRequired, match="/admin"):
        await client.fetch("https://example.com/admin/x?q=1", ACTIVE)
    # Інтенсивність вища за дозволену — теж відмова, навіть для дозволеного шляху.
    client_max, _ = guarded_client(tmp_path, site, intensity=Intensity.MAX)
    with pytest.raises(PermissionRequired, match="«глибоко»"):
        await client_max.fetch("https://example.com/", ACTIVE)
    assert site.requests == []
    await client.aclose()
    await client_max.aclose()


# --- планувальник ----------------------------------------------------------------------------


def test_plan_without_permit_is_passive_and_skips_active_checks(settings: Settings) -> None:
    plan = Planner(settings).build(ScanRequest(targets=["example.com"], intensity=Intensity.DEEP))
    assert plan.mode is Mode.PASSIVE
    skipped = {c.id: why for c, why in plan.targets[0].skipped}
    assert "дозвіл" in skipped["web.reflection"]
    assert plan.authorizations == []


def test_plan_with_permit_is_safe_active_and_says_why(settings: Settings) -> None:
    write_permit(settings.permits_dir)
    plan = Planner(settings).build(ScanRequest(targets=["example.com"], intensity=Intensity.DEEP))
    assert plan.mode is Mode.SAFE_ACTIVE
    assert ReflectedXssCheck in plan.targets[0].checks
    text = plan.describe()
    assert "Підстава для активних перевірок" in text and "Власник Сайту" in text
    assert plan.authorizations[0]["evidence_sha256"]
    # Інша ціль дозвіл не успадковує.
    other = Planner(settings).build(ScanRequest(targets=["example.org"], intensity=Intensity.DEEP))
    assert other.mode is Mode.PASSIVE


def test_plan_beyond_permitted_intensity_falls_back_to_passive(settings: Settings) -> None:
    write_permit(settings.permits_dir)  # типово — до «глибоко»
    plan = Planner(settings).build(ScanRequest(targets=["example.com"], intensity=Intensity.MAX))
    assert plan.mode is Mode.PASSIVE
    assert any("«глибоко»" in note for note in plan.notes)


def test_passive_only_wins_over_permit(settings: Settings) -> None:
    write_permit(settings.permits_dir)
    plan = Planner(settings).build(
        ScanRequest(targets=["example.com"], intensity=Intensity.DEEP, passive_only=True)
    )
    assert plan.mode is Mode.PASSIVE


def test_passive_only_skip_reason_names_the_choice_not_intensity(settings: Settings) -> None:
    # Регресія smoke-тесту: у пасивному скані звіт радив «потрібна інтенсивність «глибоко»», хоча
    # «глибоко» нічого б не змінило — активні перевірки вимкнув сам користувач (--passive).
    plan = Planner(settings).build(
        ScanRequest(targets=["example.com"], intensity=Intensity.STANDARD, passive_only=True)
    )
    reasons = {
        cls.mode: reason for cls, reason in plan.targets[0].skipped if cls.mode is Mode.SAFE_ACTIVE
    }
    assert reasons == {Mode.SAFE_ACTIVE: "обрано лише пасивні перевірки"}


def test_owner_exclusions_apply_even_in_passive_mode(settings: Settings) -> None:
    write_permit(
        settings.permits_dir,
        targets=["example.com", "shop.example.com"],
        exclusions=["/admin", "shop.example.com"],
    )
    plan = Planner(settings).build(ScanRequest(targets=["example.com"]))
    assert plan.mode is Mode.PASSIVE
    assert not plan.targets[0].scope.allows_url("https://example.com/admin/login")
    line = next(x for x in plan.describe().splitlines() if "Не чіпаю" in x)
    assert "/admin" in line and "shop.example.com" in line
    with pytest.raises(PlanError, match="виключив"):
        Planner(settings).build(ScanRequest(targets=["shop.example.com"]))


def test_private_network_waits_for_confirmation(settings: Settings) -> None:
    request = ScanRequest(targets=["http://192.168.1.20"], intensity=Intensity.DEEP)
    plan = Planner(settings).build(request)
    assert plan.mode is Mode.PASSIVE and plan.pending_private == ["192.168.1.20"]
    confirmed = Planner(settings).build(
        request.model_copy(update={"confirmed_private": ["192.168.1.20"]})
    )
    assert confirmed.mode is Mode.SAFE_ACTIVE
    assert any("аудит-лог" in note for note in confirmed.notes)


# --- безпечний доказ --------------------------------------------------------------------------


def test_markers_are_only_for_active_checks(harness: ScanHarness) -> None:
    from sec_auditor.checks.web.headers import SecurityHeadersCheck
    from sec_auditor.engine.context import CheckContext

    active = CheckContext(object(), ReflectedXssCheck())  # type: ignore[arg-type]
    first, second = active.marker(), active.marker()
    assert first != second and first.startswith("sa") and first.isalnum()
    passive = CheckContext(object(), SecurityHeadersCheck())  # type: ignore[arg-type]
    with pytest.raises(ForbiddenAction):
        passive.marker()


@pytest.mark.parametrize(
    ("url", "destructive"),
    [
        ("https://x.test/item?id=1&action=delete", True),
        ("https://x.test/logout?next=/", True),
        ("https://x.test/cart/remove?id=2", True),
        ("https://x.test/do?x=1", True),
        ("https://x.test/unsubscribe?u=1", True),
        ("https://x.test/docs?page=2", False),  # «do» лише як ціле слово
        ("https://x.test/settings?tab=1", False),
        ("https://x.test/search?q=test", False),
    ],
)
def test_destructive_links_are_recognised(url: str, destructive: bool) -> None:
    assert looks_destructive(url) is destructive


def test_only_safe_get_inputs_become_candidates() -> None:
    html = """
    <a href="/search?q=1">a</a> <a href="/search?q=2">dup</a>
    <a href="https://other.test/?q=1">third-party</a> <a href="/del?action=delete">x</a>
    <form action="/find"><input name="term"><select name="s"><option>1</option></select></form>
    <form action="/c" method="post"><input name="text"></form>
    <form action="/login"><input name="u"><input type="password" name="p"></form>
    <form action="/sub"><input type="hidden" name="csrf_token" value="z"><input name="e"></form>
    """
    candidates, skipped = collect_candidates(
        html, "https://x.test/", lambda url: "x.test" in url, limit=10
    )
    assert [(c.label, c.origin) for c in candidates] == [
        ("/search (параметр «q»)", "посилання"),
        ("/find (параметр «term»)", "GET-форма"),
    ]
    assert skipped == 3  # delete-посилання, форма з паролем, форма з CSRF-токеном; POST — мовчки
    assert collect_candidates(html, "https://x.test/", lambda url: True, limit=1)[0][0].name == "q"


@pytest.mark.parametrize(
    ("body", "context"),
    [
        ("<p>Ви шукали: <sa-1></p>", "html"),
        ("<title>Привіт <sa-1></title>", "title"),
        ("<textarea><sa-1></textarea>", "textarea"),
        ("<script>var q='<sa-1>'</script>", "script"),
        ("<!-- <sa-1> -->", "comment"),
        ('<input value="<sa-1>">', "attribute"),
        ("<title>x</title><p><sa-1>", "html"),
    ],
)
def test_reflection_context(body: str, context: str) -> None:
    assert reflection_context(body, body.index("<sa-1>")) == context


def _echo_site() -> Site:
    """Публічний сайт-мок: /search відбиває параметр без екранування, /safe — екранує."""
    import html as html_lib
    from urllib.parse import parse_qs, urlsplit

    def page(request: httpx.Request) -> httpx.Response:
        q = parse_qs(urlsplit(str(request.url)).query).get("q", [""])[0]
        shown = q if request.url.path == "/search" else html_lib.escape(q)
        return httpx.Response(200, headers=GOOD_HEADERS, text=f"<html><body>{shown}</body></html>")

    home = '<html><body><a href="/search?q=a">s</a><a href="/safe?q=b">s</a></body></html>'
    site = Site(
        {
            "https://example.com/": (200, GOOD_HEADERS, home),
            "http://example.com/": (301, {"location": "https://example.com/"}, ""),
        }
    )
    original = site._handle

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path in ("/search", "/safe"):
            site.requests.append(request)
            return page(request)
        return original(request)

    site.transport = httpx.MockTransport(handle)
    return site


async def test_public_scan_with_permit_proves_xss_and_reports_the_permit(
    harness: ScanHarness, virtual_time: VirtualClock
) -> None:
    write_permit(harness.settings.permits_dir)
    harness.site = _echo_site()
    report: ScanReport = await harness.run("example.com", intensity=Intensity.DEEP)
    result = next(r for r in report.checks if r.check_id == "web.reflection")
    assert result.status is CheckStatus.FAILED
    finding = result.findings[0]
    assert finding.code == "WEB-XSS-REFLECTED" and finding.evidence_level is EvidenceLevel.PROVEN
    assert "/search" in finding.location
    assert any("екрануються" in g for g in result.good)  # /safe — не знахідка
    # Звіт показує, хто дозволив і хеш доказу.
    entry = report.authorizations[0]
    assert entry["basis"] == "permit" and entry["granted_by"].startswith("Власник Сайту")
    html = render_html(report)
    assert "Письмовий дозвіл" in html and entry["evidence_sha256"] in html
    # Лише читаючі методи: GET, HEAD (відкриті файли) і OPTIONS (перелік методів).
    assert {r.method for r in harness.site.requests} <= {"GET", "HEAD", "OPTIONS"}


async def test_public_scan_without_permit_sends_no_markers(harness: ScanHarness) -> None:
    harness.site = _echo_site()
    report = await harness.run("example.com", intensity=Intensity.DEEP)
    assert report.mode is Mode.PASSIVE
    assert not any("sa" in str(r.url.query, "ascii") for r in harness.site.requests)
    assert report.authorizations == []


# --- навчальний стенд lab/ --------------------------------------------------------------------


class _HttpOnly(httpx.AsyncBaseTransport):
    """Стенд працює без TLS: https-запити «не з'єднуються», як у справжньому запуску."""

    def __init__(self, app: Any) -> None:
        self.inner = httpx.ASGITransport(app=app)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "https":
            raise httpx.ConnectError("no tls", request=request)
        return await self.inner.handle_async_request(request)


async def test_lab_scan_finds_what_it_should_and_touches_nothing_dangerous(
    settings: Settings, virtual_time: VirtualClock
) -> None:
    app = create_app()
    plan = Planner(settings).build(
        ScanRequest(targets=["http://127.0.0.1:8088"], intensity=Intensity.DEEP)
    )
    assert plan.mode is Mode.SAFE_ACTIVE  # цей комп'ютер — без окремого дозволу
    scanner = Scanner(
        settings, transport=_HttpOnly(app), resolver=FakeResolver({}), handshaker=FakeTls()
    )
    report = await scanner.run(plan)

    result = next(r for r in report.checks if r.check_id == "web.reflection")
    levels = {f.location.split(" ")[0]: f.evidence_level for f in result.findings}
    assert levels == {
        "/search": EvidenceLevel.PROVEN,  # звичайний HTML
        "/greet": EvidenceLevel.CONFIRMED,  # усередині <title>
        "/find": EvidenceLevel.CONFIRMED,  # усередині атрибута
    }
    # Пастки на хибні спрацювання: екранування, JSON, параметр, що не повертається.
    assert any("/safe-search" in g for g in result.good)
    assert not any(loc.startswith(("/api/echo", "/profile")) for loc in levels)
    # «Небезпечні» посилання й форми не відкривались жодного разу.
    assert dict(app.state.hits) == {}
    assert any("змінювати дані" in limit for limit in result.limits)

    assert report.report_dir is not None
    records = audit_records(Path(report.report_dir) / "audit-log.jsonl")
    http = [r for r in records if r["kind"] == "http"]
    assert http and {r["method"] for r in http} <= {"GET", "HEAD", "OPTIONS"}
    assert all(r["permit"] == "local" for r in http if r["mode"] == "safe_active")
    auth = [r for r in records if r["kind"] == "authorization"]
    assert auth and auth[0]["basis"] == "local"
    assert report.authorizations[0]["basis"] == "local"

    # Cookie без HttpOnly знайдено і по HTTP; відсутність Secure по HTTP знахідкою не є.
    cookie_codes = {
        f.code for r in report.checks if r.check_id == "web.cookies" for f in r.findings
    }
    assert "WEB-COOKIE-NO-HTTPONLY-SESSION" in cookie_codes
    assert not cookie_codes & {"WEB-COOKIE-NO-SECURE", "WEB-COOKIE-NO-SECURE-SESSION"}

    # Етап 2: решта веб-перевірок (ключ відповідей — lab/README.md).
    found = {f.code: f.evidence_level for f in report.all_findings()}
    assert found["WEB-SQLI-ERROR"] is EvidenceLevel.CONFIRMED  # «Доведено» для SQLi не буває
    assert found["WEB-OPEN-REDIRECT"] is EvidenceLevel.PROVEN
    assert found["WEB-CORS-ORIGIN-REFLECTED-CREDS"] is EvidenceLevel.PROVEN
    assert found["WEB-EXPOSED-VCS"] is EvidenceLevel.CONFIRMED
    assert {
        "WEB-EXPOSED-SECRET-FILE",
        "WEB-DIR-LISTING",
        "WEB-DEBUG-ERROR-PAGE",
        "WEB-TECH-VULNERABLE-LIB",
        "WEB-TECH-EOL",
        "WEB-METHODS-DANGEROUS",
        "WEB-CACHE-SESSION-PUBLIC",
        "WEB-JWT-ALG-NONE",
        "WEB-JWT-LONG-LIFETIME",
        "WEB-SRI-MISSING",
    } <= set(found)
    # Безпечні «двійники» вразливих сторінок знахідок не дають.
    locations = [f.location for f in report.all_findings()]
    assert not any(
        part in loc for loc in locations for part in ("/safe-product", "/safe-go", "/api/echo")
    )


async def test_lab_counts_forbidden_hits() -> None:
    """Перевіряємо сам лічильник: якби інструмент відкрив «видалити», тест вище це побачив би."""
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
        await client.get("/item", params={"id": 1, "action": "delete"})
        await client.get("/logout")
        hits = (await client.get("/__lab/hits")).json()
    assert hits == {
        "delete": 1,
        "logout": 1,
        "comment": 0,
        "login": 0,
        "subscribe": 0,
        "secret-read": 0,
        "smtp-forbidden": 0,
    }


def test_unconfirmed_private_target_gets_no_active_requests(tmp_path: Path) -> None:
    settings = Settings(reports_dir=tmp_path / "r", permits_dir=tmp_path / "p")
    plan = Planner(settings).build(
        ScanRequest(targets=["http://10.0.0.5"], intensity=Intensity.DEEP)
    )
    assert all(c.mode is Mode.PASSIVE for c in plan.targets[0].checks)
    assert ReflectedXssCheck not in plan.targets[0].checks


@pytest.mark.parametrize("bad", ["//evil.example", "https://evil.example", r"/\evil.example"])
async def test_lab_safe_go_trap_is_really_safe(bad: str) -> None:
    # Регресія з dogfooding: «безпечна» пастка пропускала «/\evil.example», а браузери читають
    # зворотну косу як «//evil.example». Пастка має бути справді безпечною.
    transport = httpx.ASGITransport(app=create_app())
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
        r = await client.get("/safe-go", params={"url": bad})
        ok = await client.get("/safe-go", params={"url": "/account"})
    assert r.headers["location"] == "/"
    assert ok.headers["location"] == "/account"
