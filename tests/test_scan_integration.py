"""Повний скан на фейковій мережі: від плану до звітів."""

from __future__ import annotations

import json

import pytest

from sec_auditor.checks.base import load_checks
from sec_auditor.checks.web.cookies import CookiesCheck
from sec_auditor.core.auditlog import AuditLog
from sec_auditor.core.guard import StopToken
from sec_auditor.models import CheckStatus, Mode, ScanReport, Severity
from sec_auditor.targets import TargetKind
from tests.conftest import FakeResolver, FakeTls, ScanHarness, Site, codes, make_cert

# Активні перевірки на «стандартній» інтенсивності й без дозволу не запускаються.
# (Лише ті, що стосуються вебсайтів: SMTP і AXFR — для цілі «пошта і домен».)
ACTIVE = {
    cid
    for cid, cls in load_checks().items()
    if cls.mode is Mode.SAFE_ACTIVE and TargetKind.WEB in cls.target_kinds
}


async def test_well_configured_site_gets_a(harness: ScanHarness) -> None:
    report = await harness.run("example.com")
    problems = [f for f in report.all_findings() if f.severity is not Severity.INFO]
    assert problems == [], [f.code for f in problems]
    assert report.overall.grade == "A"
    assert report.overall.score == 100
    assert not report.overall.incomplete
    # Активні перевірки на «стандартній» інтенсивності не запускаються — і це видно у звіті.
    statuses = {c.check_id: c.status for c in report.checks}
    assert {"web.reflection", "web.cors", "web.exposure", "web.sqli"} <= ACTIVE
    assert all(statuses.pop(cid) is CheckStatus.SKIPPED for cid in ACTIVE)
    assert all(status is CheckStatus.PASSED for status in statuses.values()), statuses
    good = [g for c in report.checks for g in c.good]
    assert any("HSTS" in g for g in good)


async def test_misconfigured_site_findings(harness: ScanHarness) -> None:
    harness.site = Site(
        {
            "https://bad.test/": (
                200,
                {
                    "content-type": "text/html",
                    "set-cookie": "sessionid=abc123; Path=/",
                    "x-powered-by": "PHP/7.4.3",
                },
                "<html></html>",
            ),
            "http://bad.test/": (200, {"content-type": "text/html"}, "<html></html>"),
        }
    )
    harness.dns = FakeResolver({})
    harness.tls = FakeTls(
        cert=make_cert("bad.test", days_before=100, days_after=-3),
        trusted=False,
        verify_code=10,
        verify_error="certificate has expired",
        legacy=frozenset({"TLSv1", "TLSv1.1"}),
        version="TLSv1.2",
    )
    report = await harness.run("bad.test")
    found = codes(report)
    expected = {
        "TLS-CERT-EXPIRED",
        "TLS-LEGACY-PROTOCOL",
        "TLS-NO-TLS13",
        "WEB-HTTP-NO-REDIRECT",
        "WEB-HDR-HSTS-MISSING",
        "WEB-COOKIE-NO-SECURE-SESSION",
        "MAIL-SPF-MISSING",
        "MAIL-DMARC-MISSING",
    }
    assert expected <= found, expected - found
    assert report.overall.grade == "F"
    expired = next(f for f in report.all_findings() if f.code == "TLS-CERT-EXPIRED")
    # Сертифікат + незалежна відмова перевірки OpenSSL (код 10) = «Підтверджено».
    assert expired.evidence_level.value == "confirmed"


async def test_reports_and_audit_log(harness: ScanHarness) -> None:
    report = await harness.run("example.com")
    folder = harness.settings.reports_dir / report.scan_id
    data = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    assert ScanReport.model_validate(data).scan_id == report.scan_id
    html = (folder / "report.html").read_text(encoding="utf-8")
    assert 'http-equiv="Content-Security-Policy"' in html
    log = folder / "audit-log.jsonl"
    assert AuditLog.verify(log)
    assert report.audit_log_sha256 is not None and len(report.audit_log_sha256) == 64
    entries = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    http_entries = [e for e in entries if e["kind"] == "http"]
    assert http_entries and all(e["method"] in {"GET", "HEAD", "OPTIONS"} for e in http_entries)
    assert all("why" in e for e in http_entries)


async def test_all_requests_stay_in_scope(harness: ScanHarness) -> None:
    harness.site.routes["http://example.com/"] = (
        301,
        {"location": "https://evil.example.net/login"},
        "",
    )
    report = await harness.run("example.com")
    assert all(
        u.startswith(
            (
                "https://example.com",
                "http://example.com",
                "https://www.example.com",
                "http://www.example.com",
            )
        )
        for u in harness.site.urls
    )
    assert "WEB-REDIRECT-OUT-OF-SCOPE" in codes(report)
    assert {h for h, *_ in harness.tls.calls} == {"example.com"}
    assert all(name.endswith("example.com") for name, _ in harness.dns.queries)


async def test_one_failing_check_does_not_stop_scan(
    harness: ScanHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def boom(self: CookiesCheck, ctx: object) -> None:
        raise RuntimeError("штучний збій")

    monkeypatch.setattr(CookiesCheck, "run", boom)
    report = await harness.run("example.com")
    statuses = {c.check_id: c.status for c in report.checks}
    assert statuses["web.cookies"] is CheckStatus.ERROR
    others = {cid: s for cid, s in statuses.items() if cid != "web.cookies" and cid not in ACTIVE}
    assert all(s is CheckStatus.PASSED for s in others.values())
    assert report.overall.incomplete
    assert report.overall.grade == "A"  # помилка перевірки не знижує бал, але позначена


async def test_budget_is_never_exceeded(harness: ScanHarness) -> None:
    plan = harness.plan("example.com")
    plan.budget = 3
    report = await harness.scanner().run(plan)
    assert report.requests_made <= 3
    assert len(harness.site.requests) + len(harness.dns.queries) + len(harness.tls.calls) <= 3
    assert report.overall.incomplete


async def test_stop_before_start_sends_nothing(harness: ScanHarness) -> None:
    stop = StopToken()
    stop.request_stop("тест")
    report = await harness.run("example.com", stop=stop)
    assert report.stopped_early
    assert report.requests_made == 0
    assert harness.site.requests == [] and harness.dns.queries == [] and harness.tls.calls == []
    assert all(c.status is CheckStatus.SKIPPED for c in report.checks)


async def test_stop_file_halts_scan(harness: ScanHarness) -> None:
    harness.settings.reports_dir.mkdir(parents=True)
    stop = StopToken(stop_file=harness.settings.stop_file)
    harness.settings.stop_file.write_text("stop", encoding="utf-8")
    report = await harness.run("example.com", stop=stop)
    assert report.stopped_early and report.requests_made == 0


async def test_target_content_is_escaped_in_html_report(harness: ScanHarness) -> None:
    payload = '<script>alert("x")</script>'
    harness.site.routes["https://example.com/"] = (
        200,
        {
            "content-type": "text/html",
            "x-powered-by": f"PHP/8.1 {payload}",
            "set-cookie": f"sid{payload}=1; Path=/",
        },
        "<html></html>",
    )
    report = await harness.run("example.com")
    html = (harness.settings.reports_dir / report.scan_id / "report.html").read_text(
        encoding="utf-8"
    )
    assert 'alert("x")</script>' not in html
    assert "&lt;script&gt;" in html


async def test_cookie_values_never_stored(harness: ScanHarness) -> None:
    secret = "s3cr3t-session-value-123456"
    route = harness.site.routes["https://example.com/"]
    assert isinstance(route, tuple)
    harness.site.routes["https://example.com/"] = (
        200,
        {**route[1], "set-cookie": f"sessionid={secret}; Path=/"},
        "<html></html>",
    )
    report = await harness.run("example.com")
    folder = harness.settings.reports_dir / report.scan_id
    for name in ("report.json", "report.html", "audit-log.jsonl"):
        assert secret not in (folder / name).read_text(encoding="utf-8")
    assert "WEB-COOKIE-NO-SECURE-SESSION" in codes(report)


async def test_mail_only_scan_does_not_touch_website(harness: ScanHarness) -> None:
    from sec_auditor.targets import TargetKind

    report = await harness.run("example.com", kind=TargetKind.MAIL_DOMAIN)
    assert harness.site.requests == [] and harness.tls.calls == []
    checks = {c.check_id for c in report.checks}
    assert {"mail.spf", "mail.dmarc", "mail.dkim", "mail.mx", "dns.dnssec"} <= checks
    # Лише пошта й DNS: жодної веб-перевірки.
    assert all(c.category.value == "mail" for c in report.checks)
    assert not any(cid.startswith("web.") for cid in checks)


async def test_https_retry_avoids_false_positive(harness: ScanHarness) -> None:
    calls = {"n": 0}
    good = harness.site.routes["https://example.com/"]

    def flaky(request):  # type: ignore[no-untyped-def]
        import httpx

        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ConnectError("тимчасовий збій", request=request)
        status, headers, body = good
        return httpx.Response(status, headers=headers, text=body)

    harness.site.routes["https://example.com/"] = flaky
    report = await harness.run("example.com")
    assert "WEB-HTTPS-UNAVAILABLE" not in codes(report)


async def test_https_timeouts_only_are_a_limit_not_a_finding(
    harness: ScanHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Регресія з реального прогону (globo.com): HTTPS двічі не встиг відповісти — це «не
    # перевірено», а не «Сайт не працює через HTTPS». Відмова з'єднання — як і раніше знахідка.
    import httpx

    from sec_auditor.checks.web import https as https_check

    monkeypatch.setattr(https_check, "RETRY_DELAY_S", 0)

    def slow(request):  # type: ignore[no-untyped-def]
        raise httpx.ReadTimeout("повільно", request=request)

    harness.site.routes["https://example.com/"] = slow
    report = await harness.run("example.com")
    assert "WEB-HTTPS-UNAVAILABLE" not in codes(report)
    limits = " ".join(x for c in report.checks for x in c.limits)
    assert "наявність HTTPS не перевірено" in limits
