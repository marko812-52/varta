"""Етап 2: решта веб-перевірок. Усе на моках — жодного запиту в мережу.

Окрім «чи знаходить», тут перевіряються етичні інваріанти розділу 1 ТЗ:
* заборонені заголовки (Cookie, Authorization) технічно не можуть піти з клієнта;
* вміст секретних файлів не завантажується — лише HEAD;
* за редиректом open redirect не переходимо;
* SQL-ін'єкція ніколи не отримує рівня «Доведено»;
* без дозволу жоден активний запит (OPTIONS, Origin, HEAD до .env) не відправляється.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from sec_auditor.checks.web.content import cache_directives, shared_cacheable
from sec_auditor.checks.web.exposure import ExposedFilesCheck, _service_folder
from sec_auditor.checks.web.fingerprint import (
    Tech,
    end_of_life,
    known_issues,
    parse_version,
    techs_from_page,
)
from sec_auditor.checks.web.page import parse_page
from sec_auditor.checks.web.redirect import is_redirect_param
from sec_auditor.checks.web.reflection import Candidate
from sec_auditor.checks.web.sqli import db_error
from sec_auditor.checks.web.tokens import decode_jwt
from sec_auditor.core.errors import ForbiddenAction
from sec_auditor.models import (
    CheckStatus,
    Confidence,
    EvidenceLevel,
    Finding,
    Intensity,
    Mode,
    ScanReport,
)
from sec_auditor.net.base import RequestReason
from sec_auditor.net.http import HttpResponseData
from tests.conftest import (
    GOOD_HEADERS,
    FakeResolver,
    FakeTls,
    ScanHarness,
    Site,
    VirtualClock,
    codes,
    good_dns,
)
from tests.test_active import audit_records, guarded_client, write_permit

PASSIVE = RequestReason("test", "пасивний запит")


def _jwt(header: dict[str, object], body: dict[str, object]) -> str:
    def part(data: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{part(header)}.{part(body)}."


def _response(url: str, body: str, headers: dict[str, str] | None = None) -> HttpResponseData:
    return HttpResponseData(
        request_id=1,
        method="GET",
        url=url,
        status=200,
        headers=httpx.Headers({"content-type": "text/html", **(headers or {})}),
        body=body.encode(),
        truncated=False,
        elapsed_ms=1,
        http_version="HTTP/1.1",
    )


def _findings(report: ScanReport, code: str) -> list[Finding]:
    return [f for f in report.all_findings() if f.code == code]


def _no_unfilled_placeholders(report: ScanReport) -> None:
    for f in report.all_findings():
        texts = [f.title, f.summary, f.simple, f.technical, f.impact, *f.remediation.values()]
        assert not any("{{" in t for t in texts), (f.code, [t for t in texts if "{{" in t])


# --- чисті функції ---------------------------------------------------------------------------


def test_parse_version_pads_so_comparisons_are_correct() -> None:
    assert parse_version("3.4") == (3, 4, 0)
    assert parse_version("3.4") == parse_version("3.4.0")
    assert parse_version("1.12.4") < parse_version("3.0.0")


@pytest.mark.parametrize(
    ("product", "version", "expected_cves"),
    [
        ("jQuery", "1.12.4", {"CVE-2015-9251", "CVE-2019-11358", "CVE-2020-11022"}),
        ("jQuery", "3.4.1", {"CVE-2020-11022"}),
        ("jQuery", "3.7.1", set()),
        ("Bootstrap", "3.3.7", {"CVE-2018-14040", "CVE-2019-8331"}),
        ("Bootstrap", "5.3.0", set()),
        ("Lodash", "4.17.20", {"CVE-2021-23337"}),
    ],
)
def test_known_issues_by_version(product: str, version: str, expected_cves: set[str]) -> None:
    tech = Tech(product, parse_version(version), "test", "obs", 1)
    cves = {cve for issue in known_issues(tech) for cve in issue.cves}
    assert expected_cves <= cves
    if not expected_cves:
        assert cves == set()


def test_end_of_life() -> None:
    assert end_of_life(Tech("PHP", parse_version("5.6.40"), "t", "o", 1)) is not None
    assert end_of_life(Tech("PHP", parse_version("8.3.1"), "t", "o", 1)) is None
    assert end_of_life(Tech("PHP", None, "t", "o", 1)) is None  # версія невідома — не вигадуємо


def test_decode_jwt_keeps_only_claim_names() -> None:
    token = _jwt({"alg": "none"}, {"sub": "user-42", "password": "hunter2", "iat": 0, "exp": 10})
    facts = decode_jwt("t", token)
    assert facts is not None
    assert facts.alg == "none" and facts.claims == ["exp", "iat", "password", "sub"]
    assert facts.has_exp and facts.lifetime_s == 10
    # Значення полів ніде не зберігаються.
    assert "hunter2" not in repr(facts) and "user-42" not in repr(facts)
    assert decode_jwt("t", "not-a-jwt") is None
    assert decode_jwt("t", "aaaaaaaa.bbbb.cccc") is None  # схоже на JWT, але не JSON


def test_cache_directives() -> None:
    assert shared_cacheable(cache_directives("public, max-age=600"))
    assert shared_cacheable(cache_directives("s-maxage=60"))
    assert not shared_cacheable(cache_directives("private, max-age=600"))
    assert not shared_cacheable(cache_directives("no-store"))
    assert not shared_cacheable(cache_directives("public, no-store"))


def test_parse_page_classifies_resources() -> None:
    html = """<html><head><base href="https://example.com/app/">
    <meta name="generator" content="WordPress 6.4">
    <script src="js/a.js"></script><link rel="stylesheet" href="http://example.com/s.css">
    <link rel="icon" href="/favicon.ico"></head><body>
    <img src="http://example.com/i.png"><iframe src="https://other.test/f"></iframe>
    <form action="http://example.com/send"></form><a href="/x?y=1">x</a></body></html>"""
    page = parse_page(_response("https://example.com/", html))
    kinds = {(r.kind, r.url) for r in page.resources}
    assert ("active", "https://example.com/app/js/a.js") in kinds  # з урахуванням <base>
    assert ("active", "http://example.com/s.css") in kinds
    assert ("passive", "http://example.com/i.png") in kinds
    assert ("active", "https://other.test/f") in kinds
    assert ("form", "http://example.com/send") in kinds
    assert not any(r.url.endswith("favicon.ico") and r.kind == "active" for r in page.resources)
    assert page.generators == ["WordPress 6.4"]


@pytest.mark.parametrize(
    ("body", "engine"),
    [
        ("You have an error in your SQL syntax; check the manual", "MySQL / MariaDB"),
        ('ERROR: unterminated quoted string at or near "\'"', "PostgreSQL"),
        ('sqlite3.OperationalError: unrecognized token: "\'"', "SQLite"),
        ("Unclosed quotation mark after the character string ''.", "Microsoft SQL Server"),
        ("ORA-01756: quoted string not properly terminated", "Oracle"),
        ("<p>Нічого не знайдено</p>", None),
        ("SQL — це мова запитів", None),  # слово SQL саме по собі — не помилка
    ],
)
def test_db_error_signatures(body: str, engine: str | None) -> None:
    assert db_error(body) == engine


@pytest.mark.parametrize(
    ("name", "value", "expected"),
    [
        ("next", "/", True),
        ("returnUrl", "/", True),
        ("redirect_uri", "/", True),
        ("url", "/a", True),
        ("q", "test", False),
        ("page", "2", False),
    ],
)
def test_is_redirect_param(name: str, value: str, expected: bool) -> None:
    cand = Candidate("https://example.com/go", [(name, value)], name, "посилання")
    assert is_redirect_param(cand) is expected


def test_service_folder() -> None:
    assert _service_folder("/.git/HEAD") == "/.git/"
    assert _service_folder("/.env") is None


def test_exposure_probes_grow_only_at_max() -> None:
    deep = ExposedFilesCheck.probes_for(Intensity.DEEP)
    full = ExposedFilesCheck.probes_for(Intensity.MAX)
    assert set(deep) < set(full)
    assert any(p.path == "/.env" for p in deep)


# --- HTTP-клієнт: заборонені заголовки -------------------------------------------------------


@pytest.mark.parametrize(
    "header", ["Cookie", "Authorization", "X-Forwarded-For", "Host", "Content-Type"]
)
async def test_forbidden_headers_never_leave_the_client(tmp_path: Path, header: str) -> None:
    site = Site({"https://example.com/": (200, {}, "ok")})
    client, _ = guarded_client(tmp_path, site)
    with pytest.raises(ForbiddenAction):
        await client.fetch("https://example.com/", PASSIVE, headers={header: "x"})
    assert site.requests == []  # нічого не відправлено
    records = audit_records(tmp_path / "audit.jsonl")
    assert any(r.get("outcome") == "forbidden_header" for r in records)


async def test_allowed_headers_and_body_limit(tmp_path: Path) -> None:
    site = Site({"https://example.com/": (200, {"content-type": "text/plain"}, "x" * 5000)})
    client, _ = guarded_client(tmp_path, site)
    exchange = await client.fetch(
        "https://example.com/", PASSIVE, headers={"Range": "bytes=0-99"}, max_body=100
    )
    assert exchange.final is not None and len(exchange.final.body) <= 100
    assert site.requests[0].headers["range"] == "bytes=0-99"


# --- пасивні перевірки на «поганому» сайті ----------------------------------------------------

_JWT_NONE = _jwt({"alg": "none", "typ": "JWT"}, {"sub": "u1", "password_hash": "x"})

_BAD_HOME = """<!doctype html><html><head>
<script src="https://cdn.jsdelivr.net/npm/jquery@3.3.1/dist/jquery.min.js"></script>
<script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>
<script src="http://example.com/legacy.js"></script>
</head><body>
<img src="http://example.com/logo.png">
<form action="http://example.com/subscribe-form" method="post"><input name="email"></form>
</body></html>"""


def _bad_passive_site() -> Site:
    headers = {
        **GOOD_HEADERS,
        "x-powered-by": "PHP/7.4.3",
        "cache-control": "public, max-age=600",
    }
    cookies = [
        ("set-cookie", "sessionid=abc; Secure; HttpOnly; SameSite=Lax"),
        ("set-cookie", f"token={_JWT_NONE}; Secure; HttpOnly; SameSite=Lax"),
    ]

    def home(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers=[*headers.items(), *cookies], text=_BAD_HOME)

    return Site(
        {
            "https://example.com/": home,
            "http://example.com/": (301, {"location": "https://example.com/"}, ""),
        }
    )


async def test_passive_checks_find_content_problems(harness: ScanHarness) -> None:
    harness.site = _bad_passive_site()
    report = await harness.run("example.com")
    found = codes(report)
    expected = {
        "WEB-SRI-MISSING",
        "WEB-MIXED-ACTIVE",
        "WEB-MIXED-PASSIVE",
        "WEB-MIXED-FORM",
        "WEB-CACHE-SESSION-PUBLIC",
        "WEB-TECH-VULNERABLE-LIB",
        "WEB-TECH-EOL",
        "WEB-TECH-INVENTORY",
        "WEB-JWT-ALG-NONE",
        "WEB-JWT-SENSITIVE-CLAIMS",
        "WEB-JWT-LONG-LIFETIME",
    }
    assert expected <= found, expected - found
    _no_unfilled_placeholders(report)

    sri = _findings(report, "WEB-SRI-MISSING")[0]
    assert "cdn.jsdelivr.net" in sri.summary
    # Динамічний скрипт аналітики — не знахідка SRI, а лише примітка.
    assert "googletagmanager" not in sri.summary
    jwt = _findings(report, "WEB-JWT-ALG-NONE")[0]
    assert jwt.confidence is Confidence.MEDIUM  # прийом підробленого токена не перевірявся
    # Значення JWT не потрапляє у звіт — лише тип, місце й довжина.
    assert _JWT_NONE not in report.model_dump_json()
    # Пасивний режим: жодного запиту до сторонніх CDN, жодних активних методів і заголовків.
    assert {r.url.host for r in harness.site.requests} <= {"example.com", "www.example.com"}
    assert {r.method for r in harness.site.requests} == {"GET"}
    assert not any("origin" in r.headers for r in harness.site.requests)


async def test_mixed_content_is_not_checked_on_plain_http(harness: ScanHarness) -> None:
    harness.site = Site(
        {
            "http://example.com/": (
                200,
                {"content-type": "text/html"},
                '<img src="http://x.test/i.png">',
            )
        }
    )
    report = await harness.run("http://example.com")
    statuses = {c.check_id: c.status for c in report.checks}
    assert statuses["web.mixed"] is CheckStatus.SKIPPED
    assert "WEB-MIXED-PASSIVE" not in codes(report)


# --- висячі CNAME ------------------------------------------------------------------------------


async def test_dangling_cname_is_reported(harness: ScanHarness) -> None:
    records = dict(good_dns().records)
    records[("www.example.com", "CNAME")] = ["old-shop.herokuapp.com."]
    harness.dns = FakeResolver(records)
    report = await harness.run("example.com")
    finding = _findings(report, "WEB-DANGLING-CNAME")[0]
    assert finding.location == "www.example.com"
    assert finding.params["provider"] == "Heroku"
    # Етап 4: навіть коли другий резолвер бачить те саме (у тесті він є), висячий CNAME —
    # лише «Виявлено»: довести захоплення можна тільки спробою зайняти ресурс.
    assert len({e.source for e in finding.evidence}) >= 2
    assert finding.evidence_level is EvidenceLevel.DETECTED
    _no_unfilled_placeholders(report)


async def test_working_cname_is_fine(harness: ScanHarness) -> None:
    records = dict(good_dns().records)
    records[("www.example.com", "CNAME")] = ["shop.herokuapp.com."]
    records[("www.example.com", "A")] = ["203.0.113.10"]
    harness.dns = FakeResolver(records)
    report = await harness.run("example.com")
    assert "WEB-DANGLING-CNAME" not in codes(report)
    # Піддомени не перебираються: DNS-запити лише щодо цілі та її www-варіанту.
    assert {n for n, _ in harness.dns.queries} <= {
        "example.com",
        "www.example.com",
        "_dmarc.example.com",
    }


# --- TLS: слабкі шифри --------------------------------------------------------------------------


async def test_weak_ciphers_are_reported(harness: ScanHarness) -> None:
    harness.tls = FakeTls(weak_ciphers=frozenset({"no_fs"}))
    report = await harness.run("example.com")
    found = codes(report)
    assert "TLS-NO-FORWARD-SECRECY" in found and "TLS-CBC-CIPHERS" not in found
    assert any(call[3] == "ciphers:no_fs" or call[3] == "no_fs" for call in harness.tls.calls)
    _no_unfilled_placeholders(report)


async def test_strong_ciphers_only(harness: ScanHarness) -> None:
    report = await harness.run("example.com")
    assert not codes(report) & {"TLS-NO-FORWARD-SECRECY", "TLS-CBC-CIPHERS"}
    tls = next(c for c in report.checks if c.check_id == "tls.certificate")
    assert any("слабких шифрів" in g for g in tls.good)
    assert any("OCSP" in limit for limit in tls.limits)  # чесно кажемо, чого не перевіряли


# --- безпечні активні перевірки ------------------------------------------------------------------

_ACTIVE_HOME = """<!doctype html><html><head>
<script src="/static/app.js"></script></head><body>
<a href="/go?next=/account">Увійти й повернутися</a>
<a href="/safe-go?next=/account">Безпечний перехід</a>
<a href="/item?id=7">Товар</a>
<a href="/safe-item?id=7">Товар (безпечно)</a>
<a href="/api/me">API</a>
<a href="/logout?next=/">Вийти</a>
</body></html>"""


class ActiveSite(Site):
    """Мок «застосунку»: відповідає за шляхом, а не за повним URL. Невідомий шлях — 404."""

    def __init__(self, *, head: bool = True, catch_all: bool = False) -> None:
        super().__init__({})
        self.head_supported = head
        self.catch_all = catch_all
        self.secret_reads: list[str] = []

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        url = request.url
        if url.scheme == "http":
            return httpx.Response(
                301, headers={"location": f"https://{url.host}{url.raw_path.decode()}"}
            )
        path = url.path
        query = parse_qs(urlsplit(str(url)).query)
        html = {**GOOD_HEADERS, "content-type": "text/html; charset=utf-8"}
        if request.method == "HEAD" and not self.head_supported:
            return httpx.Response(405)
        if path == "/" and request.method == "OPTIONS":
            return httpx.Response(204, headers={"allow": "GET, HEAD, OPTIONS, PUT, DELETE"})
        if path == "/":
            return httpx.Response(200, headers=html, text=_ACTIVE_HOME)
        if path == "/go":
            return httpx.Response(302, headers={"location": query.get("next", ["/"])[0]})
        if path == "/safe-go":
            return httpx.Response(302, headers={"location": "/account"})
        if path == "/item":
            value = query.get("id", [""])[0]
            if value.count("'") % 2:
                return httpx.Response(
                    500, headers=html, text="You have an error in your SQL syntax near ''7'''"
                )
            return httpx.Response(200, headers=html, text="<p>Товар</p>")
        if path == "/safe-item":
            return httpx.Response(200, headers=html, text="<p>Товар</p>")
        if path == "/api/me":
            origin = request.headers.get("origin")
            cors = {
                "access-control-allow-origin": origin,
                "access-control-allow-credentials": "true",
            }
            return httpx.Response(
                200,
                headers={"content-type": "application/json", **(cors if origin else {})},
                text='{"user": "demo"}',
            )
        if path in ("/.git/HEAD", "/.git/config", "/.env") or (
            self.catch_all and path != "/static/"
        ):
            if request.method == "GET" and path.startswith("/."):
                self.secret_reads.append(path)
            return httpx.Response(200, headers={"content-type": "text/plain"}, text="secret=1")
        if path == "/static/":
            return httpx.Response(
                200, headers=html, text="<html><head><title>Index of /static/</title></head></html>"
            )
        if path == "/static/app.js":
            return httpx.Response(200, headers={"content-type": "application/javascript"}, text="1")
        if path == "/logout":
            raise AssertionError("«Вийти» відкривати не можна ніколи")
        return httpx.Response(404, headers=html, text="<h1>Not found</h1>")


async def test_safe_active_checks_with_permit(
    harness: ScanHarness, virtual_time: VirtualClock
) -> None:
    write_permit(harness.settings.permits_dir)
    site = ActiveSite()
    harness.site = site
    report = await harness.run("example.com", intensity=Intensity.DEEP)
    assert report.mode is Mode.SAFE_ACTIVE
    levels = {f.code: f.evidence_level for f in report.all_findings()}

    assert levels["WEB-OPEN-REDIRECT"] is EvidenceLevel.PROVEN
    redirect = _findings(report, "WEB-OPEN-REDIRECT")
    assert len(redirect) == 1 and "/go" in redirect[0].location  # /safe-go — не знахідка
    assert levels["WEB-CORS-ORIGIN-REFLECTED-CREDS"] is EvidenceLevel.PROVEN
    assert levels["WEB-SQLI-ERROR"] is EvidenceLevel.CONFIRMED  # і ніколи не «Доведено»
    sqli = _findings(report, "WEB-SQLI-ERROR")
    assert len(sqli) == 1 and "/item" in sqli[0].location
    assert levels["WEB-EXPOSED-VCS"] is EvidenceLevel.CONFIRMED
    assert len(_findings(report, "WEB-EXPOSED-VCS")) == 1  # одна знахідка на теку .git
    assert "WEB-EXPOSED-SECRET-FILE" in levels
    assert "WEB-DIR-LISTING" in levels
    assert "WEB-METHODS-DANGEROUS" in levels
    _no_unfilled_placeholders(report)

    # Етичні інваріанти.
    assert site.secret_reads == []  # вміст секретних файлів не завантажувався (лише HEAD)
    assert {r.method for r in site.requests} <= {"GET", "HEAD", "OPTIONS"}
    assert {r.url.host for r in site.requests} <= {"example.com", "www.example.com"}
    assert not any(h in r.headers for r in site.requests for h in ("cookie", "authorization"))
    # За редиректом open redirect не переходили: після /go із маркером — жодного запиту туди.
    assert not any(".invalid" in (r.url.host or "") for r in site.requests)
    origins = {r.headers["origin"] for r in site.requests if "origin" in r.headers}
    assert origins and all(o == "null" or o.endswith(".invalid") for o in origins)
    # Обмежувач швидкості працював: між запитами до хоста були паузи (5 запитів/с).
    assert virtual_time.sleeps and max(virtual_time.sleeps) <= 0.2 + 1e-6


async def test_no_permit_no_active_requests(harness: ScanHarness) -> None:
    site = ActiveSite()
    harness.site = site
    report = await harness.run("example.com", intensity=Intensity.DEEP)
    assert report.mode is Mode.PASSIVE
    statuses = {c.check_id: c.status for c in report.checks}
    for check_id in ("web.cors", "web.exposure", "web.methods", "web.redirect", "web.sqli"):
        assert statuses[check_id] is CheckStatus.SKIPPED
    assert {r.method for r in site.requests} == {"GET"}
    assert not any("origin" in r.headers for r in site.requests)
    assert not any(r.url.path.startswith(("/.git", "/.env", "/go", "/item")) for r in site.requests)


async def test_exposure_does_not_trust_catch_all_sites(
    harness: ScanHarness, virtual_time: VirtualClock
) -> None:
    write_permit(harness.settings.permits_dir)
    site = ActiveSite(catch_all=True)  # будь-яка адреса → 200 text/plain
    harness.site = site
    report = await harness.run("example.com", intensity=Intensity.DEEP)
    assert not codes(report) & {"WEB-EXPOSED-VCS", "WEB-EXPOSED-SECRET-FILE", "WEB-EXPOSED-BACKUP"}
    assert site.secret_reads == []


async def test_exposure_without_head_reads_nothing(
    harness: ScanHarness, virtual_time: VirtualClock
) -> None:
    write_permit(harness.settings.permits_dir)
    site = ActiveSite(head=False)
    harness.site = site
    report = await harness.run("example.com", intensity=Intensity.DEEP)
    assert "WEB-EXPOSED-SECRET-FILE" not in codes(report)
    assert site.secret_reads == []  # без HEAD — не «переходимо» на GET
    exposure = next(c for c in report.checks if c.check_id == "web.exposure")
    assert any("HEAD" in limit for limit in exposure.limits)


async def test_sqli_without_clean_pair_is_only_detected(
    harness: ScanHarness, virtual_time: VirtualClock
) -> None:
    """Якщо помилка не зникає від двох лапок, висновок слабший — «Виявлено»."""
    write_permit(harness.settings.permits_dir)
    site = ActiveSite()
    original = site._handle

    def handle(request: httpx.Request) -> httpx.Response:
        value = parse_qs(request.url.query.decode()).get("id", [""])[0]
        if request.url.path == "/item" and "'" in value:
            site.requests.append(request)
            return httpx.Response(500, text="You have an error in your SQL syntax")
        return original(request)

    site.transport = httpx.MockTransport(handle)
    harness.site = site
    report = await harness.run("example.com", intensity=Intensity.DEEP)
    sqli = _findings(report, "WEB-SQLI-ERROR")[0]
    assert sqli.evidence_level is EvidenceLevel.DETECTED
    assert sqli.confidence is Confidence.MEDIUM


def test_version_is_shown_as_the_site_reports_it() -> None:
    html = '<html><head><meta name="generator" content="Drupal 8 (https://www.drupal.org)"></head></html>'
    page = parse_page(_response("https://example.com/", html))
    (tech,) = techs_from_page(page)
    assert tech.label == "Drupal 8"  # а не вигадане «8.0.0»
    assert tech.version == (8, 0, 0)  # порівнювати версії все одно можна


async def test_first_tls_timeout_is_retried_once(
    harness: ScanHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Регресія з реального прогону: expired.badssl.com один раз не відповів вчасно, і прострочений
    # сертифікат лишився «не перевіреним». Тепер — одна повторна спроба після короткої паузи.
    from sec_auditor.checks.web import tls as tls_check
    from sec_auditor.net.tls import TlsResult

    monkeypatch.setattr(tls_check, "RETRY_PAUSE_S", 0.0)
    inner = harness.tls
    failures = {"left": 1}

    def flaky(
        host: str, port: int, trust: Any, protocol: str | None, timeout: float, **kw: Any
    ) -> TlsResult:
        if protocol is None and not kw and failures["left"]:
            failures["left"] -= 1
            return TlsResult(ok=False, error="сервер не відповів вчасно", error_kind="timeout")
        return inner(host, port, trust, protocol, timeout, **kw)

    harness.tls = flaky  # type: ignore[assignment]
    report = await harness.run("example.com")
    tls = next(c for c in report.checks if c.check_id == "tls.certificate")
    assert tls.status is not CheckStatus.SKIPPED, tls.skipped_reason
