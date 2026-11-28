"""Чисті функції аналізу: сертифікати, заголовки, cookies, SPF, DMARC (без мережі)."""

from __future__ import annotations

import datetime as dt

import httpx
import pytest

from sec_auditor.checks.mail.dmarc import is_dmarc, parse_dmarc
from sec_auditor.checks.mail.spf import is_spf, parse_spf
from sec_auditor.checks.web.cookies import parse_set_cookie, session_likelihood
from sec_auditor.checks.web.headers import analyze_headers, human_age, parse_csp
from sec_auditor.checks.web.tls import analyze_certificate, hostname_matches
from sec_auditor.models import Confidence
from tests.conftest import GOOD_HEADERS, make_cert, weak_rsa_key

NOW = dt.datetime.now(dt.UTC)


def cert_codes(der: bytes, host: str = "example.com") -> set[str]:
    _, issues = analyze_certificate(der, host, NOW)
    return {i.code for i in issues}


# --- сертифікати -------------------------------------------------------------------


def test_valid_certificate_has_no_problems() -> None:
    assert cert_codes(make_cert()) == {"TLS-NO-SCT"}  # тестовий CA не додає SCT — лише примітка


def test_expired_and_not_yet_valid() -> None:
    assert "TLS-CERT-EXPIRED" in cert_codes(make_cert(days_before=400, days_after=-1))
    assert "TLS-CERT-NOT-YET-VALID" in cert_codes(make_cert(days_before=-5, days_after=90))


def test_hostname_mismatch_and_self_signed() -> None:
    assert "TLS-CERT-HOSTNAME-MISMATCH" in cert_codes(make_cert("other.org"))
    codes = cert_codes(make_cert(self_signed=True))
    assert "TLS-CERT-SELF-SIGNED" in codes and "TLS-NO-SCT" not in codes


def test_weak_rsa_key() -> None:
    assert "TLS-CERT-WEAK-KEY" in cert_codes(make_cert(key=weak_rsa_key()))


@pytest.mark.parametrize(
    ("lifetime", "left", "expected"),
    [
        (365, 20, "TLS-CERT-EXPIRING-SOON"),  # річний сертифікат, 20 днів — пора продовжувати
        (365, 5, "TLS-CERT-EXPIRING-VERY-SOON"),
        (90, 25, "TLS-CERT-EXPIRING-SOON"),  # 90 днів: поріг 30
        (45, 20, None),  # 45 днів: поріг 15 — 20 днів до кінця це норма для короткого сертифіката
        (45, 3, "TLS-CERT-EXPIRING-VERY-SOON"),
    ],
)
def test_expiry_threshold_is_relative_to_lifetime(
    lifetime: int, left: int, expected: str | None
) -> None:
    codes = cert_codes(make_cert(days_before=lifetime - left, days_after=left))
    expiring = codes & {"TLS-CERT-EXPIRING-SOON", "TLS-CERT-EXPIRING-VERY-SOON"}
    assert expiring == ({expected} if expected else set())


def test_wildcard_matches_one_level_only() -> None:
    assert hostname_matches("www.example.com", ["*.example.com"], [])
    assert not hostname_matches("a.b.example.com", ["*.example.com"], [])
    assert not hostname_matches("example.com", ["*.example.com"], [])
    assert hostname_matches("EXAMPLE.com.", ["example.com"], [])
    assert hostname_matches("10.0.0.1", [], ["10.0.0.1"])


# --- заголовки --------------------------------------------------------------------


def header_codes(headers: dict[str, str], *, is_https: bool = True, body: str = "") -> set[str]:
    issues, _ = analyze_headers(
        httpx.Headers(headers), "https://example.com/", is_https=is_https, body=body
    )
    return {i.code for i in issues}


def test_good_headers_produce_no_issues() -> None:
    assert header_codes(GOOD_HEADERS) == set()


def test_missing_headers() -> None:
    codes = header_codes({"content-type": "text/html"})
    assert {"WEB-HDR-HSTS-MISSING", "WEB-HDR-XCTO-MISSING"} <= codes
    assert any(c.startswith("WEB-HDR-CSP") for c in codes)


def test_short_hsts_is_reported() -> None:
    codes = header_codes({**GOOD_HEADERS, "strict-transport-security": "max-age=600"})
    assert "WEB-HDR-HSTS-MISSING" not in codes
    assert any(c.startswith("WEB-HDR-HSTS") for c in codes)


def test_hsts_not_expected_over_plain_http() -> None:
    assert "WEB-HDR-HSTS-MISSING" not in header_codes({"content-type": "text/html"}, is_https=False)


def test_csp_with_unsafe_inline_scripts() -> None:
    policy = "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    codes = header_codes({**GOOD_HEADERS, "content-security-policy": policy})
    assert any("CSP" in c for c in codes)


def test_frame_ancestors_replaces_x_frame_options() -> None:
    headers = {k: v for k, v in GOOD_HEADERS.items() if k != "x-frame-options"}
    assert "WEB-HDR-CLICKJACKING" not in header_codes(headers)
    no_protection = {k: v for k, v in headers.items() if k != "content-security-policy"}
    assert "WEB-HDR-CLICKJACKING" in header_codes(no_protection)


def test_version_disclosure() -> None:
    codes = header_codes({**GOOD_HEADERS, "server": "nginx/1.18.0", "x-powered-by": "PHP/7.4.3"})
    assert any("VERSION" in c or "DISCLOSURE" in c for c in codes)


def test_parse_csp_first_directive_wins() -> None:
    csp = parse_csp("script-src 'self'; SCRIPT-SRC *; default-src 'none'")
    assert csp["script-src"] == ["'self'"]
    assert csp["default-src"] == ["'none'"]


def test_human_age() -> None:
    assert human_age(31_536_000) == "1 р."
    assert human_age(86_400 * 30) == "30 дн."
    assert human_age(60) == "60 с"


# --- cookies -------------------------------------------------------------------------


def test_cookie_value_is_dropped() -> None:
    info = parse_set_cookie("sessionid=TOPSECRET123; Path=/; Secure; HttpOnly; SameSite=Lax")
    assert info is not None
    assert info.value_length == len("TOPSECRET123")
    assert "TOPSECRET123" not in repr(info) and "TOPSECRET123" not in info.describe()
    assert info.secure and info.httponly and info.samesite == "Lax"


def test_cookie_without_name_is_ignored() -> None:
    assert parse_set_cookie("=value") is None
    assert parse_set_cookie("garbage") is None


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("PHPSESSID", Confidence.HIGH),
        ("JSESSIONID", Confidence.HIGH),
        ("my_auth_token", Confidence.MEDIUM),
        ("theme", None),
    ],
)
def test_session_likelihood(name: str, expected: Confidence | None) -> None:
    assert session_likelihood(name) == expected


# --- SPF і DMARC ------------------------------------------------------------------------


def test_spf_parsing() -> None:
    assert is_spf("v=spf1 -all") and is_spf("V=SPF1") and not is_spf("v=spf10 -all")
    terms, modifiers = parse_spf(
        "v=spf1 ip4:192.0.2.0/24 include:_spf.google.com ~all redirect=other.example"
    )
    assert [(t.qualifier, t.name) for t in terms] == [("+", "ip4"), ("+", "include"), ("~", "all")]
    assert terms[1].value == "_spf.google.com"
    assert modifiers == {"redirect": "other.example"}


def test_dmarc_parsing() -> None:
    assert is_dmarc("v=DMARC1; p=none") and not is_dmarc("v=spf1 -all")
    tags = parse_dmarc("v=DMARC1; p=quarantine; P=reject; rua=mailto:a@example.com")
    assert tags["p"] == "quarantine"  # повторний тег ігнорується
    assert tags["rua"] == "mailto:a@example.com"
