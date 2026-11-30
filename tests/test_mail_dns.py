"""Етап 4: пошта й DNS. Жоден тест не ходить в інтернет і не торкається реальних доменів.

Що доводять ці тести:
* розбір записів (SPF, DMARC, DKIM, MTA-STS, CAA, MX, DNSSEC) і висновок «чи можна підробити лист»;
* SMTP і AXFR — лише з хостами, які ЯВНО є в записаному дозволі; MX/NS стороннього
  провайдера пропускається з приміткою «хост належить третій стороні, не входить у дозвіл»,
  а мережевий шар відмовляє навіть тоді, коли перевірка «забула» про дозвіл;
* SMTP-клієнт фізично не може надіслати MAIL, RCPT, DATA, VRFY, EXPN чи AUTH;
* AXFR лише лічить записи: вміст зони не потрапляє ні у звіт, ні в аудит-лог;
* висячий CNAME — не вище «Виявлено»;
* повний скан навчального стенду lab/ (справжні DNS і SMTP на 127.0.0.1, випадкові порти).
"""

from __future__ import annotations

import base64
import json
import socket
import ssl
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from lab.dns_server import AXFR_SECRET, ZONE, LabDns, LabDnsServer, lab_records
from lab.smtp_server import LabSmtpServer
from tests.conftest import FakeResolver, FakeTls, ScanHarness, Site, VirtualClock, make_cert
from tests.test_active import audit_records, write_permit
from varta.checks.dns.caa import caa_problems, parse_caa
from varta.checks.dns.dnssec import dnskey_algorithms, ds_parts
from varta.checks.dns.ns import same_network
from varta.checks.mail.common import (
    NOT_PERMITTED_NOTE,
    THIRD_PARTY_NOTE,
    has_mail_domain,
    parse_mx,
)
from varta.checks.mail.dkim import key_info
from varta.checks.mail.dmarc import dmarc_syntax_problems, parse_dmarc, report_domains
from varta.checks.mail.spf import spf_syntax_problems
from varta.checks.mail.spoofing import spoofing_verdict
from varta.checks.mail.transport import mx_matches, parse_sts_policy
from varta.config import Settings
from varta.core.auditlog import AuditLog
from varta.core.errors import ForbiddenAction, OutOfScope, PermissionRequired, RequestRefused
from varta.core.guard import CircuitBreaker, HostRateLimiter, RequestBudget, StopToken
from varta.core.scope import Scope
from varta.engine.planner import Planner, ScanRequest
from varta.engine.runner import Scanner
from varta.models import CheckResult, EvidenceLevel, Intensity, Mode, ScanReport, Severity
from varta.net.addr import address_fits, service_port
from varta.net.axfr import AxfrResult, GuardedAxfr
from varta.net.base import NetworkGuard, RequestReason
from varta.net.dns import (
    DirectResult,
    DnsReferences,
    GuardedDns,
    ResolveResult,
    parse_server,
    record_target,
)
from varta.net.smtp import GuardedSmtp, SmtpConversation, SmtpResult
from varta.nlp.parser import Intent, RuleBasedParser
from varta.permits.policy import StandardPolicy
from varta.permits.store import PermitStore
from varta.targets import TargetKind, parse_web_target

ACTIVE = RequestReason("test", "активна перевірка", mode=Mode.SAFE_ACTIVE)
PASSIVE = RequestReason("test", "пасивна перевірка")


def check_result(report: ScanReport, check_id: str) -> CheckResult:
    return next(c for c in report.checks if c.check_id == check_id)


# --- розбір записів -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("record", "problem"),
    [
        ("v=spf1 ip4:192.0.2.1 include:_spf.example.net -all", None),
        ("v=spf1 foo:bar -all", "невідомий механізм"),
        ("v=spf1 ip4:999.0.0.1 -all", "некоректна адреса"),
        ("v=spf1 ip4:2001:db8::1 -all", "не та версія IP"),
        ("v=spf1 include: -all", "include без доменного імені"),
        ("v=spf1 -all ~all", "all вказано кілька разів"),
        ("v=spf1 all:x.example", "all не приймає значення"),
        ("v=spf1 redirect=", "redirect= без значення"),
    ],
)
def test_spf_syntax(record: str, problem: str | None) -> None:
    problems = spf_syntax_problems(record)
    if problem is None:
        assert problems == []
    else:
        assert any(problem in p for p in problems), problems


def test_dmarc_report_addresses_and_syntax() -> None:
    domains, bad = report_domains("mailto:a@x.example, mailto:b@Y.example!10m,http://bad")
    assert domains == ["x.example", "y.example"] and bad == ["http://bad"]
    assert dmarc_syntax_problems("v=DMARC1; p=reject", parse_dmarc("v=DMARC1; p=reject")) == []
    record = "p=reject; v=DMARC1; pct=150; foo=1; adkim=x; rua=ftp://x"
    problems = " | ".join(dmarc_syntax_problems(record, parse_dmarc(record)))
    for part in ("має бути першим", "невідомі теги: foo", "pct=150", "adkim=x", "rua:"):
        assert part in problems


def _spki(key: Any) -> str:
    der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(der).decode()


def test_dkim_key_info() -> None:
    strong = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert key_info({"k": "rsa", "p": _spki(strong)}) == ("rsa", 2048, None)
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # noqa: S505 — навмисно слабкий
    pkcs1 = weak.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.PKCS1
    )
    assert key_info({"p": base64.b64encode(pkcs1).decode()}) == ("rsa", 1024, None)
    ed = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    assert key_info({"k": "ed25519", "p": base64.b64encode(ed).decode()}) == ("ed25519", 256, None)
    assert key_info({"p": ""})[2] == "revoked"  # порожній p= — ключ відкликано
    assert "base64" in (key_info({"p": "!!!"})[2] or "")


def test_mta_sts_policy_and_mx_patterns() -> None:
    good = parse_sts_policy("version: STSv1\nmode: enforce\nmx: *.example.com\nmax_age: 604800\n")
    assert good.problems == [] and good.mx == ["*.example.com"] and good.max_age == 604800
    bad = parse_sts_policy("mode: sometimes\n")
    assert len(bad.problems) == 3
    assert mx_matches("*.example.com", "mx1.example.com")
    assert not mx_matches("*.example.com", "a.b.example.com")  # wildcard — рівно один рівень
    assert not mx_matches("*.example.com", "example.com")
    assert mx_matches("mx.example.com", "mx.example.com")


@pytest.mark.parametrize(
    ("spf", "dmarc", "verdict"),
    [
        (["v=spf1 mx -all"], ["v=DMARC1; p=reject"], "ні"),
        ([], [], "так"),
        (["v=spf1 +all"], ["v=DMARC1; p=reject"], "так"),
        (["v=spf1 -all"], ["v=DMARC1; p=none"], "так"),
        (["v=spf1 -all"], ["v=DMARC1; p=quarantine"], "частково"),
        (["v=spf1 -all"], ["v=DMARC1; p=reject; pct=50"], "частково"),
        (["v=spf1 -all"], ["v=DMARC1; p=reject; sp=none"], "частково"),
        (["v=spf1 -all"], ["v=DMARC1; p=reject", "v=DMARC1; p=none"], "так"),
    ],
)
def test_spoofing_verdict(spf: list[str], dmarc: list[str], verdict: str) -> None:
    result, reasons = spoofing_verdict(spf, dmarc)
    assert result == verdict
    assert (result == "ні") or reasons  # відповідь «так/частково» завжди пояснена


def test_caa_and_dnssec_parsers() -> None:
    assert parse_caa('0 issue "letsencrypt.org"') == (0, "issue", "letsencrypt.org")
    assert caa_problems(['0 issue "letsencrypt.org"', '0 issuewild ";"']) == []
    problems = " | ".join(
        caa_problems(['128 future "x"', '0 iodef "ftp://x"', '0 issue "not a ca!"', "garbage"])
    )
    for part in ("критичний невідомий тег", "iodef", "issue", "не вдалося розібрати"):
        assert part in problems
    assert caa_problems(['0 future "x"']) == []  # некритичний невідомий тег CA ігнорує
    assert dnskey_algorithms(["257 3 13 AAAA", "256 3 5 BBBB"]) == {13, 5}
    assert ds_parts(["12345 8 1 ABCD", "12345 13 2 EF01"]) == ({8, 13}, {1, 2})


def test_mx_ns_helpers() -> None:
    mx = parse_mx(["20 mx2.example.com.", "10 MX1.example.com.", "0 .", "nonsense"])
    assert [(m.preference, m.host) for m in mx] == [
        (0, ""),
        (10, "mx1.example.com"),
        (20, "mx2.example.com"),
    ]
    assert mx[0].is_null  # null MX — «пошту не приймаю» (RFC 7505)
    assert same_network(["192.0.2.1", "192.0.2.77"])
    assert not same_network(["192.0.2.1", "198.51.100.1"])
    assert not same_network(["192.0.2.1"])
    assert record_target("MX", "10 mx.example.com.") == "mx.example.com"
    assert record_target("NS", "NS1.Example.COM.") == "ns1.example.com"


def test_dns_server_option_accepts_only_ip_addresses() -> None:
    assert parse_server("1.1.1.1") == ("1.1.1.1", 53)
    assert parse_server("127.0.0.1:15353") == ("127.0.0.1", 15353)
    assert parse_server("[::1]:15353") == ("::1", 15353)
    for bad in ("dns.example.com", "1.1.1.1:0", "1.1.1.1:99999"):
        with pytest.raises(ValueError):
            parse_server(bad)


def test_mail_checks_apply_to_lab_localhost_only_when_asked_for_mail() -> None:
    assert has_mail_domain("example.com")
    assert has_mail_domain("lab.localhost", TargetKind.MAIL_DOMAIN)
    assert not has_mail_domain("lab.localhost", TargetKind.WEB)  # вебстенд — без пошти
    assert not has_mail_domain("localhost", TargetKind.MAIL_DOMAIN)
    assert not has_mail_domain("127.0.0.1", TargetKind.MAIL_DOMAIN)


# --- адреси й порти -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "ip", "fits"),
    [
        ("mail.lab.localhost", "127.0.0.1", True),
        ("mail.lab.localhost", "::1", True),
        ("mail.lab.localhost", "93.184.216.34", False),  # *.localhost не веде в інтернет
        ("mx.example.com", "93.184.216.34", True),
        ("mx.example.com", "127.0.0.1", False),  # публічне ім'я не «перенаправить» на цей ПК
        ("mx.example.com", "10.0.0.5", False),  # ...і на вашу локальну мережу
        ("mx.example.com", "192.0.2.25", False),  # TEST-NET — не глобальна адреса
        ("192.168.1.10", "192.168.1.10", True),
        ("192.168.1.10", "192.168.1.11", False),
    ],
)
def test_address_must_match_host_class(host: str, ip: str, fits: bool) -> None:
    assert address_fits(host, ip) is fits


def test_nonstandard_ports_apply_only_to_loopback() -> None:
    ports = {"smtp": 2525, "dns": 15353}
    assert service_port("smtp", "127.0.0.1", ports) == 2525
    assert service_port("dns", "::1", ports) == 15353
    assert service_port("smtp", "93.184.216.34", ports) == 25
    assert service_port("dns", "93.184.216.36", ports) == 53
    assert service_port("dns", "не-адреса", ports) == 53


# --- SMTP: білий список команд ---------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "MAIL FROM:<a@example.com>",
        "RCPT TO:<b@example.com>",
        "DATA",
        "VRFY root",
        "EXPN staff",
        "AUTH PLAIN dGVzdA==",
        "RSET",
        "HELO x",
        "EHLO x\r\nMAIL FROM:<a@example.com>",  # «контрабанда» команди через CRLF
        "EHLO x\nRCPT TO:<b@example.com>",
    ],
)
def test_smtp_client_cannot_send_forbidden_commands(command: str) -> None:
    ours, server = socket.socketpair()
    try:
        talk = SmtpConversation(ours)
        with pytest.raises(ForbiddenAction):
            talk.send(command)
        server.setblocking(False)
        with pytest.raises(BlockingIOError):
            server.recv(100)  # жоден байт не пішов у мережу
        assert talk.sent == []
        talk.send("EHLO varta.invalid")  # дозволене — проходить
        server.setblocking(True)
        assert server.recv(100) == b"EHLO varta.invalid\r\n"
    finally:
        ours.close()
        server.close()


# --- мережевий шар: SMTP/AXFR лише з хостами з дозволу -----------------------------------------


@dataclass
class FakeProber:
    """Замість справжнього SMTP: лише запам'ятовує, з ким «говорили»."""

    calls: list[tuple[str, int, str]] = field(default_factory=list)

    def __call__(self, ip: str, port: int, server_name: str, timeout: float) -> SmtpResult:
        self.calls.append((ip, port, server_name))
        return SmtpResult(
            ok=True,
            banner=f"{server_name} ESMTP ready",
            banner_code=220,
            extensions=["PIPELINING", "STARTTLS"],
            starttls_offered=True,
            tls_ok=True,
            tls_version="TLSv1.3",
            tls_cipher="TLS_AES_128_GCM_SHA256",
            cert_der=make_cert(server_name, names=[server_name]),
            commands=["EHLO", "STARTTLS", "EHLO", "QUIT"],
        )


@dataclass
class FakeAxfr:
    calls: list[tuple[str, int, str]] = field(default_factory=list)

    def __call__(self, ip: str, port: int, zone: str, timeout: float) -> AxfrResult:
        self.calls.append((ip, port, zone))
        return AxfrResult("refused", error="відмова: REFUSED")


def make_guard(tmp_path: Path, intensity: Intensity = Intensity.DEEP) -> NetworkGuard:
    return NetworkGuard(
        stop=StopToken(),
        budget=RequestBudget(100),
        breaker=CircuitBreaker(),
        limiter=HostRateLimiter(50, 4),
        audit=AuditLog(tmp_path / "audit.jsonl"),
        permissions=StandardPolicy(PermitStore(tmp_path / "permits")),
        intensity=intensity,
    )


def mail_scope(domain: str = "example.com") -> Scope:
    return Scope.for_target(parse_web_target(domain, TargetKind.MAIL_DOMAIN))


def references() -> DnsReferences:
    refs = DnsReferences()
    refs.add_names("MX", ["10 mx1.example.com.", "20 mail.example.com.", "30 aspmx.l.google.com."])
    refs.add_names("NS", ["ns1.example.com.", "kate.ns.cloudflare.com."])
    for host, ip in {
        "mx1.example.com": "93.184.216.34",
        "mail.example.com": "93.184.216.35",
        "aspmx.l.google.com": "142.250.150.26",
        "ns1.example.com": "93.184.216.36",
        "kate.ns.cloudflare.com": "173.245.58.1",
        "rebind.example.com": "127.0.0.1",
    }.items():
        refs.add_addresses(host, [ip])
    refs.add_names("MX", ["40 rebind.example.com."])
    return refs


async def test_network_layer_refuses_smtp_to_hosts_outside_the_permit(tmp_path: Path) -> None:
    """Навіть якщо перевірка «забуде» про дозвіл, з'єднання не відкриється."""
    write_permit(tmp_path / "permits", targets=["example.com", "mx1.example.com"])
    guard = make_guard(tmp_path)
    prober = FakeProber()
    smtp = GuardedSmtp(
        mail_scope(), guard, references(), prober=prober, loopback_ports={"smtp": 2525}
    )
    cases: list[tuple[str, str, RequestReason, type[Exception]]] = [
        ("aspmx.l.google.com", "142.250.150.26", ACTIVE, OutOfScope),  # третя сторона
        ("mail.example.com", "93.184.216.35", ACTIVE, PermissionRequired),  # не в дозволі
        ("mx1.example.com", "93.184.216.34", PASSIVE, ForbiddenAction),  # не активний режим
        ("mx1.example.com", "93.184.216.99", ACTIVE, RequestRefused),  # IP не з DNS
        ("ns1.example.com", "93.184.216.36", ACTIVE, RequestRefused),  # NS, а не MX
        ("other.example.com", "93.184.216.34", ACTIVE, RequestRefused),  # не з MX-записів
        ("rebind.example.com", "127.0.0.1", ACTIVE, RequestRefused),  # публічне ім'я → loopback
    ]
    for host, ip, reason, error in cases:
        with pytest.raises(error):
            await smtp.probe(host, ip, reason)
    assert prober.calls == []  # жодного з'єднання
    result = await smtp.probe("mx1.example.com", "93.184.216.34", ACTIVE)
    # Дозволений хост — і лише стандартний порт 25 (2525 діє тільки для 127.0.0.1).
    assert prober.calls == [("93.184.216.34", 25, "mx1.example.com")]
    assert result.port == 25 and result.request_id > 0
    guard.audit.close()
    records = audit_records(tmp_path / "audit.jsonl")
    refused = [r for r in records if r["kind"] == "refused"]
    assert len(refused) == len(cases)
    assert {r["outcome"] for r in refused} >= {"out_of_scope", "no_permission", "not_active"}
    assert [r["target"] for r in records if r["kind"] == "smtp"] == ["mx1.example.com:25"]


async def test_network_layer_refuses_axfr_outside_the_permit(tmp_path: Path) -> None:
    write_permit(tmp_path / "permits", targets=["example.com", "ns1.example.com"])
    guard = make_guard(tmp_path)
    client = FakeAxfr()
    axfr = GuardedAxfr(mail_scope(), guard, references(), client=client)
    with pytest.raises(OutOfScope):
        await axfr.attempt("kate.ns.cloudflare.com", "173.245.58.1", "example.com", ACTIVE)
    with pytest.raises(RequestRefused):  # MX-хост, а не NS
        await axfr.attempt("mx1.example.com", "93.184.216.34", "example.com", ACTIVE)
    with pytest.raises(OutOfScope):  # чужа зона
        await axfr.attempt("ns1.example.com", "93.184.216.36", "example.net", ACTIVE)
    with pytest.raises(ForbiddenAction):
        await axfr.attempt("ns1.example.com", "93.184.216.36", "example.com", PASSIVE)
    assert client.calls == []
    result = await axfr.attempt("ns1.example.com", "93.184.216.36", "example.com", ACTIVE)
    assert client.calls == [("93.184.216.36", 53, "example.com")]
    assert result.status == "refused"
    guard.audit.close()


class FakeDirect:
    def __init__(self) -> None:
        self.calls: list[tuple[str, int, str, str]] = []

    async def query(self, ip: str, port: int, name: str, rdtype: str) -> DirectResult:
        self.calls.append((ip, port, name, rdtype))
        return DirectResult(
            "ok", ["ns1.example.com. hostmaster.example.com. 1 2 3 4 5"], None, True
        )


async def test_dns_metadata_and_direct_queries_follow_the_targets_own_records(
    tmp_path: Path,
) -> None:
    guard = make_guard(tmp_path)
    resolver = FakeResolver(
        {
            ("example.com", "MX"): ["10 aspmx.l.google.com."],
            ("example.com", "NS"): ["ns1.example.com."],
            ("aspmx.l.google.com", "A"): ["142.250.150.26"],
            ("ns1.example.com", "A"): ["93.184.216.36"],
            ("evil.example.net", "A"): ["203.0.113.5"],
            ("_report._dmarc.example.net", "TXT"): ["v=DMARC1"],
        }
    )
    direct = FakeDirect()
    dns = GuardedDns(mail_scope(), guard, resolver, direct=direct)
    # Довільне чуже ім'я — не можна: його не назвали записи цілі.
    with pytest.raises(OutOfScope):
        await dns.query("evil.example.net", "A", PASSIVE, public_metadata=True)
    with pytest.raises(OutOfScope):
        await dns.query("aspmx.l.google.com", "A", PASSIVE, public_metadata=True)
    assert resolver.queries == []
    # Після MX-запису цілі адреса її поштового сервера — публічні метадані.
    await dns.query("example.com", "MX", PASSIVE)
    answer = await dns.query("aspmx.l.google.com", "A", PASSIVE, public_metadata=True)
    assert answer.records == ["142.250.150.26"]
    # TXT стороннього імені (згода на DMARC-звіти) — завжди публічні метадані.
    assert (await dns.query("_report._dmarc.example.net", "TXT", PASSIVE, public_metadata=True)).ok
    # Прямі запити — лише NS-серверу цілі, на адресу з DNS і лише про зону цілі.
    await dns.query("example.com", "NS", PASSIVE)
    await dns.query("ns1.example.com", "A", PASSIVE)
    with pytest.raises(RequestRefused):  # MX-хост не є NS
        await dns.query_server(
            "aspmx.l.google.com", "142.250.150.26", "example.com", "SOA", PASSIVE
        )
    with pytest.raises(RequestRefused):  # адреса не з DNS
        await dns.query_server("ns1.example.com", "203.0.113.5", "example.com", "SOA", PASSIVE)
    with pytest.raises(OutOfScope):  # питання не про зону цілі
        await dns.query_server("ns1.example.com", "93.184.216.36", "example.net", "SOA", PASSIVE)
    assert direct.calls == []
    answer = await dns.query_server(
        "ns1.example.com", "93.184.216.36", "example.com", "SOA", PASSIVE
    )
    assert answer.authoritative and direct.calls == [("93.184.216.36", 53, "example.com", "SOA")]
    guard.audit.close()


# --- повний скан: дозвіл на окремі MX/NS --------------------------------------------------------


def permit_dns(domain: str = "example.com") -> FakeResolver:
    return FakeResolver(
        {
            (domain, "SOA"): [f"ns1.{domain}. hostmaster.{domain}. 1 7200 900 1209600 300"],
            (domain, "TXT"): ["v=spf1 mx include:_spf.google.com -all"],
            ("_spf.google.com", "TXT"): ["v=spf1 ip4:142.250.0.0/15 ~all"],
            (f"_dmarc.{domain}", "TXT"): [f"v=DMARC1; p=reject; rua=mailto:dmarc@{domain}"],
            (domain, "MX"): [
                f"10 mx1.{domain}.",
                f"20 mail.{domain}.",
                "30 aspmx.l.google.com.",
            ],
            (domain, "NS"): [f"ns1.{domain}.", "kate.ns.cloudflare.com."],
            (f"mx1.{domain}", "A"): ["93.184.216.34"],
            (f"mail.{domain}", "A"): ["93.184.216.35"],
            ("aspmx.l.google.com", "A"): ["142.250.150.26"],
            (f"ns1.{domain}", "A"): ["93.184.216.36"],
            ("kate.ns.cloudflare.com", "A"): ["173.245.58.1"],
        }
    )


async def test_smtp_and_axfr_only_for_hosts_listed_in_the_permit(
    tmp_path: Path, virtual_time: VirtualClock
) -> None:
    """Правило користувача до етапу 4: SMTP і AXFR — лише для хостів, явно вписаних у дозвіл.

    Дозвіл: example.com, mx1.example.com, ns1.example.com. MX: mx1 (у дозволі), mail (у зоні,
    але не в дозволі), aspmx.l.google.com (Google). NS: ns1 (у дозволі) і Cloudflare.
    """
    settings = Settings(
        reports_dir=tmp_path / "reports",
        permits_dir=tmp_path / "permits",
        loopback_ports={"smtp": 2525, "dns": 15353},  # для публічних адрес не діють
    )
    write_permit(
        settings.permits_dir, targets=["example.com", "mx1.example.com", "ns1.example.com"]
    )
    prober, axfr = FakeProber(), FakeAxfr()
    site = Site({})
    scanner = Scanner(
        settings,
        transport=site.transport,
        resolver=permit_dns(),
        confirm_resolver=permit_dns(),
        handshaker=FakeTls(),
        smtp_prober=prober,
        axfr_client=axfr,
    )
    plan = Planner(settings).build(
        ScanRequest(targets=["example.com"], kind=TargetKind.MAIL_DOMAIN, intensity=Intensity.DEEP)
    )
    assert plan.mode is Mode.SAFE_ACTIVE
    report = await scanner.run(plan)

    # З'єднання — рівно з тими хостами, що є в дозволі, і лише на стандартні порти.
    assert prober.calls == [("93.184.216.34", 25, "mx1.example.com")]
    assert axfr.calls == [("93.184.216.36", 53, "example.com")]
    assert site.requests == []  # пошта — жодного запиту до сайту

    smtp = check_result(report, "mail.smtp")
    assert f"MX aspmx.l.google.com: {THIRD_PARTY_NOTE} — SMTP не виконувався" in smtp.limits
    assert f"MX mail.example.com: {NOT_PERMITTED_NOTE} — SMTP не виконувався" in smtp.limits
    assert not any("mx1.example.com" in note for note in smtp.limits)
    zone = check_result(report, "dns.axfr")
    assert f"NS kate.ns.cloudflare.com: {THIRD_PARTY_NOTE} — AXFR не виконувався" in zone.limits

    # Примітка видна у звітах, а в аудит-лозі — жодного SMTP/AXFR до сторонніх хостів.
    assert report.report_dir is not None
    out = Path(report.report_dir)
    for name in ("report.json", "report.html"):
        assert THIRD_PARTY_NOTE in (out / name).read_text(encoding="utf-8")
    records = audit_records(out / "audit-log.jsonl")
    assert [r["target"] for r in records if r["kind"] == "smtp"] == ["mx1.example.com:25"]
    assert {r["kind"] for r in records if "aspmx" in str(r.get("target"))} == {"dns"}
    assert not any(r["kind"] in ("smtp", "axfr") and "cloudflare" in str(r) for r in records)


async def test_without_permit_mail_scan_is_passive_and_opens_no_connections(
    tmp_path: Path, virtual_time: VirtualClock
) -> None:
    settings = Settings(reports_dir=tmp_path / "reports", permits_dir=tmp_path / "permits")
    prober, axfr = FakeProber(), FakeAxfr()
    scanner = Scanner(
        settings,
        transport=Site({}).transport,
        resolver=permit_dns(),
        confirm_resolver=permit_dns(),
        smtp_prober=prober,
        axfr_client=axfr,
    )
    plan = Planner(settings).build(
        ScanRequest(targets=["example.com"], kind=TargetKind.MAIL_DOMAIN, intensity=Intensity.DEEP)
    )
    assert plan.mode is Mode.PASSIVE
    skipped = {c.id for c, _ in plan.targets[0].skipped}
    assert {"mail.smtp", "dns.axfr"} <= skipped
    report = await scanner.run(plan)
    assert prober.calls == [] and axfr.calls == []
    assert all(c.check_id not in ("mail.smtp", "dns.axfr") or not c.findings for c in report.checks)


# --- окремі перевірки на фейковому DNS ------------------------------------------------------------


async def test_mta_sts_policy_is_read_only_from_its_exact_url_without_redirects(
    settings: Settings,
) -> None:
    url = "https://mta-sts.example.com/.well-known/mta-sts.txt"
    scope = mail_scope()
    assert scope.allows_url(url)
    assert not scope.allows_url("https://mta-sts.example.com/admin")  # лише цей файл
    assert not Scope.for_target(parse_web_target("example.com")).allows_url(url)  # лише для пошти
    dns = FakeResolver(
        {("_mta-sts.example.com", "TXT"): ["v=STSv1; id=20261128"], **good_records()}
    )
    site = Site({url: (301, {"location": "https://elsewhere.example.net/policy.txt"}, "")})
    harness = ScanHarness(settings=settings, site=site, dns=dns, tls=FakeTls())
    report = await harness.run("example.com", kind=TargetKind.MAIL_DOMAIN)
    assert site.urls == [url]  # перенаправлення не виконувалось
    finding = next(f for f in report.all_findings() if f.code == "MAIL-MTASTS-INVALID")
    assert "перенаправленням 301" in json.dumps(finding.model_dump(mode="json"), ensure_ascii=False)


def good_records(domain: str = "example.com") -> dict[tuple[str, str], list[str] | str]:
    return {
        (domain, "SOA"): [f"ns1.{domain}. hostmaster.{domain}. 1 7200 900 1209600 300"],
        (domain, "TXT"): ["v=spf1 mx -all"],
        (f"_dmarc.{domain}", "TXT"): [f"v=DMARC1; p=reject; rua=mailto:dmarc@{domain}"],
        (domain, "MX"): [f"10 mx1.{domain}.", f"20 mx2.{domain}."],
        (f"mx1.{domain}", "A"): ["93.184.216.34"],
        (f"mx2.{domain}", "A"): ["93.184.217.34"],
    }


class DnssecFake(FakeResolver):
    """Резолвер з прапорцями DNSSEC. `mode`: valid | broken."""

    def __init__(self, records: dict[tuple[str, str], list[str] | str], mode: str) -> None:
        super().__init__(records)
        self.mode = mode

    async def resolve_ex(
        self, name: str, rdtype: str, *, dnssec: bool = False, checking_disabled: bool = False
    ) -> ResolveResult:
        status, records, _ = await self.resolve(name, rdtype)
        if self.mode == "broken" and not checking_disabled:
            return ResolveResult("error", [], "SERVFAIL")  # підпис не проходить перевірку
        return ResolveResult(status, records, None, authenticated=self.mode == "valid")


@pytest.mark.parametrize(
    ("mode", "dnskey", "expected"),
    [
        ("valid", "257 3 13 AAAA", set()),
        ("broken", "257 3 13 AAAA", {"DNS-DNSSEC-BROKEN"}),
        ("valid", "257 3 5 AAAA", {"DNS-DNSSEC-WEAK-ALGO"}),
    ],
)
async def test_dnssec_states(
    settings: Settings, mode: str, dnskey: str, expected: set[str]
) -> None:
    records = {
        **good_records(),
        ("example.com", "DS"): ["12345 13 2 ABCDEF"],
        ("example.com", "DNSKEY"): [dnskey],
    }
    dns = DnssecFake(records, mode)
    harness = ScanHarness(settings=settings, site=Site({}), dns=dns, tls=FakeTls())
    report = await harness.run("example.com", kind=TargetKind.MAIL_DOMAIN)
    result = check_result(report, "dns.dnssec")
    assert {f.code for f in result.findings} == expected
    if mode == "valid" and not expected:
        assert any("DNSSEC увімкнено" in g for g in result.good)


async def test_mail_scan_without_dnssec_records_reports_missing(settings: Settings) -> None:
    harness = ScanHarness(
        settings=settings, site=Site({}), dns=FakeResolver(good_records()), tls=FakeTls()
    )
    report = await harness.run("example.com", kind=TargetKind.MAIL_DOMAIN)
    found = {f.code: f for f in report.all_findings()}
    assert "DNS-DNSSEC-MISSING" in found and "MAIL-MX-SINGLE" not in found
    # SPF -all + DMARC p=reject — підробити не вийде: це «добре», а не знахідка.
    assert "MAIL-SPOOFABLE" not in found
    assert any("Підробити лист" in g for g in check_result(report, "mail.spoofing").good)


# --- розмовний режим і dry-run -----------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "перевір пошту домену example.com",
        "чи можна підробити лист від example.com",
        "перевір dns і dnssec example.com",
        "перевір SPF, DKIM і DMARC для example.com",
    ],
)
def test_conversation_understands_mail_requests(text: str) -> None:
    parsed = RuleBasedParser().parse(text)
    assert parsed.intent is Intent.SCAN
    assert parsed.targets == ["example.com"] and parsed.kind is TargetKind.MAIL_DOMAIN


def test_conversation_accepts_the_lab_mail_domain() -> None:
    parsed = RuleBasedParser().parse("перевір пошту lab.localhost глибоко")
    assert parsed.targets == ["lab.localhost"] and parsed.kind is TargetKind.MAIL_DOMAIN
    assert parsed.intensity is Intensity.DEEP


def test_dry_run_lists_smtp_and_axfr_and_promises_no_letters(settings: Settings) -> None:
    plan = Planner(settings).build(
        ScanRequest(
            targets=["lab.localhost"], kind=TargetKind.MAIL_DOMAIN, intensity=Intensity.DEEP
        )
    )
    assert plan.mode is Mode.SAFE_ACTIVE  # *.localhost — цей комп'ютер
    kinds = {planned.kind for _, planned in plan.planned_requests()}
    assert {"dns", "smtp", "axfr"} <= kinds
    text = plan.describe()
    assert "жодного листа не надсилаю" in text
    assert "mta-sts.lab.localhost/.well-known/mta-sts.txt" in text


# --- навчальний стенд lab/: справжні DNS і SMTP на 127.0.0.1 --------------------------------------


@dataclass
class Lab:
    primary: LabDnsServer
    secondary: LabDnsServer
    smtp: LabSmtpServer
    settings: Settings


def _self_signed_context(tmp_path: Path) -> ssl.SSLContext:
    key = ec.generate_private_key(ec.SECP256R1())
    der = make_cert("mail.lab.localhost", names=["mail.lab.localhost"], self_signed=True, key=key)
    cert_file, key_file = tmp_path / "lab-cert.pem", tmp_path / "lab-key.pem"
    cert_file.write_bytes(
        x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM)
    )
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    return context


async def start_lab(tmp_path: Path, *, tls: bool = False) -> Lab:
    records = lab_records()
    primary = LabDnsServer(LabDns(records), port=0)
    secondary = LabDnsServer(LabDns(records), port=0)
    smtp = LabSmtpServer(port=0, tls_context=_self_signed_context(tmp_path) if tls else None)
    p1, p2, ps = await primary.start(), await secondary.start(), await smtp.start()
    settings = Settings(
        reports_dir=tmp_path / "reports",
        permits_dir=tmp_path / "permits",
        dns_servers=[f"127.0.0.1:{p1}"],
        confirm_nameservers=[f"127.0.0.1:{p2}"],
        loopback_ports={"dns": p1, "smtp": ps},
    )
    return Lab(primary, secondary, smtp, settings)


@pytest.fixture
async def lab(tmp_path: Path) -> AsyncIterator[Lab]:
    running = await start_lab(tmp_path)
    yield running
    for server in (running.primary, running.secondary, running.smtp):
        await server.close()


async def lab_scan(lab: Lab) -> tuple[ScanReport, Site]:
    site = Site({})
    plan = Planner(lab.settings).build(
        ScanRequest(
            targets=["lab.localhost"], kind=TargetKind.MAIL_DOMAIN, intensity=Intensity.DEEP
        )
    )
    return await Scanner(lab.settings, transport=site.transport).run(plan), site


async def test_lab_mail_scan_finds_what_it_should(lab: Lab, virtual_time: VirtualClock) -> None:
    report, site = await lab_scan(lab)
    levels = {f.code: f.evidence_level for f in report.all_findings()}
    expected = {
        "MAIL-SPF-WEAK-ALL": EvidenceLevel.CONFIRMED,
        "MAIL-SPF-PTR": EvidenceLevel.CONFIRMED,
        "MAIL-DMARC-NONE": EvidenceLevel.CONFIRMED,
        "MAIL-DMARC-RUA-UNAUTHORIZED": EvidenceLevel.CONFIRMED,
        "MAIL-DKIM-SHORT-KEY": EvidenceLevel.CONFIRMED,
        "MAIL-DKIM-REVOKED": EvidenceLevel.CONFIRMED,
        "MAIL-MTASTS-MISSING": EvidenceLevel.CONFIRMED,
        "MAIL-TLSRPT-MISSING": EvidenceLevel.CONFIRMED,
        "MAIL-SPOOFABLE": EvidenceLevel.DETECTED,
        "MAIL-SMTP-NO-STARTTLS": EvidenceLevel.CONFIRMED,
        "MAIL-SMTP-BANNER-VERSION": EvidenceLevel.CONFIRMED,
        "DNS-CAA-MISSING": EvidenceLevel.CONFIRMED,
        "DNS-DNSSEC-MISSING": EvidenceLevel.CONFIRMED,
        "DNS-NS-SINGLE": EvidenceLevel.CONFIRMED,
        "DNS-AXFR-ALLOWED": EvidenceLevel.CONFIRMED,
        "DNS-DANGLING-CNAME": EvidenceLevel.DETECTED,  # кандидат на takeover — лише «Виявлено»
    }
    for code, level in expected.items():
        assert levels.get(code) is level, (code, levels.get(code))
    assert all(level is not EvidenceLevel.PROVEN for level in levels.values())
    spoof = next(f for f in report.all_findings() if f.code == "MAIL-SPOOFABLE")
    assert spoof.params["verdict"] == "так"
    # Пастки: робочий сторонній CNAME, CNAME у зоні, сторонній MX — не знахідки.
    dangling = [f.location for f in report.all_findings() if f.code == "DNS-DANGLING-CNAME"]
    assert dangling == ["shop.lab.localhost"]
    assert "MAIL-MX-DANGLING" not in levels and "MAIL-MX-SINGLE" not in levels
    smtp = check_result(report, "mail.smtp")
    assert f"MX mx.mailhost.test: {THIRD_PARTY_NOTE} — SMTP не виконувався" in smtp.limits
    # Нічого забороненого: лише EHLO і QUIT, одне з'єднання, жодного HTTP.
    assert lab.smtp.forbidden == {} and set(lab.smtp.commands) <= {"EHLO", "STARTTLS", "QUIT"}
    assert lab.smtp.connections == 1
    assert site.requests == []
    assert lab.primary.logic.stats["AXFR"] == 1
    assert report.requests_made <= report.request_budget


async def test_lab_axfr_records_are_counted_but_never_stored(
    lab: Lab, virtual_time: VirtualClock
) -> None:
    report, _ = await lab_scan(lab)
    finding = next(f for f in report.all_findings() if f.code == "DNS-AXFR-ALLOWED")
    # Кількість записів зони (MX має два значення); завершальний SOA передачі не рахується.
    zone_size = sum(len(v) for (name, _), v in lab_records().items() if name.endswith(ZONE))
    assert finding.params["records"] == str(zone_size)
    assert report.report_dir is not None
    out = Path(report.report_dir)
    for name in ("report.json", "report.html", "audit-log.jsonl"):
        text = (out / name).read_text(encoding="utf-8")
        assert AXFR_SECRET not in text and "10.13.37.5" not in text, name
    axfr = [r for r in audit_records(out / "audit-log.jsonl") if r["kind"] == "axfr"]
    assert len(axfr) == 1 and axfr[0]["records"] == zone_size


async def test_lab_starttls_with_self_signed_certificate(
    tmp_path: Path, virtual_time: VirtualClock
) -> None:
    lab = await start_lab(tmp_path, tls=True)
    try:
        report, _ = await lab_scan(lab)
    finally:
        for server in (lab.primary, lab.secondary, lab.smtp):
            await server.close()
    found = {f.code: f for f in report.all_findings()}
    assert "MAIL-SMTP-NO-STARTTLS" not in found
    problem = found["MAIL-SMTP-CERT-PROBLEM"]
    assert problem.evidence_level is EvidenceLevel.CONFIRMED
    assert "самопідписаний" in json.dumps(problem.params, ensure_ascii=False)
    assert lab.smtp.commands["STARTTLS"] == 1 and lab.smtp.forbidden == {}


# --- домен без MX: відсутні SPF/DMARC — порада, а не ризик --------------------------------------


async def test_missing_spf_and_dmarc_are_info_when_domain_has_no_mx(settings: Settings) -> None:
    records: dict[tuple[str, str], list[str] | str] = {
        ("example.com", "SOA"): ["ns1.example.com. hostmaster.example.com. 1 7200 900 1209600 300"]
    }
    harness = ScanHarness(
        settings=settings, site=Site({}), dns=FakeResolver(records), tls=FakeTls()
    )
    report = await harness.run("example.com", kind=TargetKind.MAIL_DOMAIN)
    codes = {f.code: f for f in report.all_findings()}
    assert codes["MAIL-SPF-MISSING"].severity is Severity.INFO
    assert codes["MAIL-DMARC-MISSING"].severity is Severity.INFO


async def test_missing_spf_and_dmarc_keep_severity_when_domain_has_mx(settings: Settings) -> None:
    records: dict[tuple[str, str], list[str] | str] = {
        ("example.com", "SOA"): ["ns1.example.com. hostmaster.example.com. 1 7200 900 1209600 300"],
        ("example.com", "MX"): ["10 mx1.example.com."],
        ("mx1.example.com", "A"): ["93.184.216.34"],
    }
    harness = ScanHarness(
        settings=settings, site=Site({}), dns=FakeResolver(records), tls=FakeTls()
    )
    report = await harness.run("example.com", kind=TargetKind.MAIL_DOMAIN)
    codes = {f.code: f for f in report.all_findings()}
    assert codes["MAIL-SPF-MISSING"].severity is not Severity.INFO
    assert codes["MAIL-DMARC-MISSING"].severity is not Severity.INFO


async def test_mx_timeout_is_not_treated_as_no_mail(settings: Settings) -> None:
    records: dict[tuple[str, str], list[str] | str] = {
        ("example.com", "SOA"): ["ns1.example.com. hostmaster.example.com. 1 7200 900 1209600 300"],
        ("example.com", "MX"): "timeout",
    }
    harness = ScanHarness(
        settings=settings, site=Site({}), dns=FakeResolver(records), tls=FakeTls()
    )
    report = await harness.run("example.com", kind=TargetKind.MAIL_DOMAIN)
    spf = [f for f in report.all_findings() if f.code == "MAIL-SPF-MISSING"]
    assert not spf or spf[0].severity is not Severity.INFO
