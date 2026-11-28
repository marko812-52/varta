"""DNS-клієнт з етичними запобіжниками.

`Resolver` — протокол: справжній резолвер (dnspython) або `FakeResolver` у тестах.
Запити дозволені лише для імен у DNS-зоні цілі. Винятки — публічні метадані, які звичайний
поштовий сервер теж читає, і жоден з них не звертається до сторонніх серверів напряму:

* TXT сторонніх доменів — для розгортання SPF `include:`, DMARC організаційного домену й
  запису-згоди на зовнішні звіти DMARC (`public_metadata=True`);
* A/AAAA лише тих сторонніх імен, на які вказують ВЛАСНІ записи цілі (MX, NS, CNAME) — щоб
  дізнатися адресу її поштового чи DNS-сервера. Довільне чуже ім'я так запитати не можна:
  `DnsReferences` пам'ятає, які імена назвали записи цілі.

Прямі запити до DNS-серверів цілі (`query_server`) — це те саме, що робить будь-який
рекурсивний резолвер: питання лише про зону цілі, лише до її власних NS-серверів.
Усе пишеться в аудит-лог.
"""

from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass, field
from typing import Literal, Protocol, runtime_checkable

import dns.asyncquery
import dns.asyncresolver
import dns.exception
import dns.flags
import dns.message
import dns.nameserver
import dns.rcode
import dns.rdatatype
import dns.resolver

from sec_auditor.core.errors import OutOfScope, RequestRefused
from sec_auditor.core.scope import Scope
from sec_auditor.net.addr import address_fits, service_port
from sec_auditor.net.base import NetworkGuard, RequestReason
from sec_auditor.targets import normalize_host

DnsStatus = Literal["ok", "nxdomain", "nodata", "timeout", "error"]
# Публічні метадані: TXT — для будь-якого імені; A/AAAA — лише для імен із записів цілі.
PUBLIC_METADATA_TYPES = frozenset({"TXT", "A", "AAAA"})
REFERENCE_TYPES = frozenset({"MX", "NS", "CNAME"})  # записи, що «називають» інші хости
ADDRESS_TYPES = frozenset({"A", "AAAA"})


def parse_server(text: str) -> tuple[str, int]:
    """`1.1.1.1`, `127.0.0.1:15353`, `[::1]:15353` → (IP, порт). Лише IP-адреси, не імена."""
    raw = text.strip()
    port = 53
    if raw.startswith("["):
        host, _, rest = raw[1:].partition("]")
        if rest:
            if not rest.startswith(":"):
                raise ValueError(f"Некоректна адреса DNS-сервера: {text}")
            port = int(rest[1:])
    elif raw.count(":") == 1:
        host, _, port_text = raw.partition(":")
        port = int(port_text)
    else:
        host = raw
    ipaddress.ip_address(host)  # кидає ValueError для імен — DNS-сервер задається лише IP
    if not 1 <= port <= 65535:
        raise ValueError(f"Некоректний порт DNS-сервера: {text}")
    return host, port


def record_target(rdtype: str, record: str) -> str | None:
    """Ім'я хоста, на яке вказує запис: `10 mx.example.com.` → `mx.example.com`."""
    parts = record.split()
    if not parts:
        return None
    value = parts[-1] if rdtype == "MX" else parts[0]
    value = value.rstrip(".").lower()
    return value or None


@dataclass
class DnsReferences:
    """Що «назвали» власні записи цілі: імена хостів (MX/NS/CNAME) і їхні адреси.

    Мережевий шар дозволяє A/AAAA стороннього імені й з'єднання SMTP/AXFR лише з цими
    іменами та адресами — так перевірка не може звернутися до довільного чужого сервера.
    """

    names: set[str] = field(default_factory=set)
    addresses: dict[str, set[str]] = field(default_factory=dict)
    # Хто ким названий: {"MX": {...}, "NS": {...}}. SMTP — лише до MX, AXFR і прямі DNS — до NS.
    roles: dict[str, set[str]] = field(default_factory=dict)

    def add_names(self, rdtype: str, records: list[str]) -> None:
        for record in records:
            target = record_target(rdtype, record)
            if target and target != ".":
                self.names.add(target)
                self.roles.setdefault(rdtype.upper(), set()).add(target)

    def named_as(self, host: str, rdtype: str) -> bool:
        return normalize_host(host) in self.roles.get(rdtype.upper(), set())

    def add_addresses(self, host: str, records: list[str]) -> None:
        for record in records:
            try:
                ip = str(ipaddress.ip_address(record.strip()))
            except ValueError:
                continue
            self.addresses.setdefault(host, set()).add(ip)

    def knows_address(self, host: str, ip: str) -> bool:
        return ip in self.addresses.get(normalize_host(host), set())


@dataclass
class DnsAnswer:
    name: str
    rdtype: str
    status: DnsStatus
    records: list[str] = field(default_factory=list)
    request_id: int = 0
    via: str = "primary"
    error: str | None = None
    # Прапорець AD (дані перевірено DNSSEC-валідатором резолвера); None — не запитувалось.
    authenticated: bool | None = None
    # Для прямих запитів до сервера зони: чи відповідь авторитетна (AA) і код відповіді.
    authoritative: bool | None = None
    rcode: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    @property
    def authoritative_empty(self) -> bool:
        """Відповідь «такого запису немає» — це теж надійне спостереження."""
        return self.status in ("nxdomain", "nodata")

    @property
    def source(self) -> str:
        return f"dns:{self.via}#{self.request_id}"


@dataclass(frozen=True)
class ResolveResult:
    status: DnsStatus
    records: list[str]
    error: str | None = None
    authenticated: bool | None = None


class Resolver(Protocol):
    async def resolve(self, name: str, rdtype: str) -> tuple[DnsStatus, list[str], str | None]: ...


@runtime_checkable
class DnssecResolver(Protocol):
    """Резолвер, що вміє DNSSEC-прапорці (DO, CD) і повертає AD. FakeResolver може не вміти."""

    async def resolve_ex(
        self, name: str, rdtype: str, *, dnssec: bool = False, checking_disabled: bool = False
    ) -> ResolveResult: ...


@dataclass(frozen=True)
class DirectResult:
    status: DnsStatus
    records: list[str]
    error: str | None = None
    authoritative: bool = False
    rcode: str = "NOERROR"


class DirectQuerier(Protocol):
    """Один запит напряму до конкретного DNS-сервера (без рекурсії)."""

    async def query(self, ip: str, port: int, name: str, rdtype: str) -> DirectResult: ...


def _nameservers(servers: list[str]) -> list[dns.nameserver.Nameserver]:
    result: list[dns.nameserver.Nameserver] = []
    for server in servers:
        ip, port = parse_server(server)
        result.append(dns.nameserver.Do53Nameserver(ip, port))
    return result


class SystemResolver:
    """Резолвер dnspython. `nameservers=None` — системні DNS-сервери; інакше `IP[:порт]`."""

    def __init__(
        self, nameservers: list[str] | None = None, timeout: float = 3.0, lifetime: float = 5.0
    ) -> None:
        self._nameservers = nameservers
        self._timeout = timeout
        self._lifetime = lifetime
        self._variants: dict[tuple[bool, bool], dns.asyncresolver.Resolver] = {}
        self._resolver = self._variant(False, False)

    def _variant(self, dnssec: bool, checking_disabled: bool) -> dns.asyncresolver.Resolver:
        key = (dnssec, checking_disabled)
        if key not in self._variants:
            resolver = dns.asyncresolver.Resolver(configure=self._nameservers is None)
            if self._nameservers is not None:
                resolver.nameservers = _nameservers(self._nameservers)
            resolver.timeout = self._timeout
            resolver.lifetime = self._lifetime
            if dnssec or checking_disabled:
                # DO — «покажи DNSSEC-підписи»; AD у запиті — «скажи, чи ти їх перевірив»
                # (RFC 6840 §5.7); CD — «не перевіряй» (щоб відрізнити зламаний DNSSEC від
                # недоступного сервера).
                resolver.use_edns(0, dns.flags.DO, 1232)
                flags = dns.flags.RD | dns.flags.AD
                if checking_disabled:
                    flags |= dns.flags.CD
                resolver.flags = flags
            self._variants[key] = resolver
        return self._variants[key]

    async def resolve(self, name: str, rdtype: str) -> tuple[DnsStatus, list[str], str | None]:
        result = await self.resolve_ex(name, rdtype)
        return result.status, result.records, result.error

    async def resolve_ex(
        self, name: str, rdtype: str, *, dnssec: bool = False, checking_disabled: bool = False
    ) -> ResolveResult:
        resolver = self._variant(dnssec, checking_disabled)
        try:
            answer = await resolver.resolve(name, rdtype)
        except dns.resolver.NXDOMAIN:
            return ResolveResult("nxdomain", [])
        except dns.resolver.NoAnswer:
            return ResolveResult("nodata", [])
        except dns.exception.Timeout:
            return ResolveResult("timeout", [], "DNS-сервер не відповів вчасно")
        except dns.resolver.NoNameservers:
            # Усі сервери відповіли SERVFAIL (часто — зламаний DNSSEC) або відмовили.
            return ResolveResult("error", [], "SERVFAIL")
        except dns.exception.DNSException as exc:
            return ResolveResult("error", [], str(exc) or type(exc).__name__)
        records: list[str] = []
        for rdata in answer:
            if rdtype.upper() == "TXT":
                # TXT-запис може складатися з кількох рядків по 255 байт — склеюємо.
                records.append(b"".join(rdata.strings).decode("utf-8", errors="replace"))
            else:
                records.append(rdata.to_text())
        authenticated = bool(answer.response.flags & dns.flags.AD) if dnssec else None
        return ResolveResult("ok", records, None, authenticated)


class SystemDirectQuerier:
    """Пряме питання до сервера зони: UDP, при обрізаній відповіді — TCP. Без рекурсії (RD=0)."""

    def __init__(self, timeout: float = 3.0) -> None:
        self._timeout = timeout

    async def query(self, ip: str, port: int, name: str, rdtype: str) -> DirectResult:
        message = dns.message.make_query(name, rdtype)
        message.flags &= ~dns.flags.RD  # питаємо сервер як авторитетний, а не як резолвер
        try:
            response, _ = await dns.asyncquery.udp_with_fallback(
                message, ip, timeout=self._timeout, port=port
            )
        except dns.exception.Timeout:
            return DirectResult("timeout", [], "сервер не відповів вчасно")
        except (OSError, dns.exception.DNSException) as exc:
            return DirectResult("error", [], str(exc) or type(exc).__name__)
        rcode = dns.rcode.to_text(response.rcode())
        wanted = dns.rdatatype.from_text(rdtype)
        records = [
            rdata.to_text()
            for rrset in response.answer
            if rrset.rdtype == wanted
            for rdata in rrset
        ]
        authoritative = bool(response.flags & dns.flags.AA)
        status: DnsStatus
        if records:
            status = "ok"
        elif rcode == "NXDOMAIN":
            status = "nxdomain"
        elif rcode == "NOERROR":
            status = "nodata"
        else:
            status = "error"
        return DirectResult(
            status, records, None if status != "error" else rcode, authoritative, rcode
        )


class GuardedDns:
    def __init__(
        self,
        scope: Scope,
        guard: NetworkGuard,
        resolver: Resolver,
        confirm_resolver: Resolver | None = None,
        *,
        direct: DirectQuerier | None = None,
        references: DnsReferences | None = None,
        loopback_ports: dict[str, int] | None = None,
    ) -> None:
        self._scope = scope
        self._guard = guard
        self._resolvers: dict[str, Resolver] = {"primary": resolver}
        if confirm_resolver is not None:
            self._resolvers["secondary"] = confirm_resolver
        self._direct = direct
        self.references = references if references is not None else DnsReferences()
        self._ports = loopback_ports or {}

    @property
    def has_secondary(self) -> bool:
        return "secondary" in self._resolvers

    @property
    def has_direct(self) -> bool:
        return self._direct is not None

    def supports_dnssec(self, via: str = "primary") -> bool:
        resolver = self._resolvers.get(via) or self._resolvers["primary"]
        return isinstance(resolver, DnssecResolver)

    def _metadata_allowed(self, name: str, rdtype: str) -> bool:
        if rdtype == "TXT":
            return True
        return rdtype in ADDRESS_TYPES and name in self.references.names

    async def query(
        self,
        name: str,
        rdtype: str,
        reason: RequestReason,
        *,
        public_metadata: bool = False,
        via: str = "primary",
        dnssec: bool = False,
        checking_disabled: bool = False,
    ) -> DnsAnswer:
        name = normalize_host(name)
        rdtype = rdtype.upper()
        own_zone = self._scope.allows_dns_name(name)
        in_scope = own_zone or (
            public_metadata
            and rdtype in PUBLIC_METADATA_TYPES
            and self._metadata_allowed(name, rdtype)
        )
        self._guard.admit(
            kind="dns", host=name, what=f"DNS {rdtype} {name}", reason=reason, in_scope=in_scope
        )
        resolver = self._resolvers.get(via) or self._resolvers["primary"]
        started = time.perf_counter()
        authenticated: bool | None = None
        if (dnssec or checking_disabled) and isinstance(resolver, DnssecResolver):
            result = await resolver.resolve_ex(
                name, rdtype, dnssec=dnssec, checking_disabled=checking_disabled
            )
            status, records, error = result.status, result.records, result.error
            authenticated = result.authenticated
        else:
            status, records, error = await resolver.resolve(name, rdtype)
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        if status == "ok":
            if own_zone and rdtype in REFERENCE_TYPES:
                self.references.add_names(rdtype, records)
            if rdtype in ADDRESS_TYPES and (own_zone or name in self.references.names):
                self.references.add_addresses(name, records)
        rid = self._guard.audit.record(
            "dns",
            method=rdtype,
            target=name,
            check=reason.check_id,
            why=reason.why,
            mode=reason.mode.value,
            outcome=status,
            records=len(records),
            via=via,
            flags=("DO" if dnssec else "") + ("CD" if checking_disabled else "") or None,
            duration_ms=elapsed_ms,
        )
        return DnsAnswer(name, rdtype, status, records, rid, via, error, authenticated)

    async def query_server(
        self, server: str, ip: str, name: str, rdtype: str, reason: RequestReason
    ) -> DnsAnswer:
        """Питання про зону цілі напряму її власному NS-серверу (`server` з NS-записів цілі)."""
        if self._direct is None:
            raise RequestRefused("прямі DNS-запити в цьому запуску вимкнено")
        server = normalize_host(server)
        name = normalize_host(name)
        rdtype = rdtype.upper()
        what = f"DNS {rdtype} {name} @ {server} ({ip})"
        if not self._scope.allows_dns_name(name):
            self._refuse(what, reason, "out_of_scope")
            raise OutOfScope(f"{what}: питання не про зону цілі — запит не надіслано")
        if not self.references.named_as(server, "NS"):
            self._refuse(what, reason, "not_referenced")
            raise RequestRefused(f"{what}: сервер не названо в NS-записах цілі")
        if not self.references.knows_address(server, ip) or not address_fits(server, ip):
            self._refuse(what, reason, "address_mismatch")
            raise RequestRefused(f"{what}: адресу не отримано з DNS цього сервера")
        self._guard.admit(kind="dns", host=server, what=what, reason=reason, in_scope=True)
        port = service_port("dns", ip, self._ports)
        started = time.perf_counter()
        async with self._guard.limiter.slot(server):
            self._guard.stop.check()
            result = await self._direct.query(ip, port, name, rdtype)
        elapsed = time.perf_counter() - started
        self._guard.breaker.record(server, ok=result.status != "timeout", latency_s=elapsed)
        rid = self._guard.audit.record(
            "dns",
            method=rdtype,
            target=name,
            server=f"{server} ({ip}):{port}",
            check=reason.check_id,
            why=reason.why,
            mode=reason.mode.value,
            outcome=result.status,
            rcode=result.rcode,
            aa=result.authoritative,
            records=len(result.records),
            via="direct",
            duration_ms=int(elapsed * 1000),
        )
        return DnsAnswer(
            name,
            rdtype,
            result.status,
            list(result.records),
            rid,
            "direct",
            result.error,
            authoritative=result.authoritative,
            rcode=result.rcode,
        )

    def _refuse(self, what: str, reason: RequestReason, outcome: str) -> None:
        self._guard.audit.record(
            "refused",
            net="dns",
            target=what,
            check=reason.check_id,
            why=reason.why,
            mode=reason.mode.value,
            outcome=outcome,
        )
