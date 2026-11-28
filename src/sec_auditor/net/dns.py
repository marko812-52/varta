"""DNS-клієнт з етичними запобіжниками.

`Resolver` — протокол: справжній резолвер (dnspython) або `FakeResolver` у тестах.
Запити дозволені лише для імен у DNS-зоні цілі. Виняток — TXT-записи сторонніх доменів
для розгортання SPF `include:` (це публічні метадані, а не сканування третьої сторони);
такі запити позначаються `public_metadata=True` і теж пишуться в аудит-лог.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Literal, Protocol

import dns.asyncresolver
import dns.exception
import dns.resolver

from sec_auditor.core.scope import Scope
from sec_auditor.net.base import NetworkGuard, RequestReason
from sec_auditor.targets import normalize_host

DnsStatus = Literal["ok", "nxdomain", "nodata", "timeout", "error"]
PUBLIC_METADATA_TYPES = frozenset({"TXT"})


@dataclass
class DnsAnswer:
    name: str
    rdtype: str
    status: DnsStatus
    records: list[str] = field(default_factory=list)
    request_id: int = 0
    via: str = "primary"
    error: str | None = None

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


class Resolver(Protocol):
    async def resolve(self, name: str, rdtype: str) -> tuple[DnsStatus, list[str], str | None]: ...


class SystemResolver:
    """Резолвер dnspython. `nameservers=None` — системні DNS-сервери."""

    def __init__(
        self, nameservers: list[str] | None = None, timeout: float = 3.0, lifetime: float = 5.0
    ) -> None:
        self._resolver = dns.asyncresolver.Resolver(configure=nameservers is None)
        if nameservers is not None:
            self._resolver.nameservers = nameservers
        self._resolver.timeout = timeout
        self._resolver.lifetime = lifetime

    async def resolve(self, name: str, rdtype: str) -> tuple[DnsStatus, list[str], str | None]:
        try:
            answer = await self._resolver.resolve(name, rdtype)
        except dns.resolver.NXDOMAIN:
            return "nxdomain", [], None
        except dns.resolver.NoAnswer:
            return "nodata", [], None
        except dns.exception.Timeout:
            return "timeout", [], "DNS-сервер не відповів вчасно"
        except dns.exception.DNSException as exc:
            return "error", [], str(exc) or type(exc).__name__
        records: list[str] = []
        for rdata in answer:
            if rdtype.upper() == "TXT":
                # TXT-запис може складатися з кількох рядків по 255 байт — склеюємо.
                records.append(b"".join(rdata.strings).decode("utf-8", errors="replace"))
            else:
                records.append(rdata.to_text())
        return "ok", records, None


class GuardedDns:
    def __init__(
        self,
        scope: Scope,
        guard: NetworkGuard,
        resolver: Resolver,
        confirm_resolver: Resolver | None = None,
    ) -> None:
        self._scope = scope
        self._guard = guard
        self._resolvers: dict[str, Resolver] = {"primary": resolver}
        if confirm_resolver is not None:
            self._resolvers["secondary"] = confirm_resolver

    @property
    def has_secondary(self) -> bool:
        return "secondary" in self._resolvers

    async def query(
        self,
        name: str,
        rdtype: str,
        reason: RequestReason,
        *,
        public_metadata: bool = False,
        via: str = "primary",
    ) -> DnsAnswer:
        name = normalize_host(name)
        rdtype = rdtype.upper()
        in_scope = self._scope.allows_dns_name(name) or (
            public_metadata and rdtype in PUBLIC_METADATA_TYPES
        )
        self._guard.admit(
            kind="dns", host=name, what=f"DNS {rdtype} {name}", reason=reason, in_scope=in_scope
        )
        resolver = self._resolvers.get(via) or self._resolvers["primary"]
        started = time.perf_counter()
        status, records, error = await resolver.resolve(name, rdtype)
        elapsed_ms = int((time.perf_counter() - started) * 1000)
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
            duration_ms=elapsed_ms,
        )
        return DnsAnswer(name, rdtype, status, records, rid, via, error)
