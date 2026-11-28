"""Спроба передачі зони (AXFR) — лише факт «дозволено/ні» і кількість записів.

Безпечний доказ: сервер або відмовляє (REFUSED, обрив з'єднання) — це норма, або починає
віддавати зону. Записи ми лише ЛІЧИМО на льоту: жоден запис не зберігається, не пишеться в
аудит-лог чи звіт і не показується — навіть імена. Після `MAX_AXFR_RECORDS` записів з'єднання
розривається, щоб не тягнути велику зону (захист цілі від зайвого навантаження).
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Literal

import dns.exception
import dns.query
import dns.xfr

from sec_auditor.core.errors import OutOfScope
from sec_auditor.core.scope import Scope
from sec_auditor.net.addr import service_port
from sec_auditor.net.base import NetworkGuard, RequestReason
from sec_auditor.net.dns import DnsReferences
from sec_auditor.net.service import admit_service
from sec_auditor.targets import normalize_host

MAX_AXFR_RECORDS = 5000
AxfrStatus = Literal["allowed", "refused", "timeout", "error"]


@dataclass(frozen=True)
class AxfrResult:
    status: AxfrStatus
    records: int = 0  # скільки записів сервер почав віддавати (самі записи не зберігаються)
    truncated: bool = False  # зупинились на MAX_AXFR_RECORDS
    error: str | None = None
    request_id: int = 0

    @property
    def allowed(self) -> bool:
        return self.status == "allowed"

    @property
    def source(self) -> str:
        return f"axfr#{self.request_id}"


AxfrClient = Callable[[str, int, str, float], AxfrResult]


def blocking_axfr(ip: str, port: int, zone: str, timeout: float) -> AxfrResult:
    """Блокуючий AXFR через TCP (у окремому потоці). Рахує записи, нічого не зберігає."""
    count = 0
    try:
        for message in dns.query.xfr(
            ip, zone, port=port, timeout=timeout, lifetime=timeout * 3, relativize=False
        ):
            count += sum(len(rrset) for rrset in message.answer)
            del message  # повідомлення одразу відкидаємо: зберігається лише лічильник
            if count >= MAX_AXFR_RECORDS:
                return AxfrResult("allowed", count, truncated=True)
    except dns.xfr.TransferError as exc:
        return AxfrResult("refused", error=f"відмова: {exc.rcode!s}" if exc.rcode else str(exc))
    except dns.exception.Timeout:
        return AxfrResult("timeout", error="сервер не відповів вчасно")
    except (EOFError, ConnectionError):
        return AxfrResult("refused", error="сервер закрив з'єднання")
    except dns.exception.FormError as exc:
        return AxfrResult("refused", error=f"некоректна відповідь: {exc}")
    except (OSError, dns.exception.DNSException) as exc:
        return AxfrResult("error", error=str(exc) or type(exc).__name__)
    if count == 0:
        return AxfrResult("refused", error="порожня відповідь")
    # Передача зони починається й закінчується SOA-записом — другий SOA не рахуємо.
    return AxfrResult("allowed", max(count - 1, 1))


class GuardedAxfr:
    def __init__(
        self,
        scope: Scope,
        guard: NetworkGuard,
        references: DnsReferences,
        *,
        client: AxfrClient = blocking_axfr,
        timeout: float = 10.0,
        loopback_ports: dict[str, int] | None = None,
    ) -> None:
        self._scope = scope
        self._guard = guard
        self._references = references
        self._client = client
        self._timeout = timeout
        self._ports = loopback_ports or {}

    async def attempt(self, server: str, ip: str, zone: str, reason: RequestReason) -> AxfrResult:
        zone = normalize_host(zone)
        port = service_port("dns", ip, self._ports)
        what = f"AXFR {zone} @ {server} ({ip}):{port}"
        if not self._scope.allows_dns_name(zone):
            self._guard.audit.record(
                "refused",
                net="axfr",
                target=what,
                check=reason.check_id,
                why=reason.why,
                mode=reason.mode.value,
                outcome="out_of_scope",
            )
            raise OutOfScope(f"{what}: зона не належить цілі — запит не надіслано")
        admit_service(
            self._scope,
            self._guard,
            self._references,
            kind="axfr",
            host=server,
            ip=ip,
            what=what,
            reason=reason,
        )
        async with self._guard.limiter.slot(server):
            self._guard.stop.check()
            started = time.perf_counter()
            result = await asyncio.to_thread(self._client, ip, port, zone, self._timeout)
        elapsed = time.perf_counter() - started
        self._guard.breaker.record(server, ok=result.status != "timeout", latency_s=elapsed)
        rid = self._guard.audit.record(
            "axfr",
            method="AXFR",
            target=zone,
            server=f"{server} ({ip}):{port}",
            check=reason.check_id,
            why=reason.why,
            mode=reason.mode.value,
            outcome=result.status,
            records=result.records,  # лише кількість — самих записів немає ніде
            truncated=result.truncated,
            duration_ms=int(elapsed * 1000),
        )
        return replace(result, request_id=rid)
