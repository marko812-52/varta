"""Спільний «пропускний пункт» для HTTP, DNS і TLS.

Порядок перевірок перед кожним запитом:
1. чи не натиснули «Зупинити» / чи не вийшов час;
2. чи ціль у scope (інакше — відмова й запис у аудит-лог);
3. для SAFE-ACTIVE — чи є записаний дозвіл саме на цей хост;
4. чи не «вибило запобіжник» (circuit breaker);
5. чи лишився бюджет запитів.
Лише після цього запит фізично надсилається.
"""

from __future__ import annotations

from dataclasses import dataclass

from sec_auditor.core.auditlog import AuditLog
from sec_auditor.core.errors import OutOfScope, PermissionRequired
from sec_auditor.core.guard import CircuitBreaker, HostRateLimiter, RequestBudget, StopToken
from sec_auditor.core.permissions import PermissionPolicy
from sec_auditor.models import Mode


@dataclass(frozen=True)
class RequestReason:
    """Навіщо робимо запит. Потрапляє в аудит-лог і на екран «Хід перевірки»."""

    check_id: str
    why: str
    mode: Mode = Mode.PASSIVE


@dataclass
class NetworkGuard:
    stop: StopToken
    budget: RequestBudget
    breaker: CircuitBreaker
    limiter: HostRateLimiter
    audit: AuditLog
    permissions: PermissionPolicy

    def admit(
        self, *, kind: str, host: str, what: str, reason: RequestReason, in_scope: bool
    ) -> None:
        """Пропускає запит або кидає виняток. Нічого не надсилає сам."""
        self.stop.check()
        if not in_scope:
            self.audit.record(
                "refused",
                net=kind,
                target=what,
                check=reason.check_id,
                why=reason.why,
                mode=reason.mode.value,
                outcome="out_of_scope",
            )
            raise OutOfScope(f"{what}: поза межами дозволеного (scope) — запит не надіслано")
        if reason.mode is Mode.SAFE_ACTIVE:
            decision = self.permissions.check_active(host)
            if not decision.allowed:
                self.audit.record(
                    "refused",
                    net=kind,
                    target=what,
                    check=reason.check_id,
                    why=reason.why,
                    mode=reason.mode.value,
                    outcome="no_permission",
                )
                raise PermissionRequired(decision.reason)
        self.breaker.check(host)
        self.budget.consume()
