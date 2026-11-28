"""Спільний «пропускний пункт» для HTTP, DNS і TLS.

Порядок перевірок перед кожним запитом:
1. чи не натиснули «Зупинити» / чи не вийшов час;
2. чи ціль у scope (інакше — відмова й запис у аудит-лог);
3. для SAFE-ACTIVE — чи є чинний дозвіл саме на цей хост, шлях і інтенсивність
   (політику питаємо щоразу: відкликаний посеред скану дозвіл діє миттєво);
4. чи не «вибило запобіжник» (circuit breaker);
5. чи лишився бюджет запитів.
Лише після цього запит фізично надсилається.
"""

from __future__ import annotations

from dataclasses import dataclass

from sec_auditor.core.auditlog import AuditLog
from sec_auditor.core.errors import OutOfScope, PermissionRequired
from sec_auditor.core.guard import CircuitBreaker, HostRateLimiter, RequestBudget, StopToken
from sec_auditor.core.permissions import PermissionDecision, PermissionPolicy
from sec_auditor.models import Intensity, Mode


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
    intensity: Intensity = Intensity.STANDARD  # інтенсивність скану — частина меж дозволу

    def admit(
        self,
        *,
        kind: str,
        host: str,
        what: str,
        reason: RequestReason,
        in_scope: bool,
        path: str | None = None,
    ) -> PermissionDecision | None:
        """Пропускає запит або кидає виняток. Нічого не надсилає сам.

        Для активного запиту повертає рішення політики (щоб записати в аудит-лог, яким
        дозволом він покритий), для пасивного — None.
        """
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
        decision: PermissionDecision | None = None
        if reason.mode is Mode.SAFE_ACTIVE:
            decision = self.permissions.check_active(host, intensity=self.intensity, path=path)
            if not decision.allowed:
                self.audit.record(
                    "refused",
                    net=kind,
                    target=what,
                    check=reason.check_id,
                    why=reason.why,
                    mode=reason.mode.value,
                    outcome="no_permission",
                    detail=decision.reason,
                )
                raise PermissionRequired(decision.reason)
        self.breaker.check(host)
        self.budget.consume()
        return decision
