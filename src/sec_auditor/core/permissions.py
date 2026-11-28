"""Політика дозволів: чи можна виконувати SAFE-ACTIVE запити до хоста.

В етапі 0 є лише `PassiveOnlyPolicy` — активні запити заборонені завжди.
В етапі 1 з'явиться політика на основі записаних письмових дозволів (`Authorization`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class PermissionDecision:
    allowed: bool
    reason: str  # людське пояснення: чому так чи ні
    authorization_id: str | None = None


class PermissionPolicy(Protocol):
    def check_active(self, host: str) -> PermissionDecision: ...


class PassiveOnlyPolicy:
    """Жодних активних запитів. Типова політика, якщо дозволу немає."""

    def check_active(self, host: str) -> PermissionDecision:
        return PermissionDecision(
            allowed=False,
            reason=(
                f"Для активних перевірок {host} потрібен записаний письмовий дозвіл власника. "
                "Додай його через «Дозволи → Додати дозвіл» або `audit permit add`."
            ),
        )
