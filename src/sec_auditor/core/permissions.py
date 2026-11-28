"""Політика дозволів: чи можна виконувати SAFE-ACTIVE запити до хоста.

Політику питають ДВІЧІ:
* планувальник — щоб вирішити, чи вмикати активні перевірки взагалі;
* мережевий шар (`NetworkGuard`) — перед КОЖНИМ активним запитом. Тому відкликаний
  посеред скану дозвіл діє миттєво: наступний активний запит уже не піде.

Тут лише інтерфейс і найпростіша політика. Політика на основі записаних письмових
дозволів — `sec_auditor.permits.policy.StandardPolicy`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

from sec_auditor.models import Intensity


class PermissionBasis(StrEnum):
    """На якій підставі дозволено (або чому ні) — потрапляє у звіт і аудит-лог."""

    NONE = "none"  # дозволу немає
    LOCAL = "local"  # цей комп'ютер — дозвіл не потрібен (розділ 2 ТЗ)
    PRIVATE = "private"  # приватна мережа, користувач підтвердив, що вона його
    PERMIT = "permit"  # записаний письмовий дозвіл власника


@dataclass(frozen=True)
class PermissionDecision:
    allowed: bool
    reason: str  # людське пояснення: чому так чи ні
    authorization_id: str | None = None
    basis: PermissionBasis = PermissionBasis.NONE
    # Приватна мережа без підтвердження: достатньо одного «так» від користувача.
    needs_confirmation: bool = False
    # Що написати в розділ «Дозволи» звіту (хто дозволив, межі, хеш доказу).
    report_entry: dict[str, Any] = field(default_factory=dict)


class PermissionPolicy(Protocol):
    def check_active(
        self, host: str, *, intensity: Intensity, path: str | None = None
    ) -> PermissionDecision: ...

    def exclusions(self, host: str) -> tuple[list[str], list[str]]:
        """Виключення власника для хоста: (хости, шляхи). Їх не чіпаємо взагалі."""
        ...


class PassiveOnlyPolicy:
    """Жодних активних запитів. Використовується в тестах і як «найсуворіший» варіант."""

    def check_active(
        self, host: str, *, intensity: Intensity = Intensity.DEEP, path: str | None = None
    ) -> PermissionDecision:
        return PermissionDecision(
            allowed=False,
            reason=(
                f"Для активних перевірок {host} потрібен записаний письмовий дозвіл власника. "
                "Додай його через «Дозволи → Додати дозвіл» або `audit permit add`."
            ),
        )

    def exclusions(self, host: str) -> tuple[list[str], list[str]]:
        return [], []
