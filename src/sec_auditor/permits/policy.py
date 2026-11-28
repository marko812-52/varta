"""Стандартна політика дозволів (розділ 2 ТЗ).

Порядок рішення для хоста:
1. цей комп'ютер (localhost, 127.0.0.1, ::1) — дозволено автоматично;
2. приватна мережа (192.168.x.x, 10.x.x.x...) — потрібне одне коротке підтвердження
   користувача, яке записується в аудит-лог;
3. інтернет — лише за чинним записаним письмовим дозволом, у його межах.

Слова «мені дозволили» нічого не вмикають: дозвіл існує лише як запис у `permits/`.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import date

from sec_auditor.core.permissions import PermissionBasis, PermissionDecision
from sec_auditor.models import Intensity
from sec_auditor.permits.model import PermitStatus
from sec_auditor.permits.store import PermitStore
from sec_auditor.targets import HostClass, classify_host, normalize_host

HOW_TO_GET = (
    "Дозвіл можна додати через «Дозволи → Додати дозвіл» або `audit permit add` — "
    "програма допоможе скласти лист-запит власнику."
)
WITHIN_LIMITS = "Запустіть перевірку в межах дозволу або попросіть у власника ширший."

# Яку причину відмови показати, якщо дозволів на хост кілька і жоден не підходить:
# найінформативнішу (наприклад, «строк минув» корисніше за «не стосується»).
_DENY_PRIORITY = {
    PermitStatus.ACTIVE: 0,  # дозвіл чинний, але межі не ті (інтенсивність, виключення)
    PermitStatus.NOT_YET: 1,
    PermitStatus.EXPIRED: 2,
    PermitStatus.REVOKED: 3,
    PermitStatus.TAMPERED: 4,
}


class StandardPolicy:
    def __init__(
        self,
        store: PermitStore,
        *,
        confirmed_private: Iterable[str] = (),
        today: Callable[[], date] = date.today,
    ) -> None:
        self.store = store
        self.confirmed_private = frozenset(normalize_host(h) for h in confirmed_private)
        self._today = today

    def check_active(
        self, host: str, *, intensity: Intensity, path: str | None = None
    ) -> PermissionDecision:
        try:
            normalized = normalize_host(host)
        except ValueError:
            return PermissionDecision(False, f"некоректна адреса {host}")
        host_class = classify_host(normalized)
        if host_class is HostClass.LOCAL:
            return PermissionDecision(
                allowed=True,
                reason=f"{host} — цей комп'ютер, окремий дозвіл не потрібен",
                basis=PermissionBasis.LOCAL,
                report_entry={
                    "basis": PermissionBasis.LOCAL.value,
                    "target": normalized,
                    "granted_by": "не потрібен — цей комп'ютер",
                },
            )
        if host_class is HostClass.PRIVATE:
            if normalized in self.confirmed_private:
                return PermissionDecision(
                    allowed=True,
                    reason=f"{host} — приватна мережа, ви підтвердили, що вона ваша",
                    basis=PermissionBasis.PRIVATE,
                    report_entry={
                        "basis": PermissionBasis.PRIVATE.value,
                        "target": normalized,
                        "granted_by": "користувач підтвердив, що приватна мережа його",
                    },
                )
            return PermissionDecision(
                allowed=False,
                reason=(
                    f"{host} — адреса приватної мережі. Підтвердіть, що це ваша мережа "
                    "(або що ви маєте право її перевіряти) — це підтвердження запишеться в журнал"
                ),
                basis=PermissionBasis.PRIVATE,
                needs_confirmation=True,
            )

        today = self._today()
        best: tuple[int, PermissionDecision] | None = None
        for auth, evidence_ok in self.store.entries():
            if not auth.covers(normalized):
                continue
            decision = auth.check(
                normalized, intensity=intensity, path=path, today=today, evidence_ok=evidence_ok
            )
            if decision.allowed:
                return decision
            rank = _DENY_PRIORITY[auth.status(today, evidence_ok=evidence_ok)]
            if best is None or rank < best[0]:
                best = (rank, decision)
        if best is not None:
            rank, denial = best
            # Дозвіл чинний, але запит виходить за його межі — підказка інша, ніж «додайте дозвіл».
            advice = WITHIN_LIMITS if rank == 0 else HOW_TO_GET
            return PermissionDecision(
                allowed=False,
                reason=f"{denial.reason[:1].upper()}{denial.reason[1:]}. {advice}",
                authorization_id=denial.authorization_id,
            )
        return PermissionDecision(
            allowed=False,
            reason=f"Для активних перевірок {host} потрібен записаний письмовий дозвіл власника. {HOW_TO_GET}",
        )

    def exclusions(self, host: str) -> tuple[list[str], list[str]]:
        """Виключення з УСІХ дозволів на цей хост (навіть прострочених): побажання власника
        «не чіпати /admin» поважаємо завжди — так обережніше."""
        try:
            normalized = normalize_host(host)
        except ValueError:
            return [], []
        hosts: list[str] = []
        paths: list[str] = []
        for auth, _ in self.store.entries():
            if auth.covers(normalized) and auth.intact:
                hosts += [h for h in auth.excluded_hosts if h not in hosts]
                paths += [p for p in auth.excluded_paths if p not in paths]
        return hosts, paths
