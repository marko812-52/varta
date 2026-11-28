"""Планувальник: перетворює запит користувача на конкретний план скану.

План можна переказати людською мовою (`describe`) і показати всі заплановані запити
без їх відправки (`planned_requests` — це і є dry-run). Програма завжди спершу показує
план і лише після підтвердження запускає скан.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field

from sec_auditor.checks.base import Check, PlannedRequest, load_checks
from sec_auditor.config import Settings
from sec_auditor.core.permissions import (
    PassiveOnlyPolicy,
    PermissionBasis,
    PermissionDecision,
    PermissionPolicy,
)
from sec_auditor.core.scope import Scope
from sec_auditor.models import Category, Intensity, Mode
from sec_auditor.targets import Target, TargetKind, parse_web_target

# Бюджет запитів НА ОДНУ ЦІЛЬ і максимальна тривалість скану.
BUDGETS = {Intensity.QUICK: 40, Intensity.STANDARD: 100, Intensity.DEEP: 300, Intensity.MAX: 800}
# «Пошта і домен»: майже всі запити — DNS до резолверів (легкі), а перевірок більше (SPF, DKIM
# з кількома селекторами, MX, NS, DNSSEC, висячі CNAME...). Важкі з'єднання (SMTP, AXFR) —
# не більше кількох на скан, і лише до серверів із дозволу.
MAIL_BUDGETS = {
    Intensity.QUICK: 60,
    Intensity.STANDARD: 150,
    Intensity.DEEP: 250,
    Intensity.MAX: 400,
}


def budget_for(kind: TargetKind, intensity: Intensity) -> int:
    return (MAIL_BUDGETS if kind is TargetKind.MAIL_DOMAIN else BUDGETS)[intensity]


DURATIONS_S = {
    Intensity.QUICK: 120,
    Intensity.STANDARD: 300,
    Intensity.DEEP: 900,
    Intensity.MAX: 1800,
}


class PlanError(ValueError):
    """Запит неможливо виконати (повідомлення — людською мовою)."""


class ScanRequest(BaseModel):
    targets: list[str]
    kind: TargetKind = TargetKind.WEB
    intensity: Intensity = Intensity.STANDARD
    categories: list[Category] | None = None  # None — усі доречні
    passive_only: bool = False
    # Хости приватних мереж, для яких користувач підтвердив «це моя мережа» (розділ 2 ТЗ).
    confirmed_private: list[str] = Field(default_factory=list)


@dataclass
class TargetPlan:
    target: Target
    scope: Scope
    mode: Mode
    checks: list[type[Check]]
    skipped: list[tuple[type[Check], str]] = field(default_factory=list)
    # Рішення політики для активного режиму (None — активний режим не запитувався).
    permission: PermissionDecision | None = None


@dataclass
class ScanPlan:
    id: str
    request: ScanRequest
    targets: list[TargetPlan]
    intensity: Intensity
    budget: int
    max_duration_s: int
    rate: float
    concurrency: int
    stop_file: str
    notes: list[str] = field(default_factory=list)
    # Та сама політика, що вирішувала під час планування, перевіряє кожен активний запит.
    policy: PermissionPolicy = field(default_factory=PassiveOnlyPolicy)
    # Приватні мережі, які чекають на підтвердження користувача («це моя мережа»).
    pending_private: list[str] = field(default_factory=list)

    @property
    def authorizations(self) -> list[dict[str, Any]]:
        """Підстави активного режиму — для звіту (хто дозволив, межі, хеш доказу)."""
        entries: list[dict[str, Any]] = []
        seen: set[str] = set()
        for tp in self.targets:
            decision = tp.permission
            if tp.mode is not Mode.SAFE_ACTIVE or decision is None:
                continue
            key = decision.authorization_id or f"{decision.basis.value}:{tp.target.host}"
            if key not in seen:
                seen.add(key)
                entries.append(dict(decision.report_entry))
        return entries

    @property
    def mode(self) -> Mode:
        if any(t.mode is Mode.SAFE_ACTIVE for t in self.targets):
            return Mode.SAFE_ACTIVE
        return Mode.PASSIVE

    @property
    def check_count(self) -> int:
        return sum(len(t.checks) for t in self.targets)

    def planned_requests(self) -> list[tuple[str, PlannedRequest]]:
        items: list[tuple[str, PlannedRequest]] = []
        for tp in self.targets:
            for check_cls in tp.checks:
                for planned in check_cls().planned_requests(tp.target, self.intensity):
                    items.append((check_cls.id, planned))
        return items

    def describe(self) -> str:
        """Переказ плану людською мовою — показується ПЕРЕД запуском."""
        lines = ["**План перевірки**"]
        for tp in self.targets:
            kinds = (
                "вебсайт, TLS, пошта і DNS"
                if tp.target.kind is TargetKind.WEB
                else tp.target.kind.label
            )
            lines.append(
                f"• Ціль: **{tp.target.display}** — {kinds} (межі: {', '.join(tp.scope.describe())})"
            )
            if tp.mode is Mode.SAFE_ACTIVE and tp.permission is not None:
                lines.append(f"• Підстава для активних перевірок: {tp.permission.reason}")
            excluded = sorted(tp.scope.excluded_hosts) + list(tp.scope.excluded_paths)
            if excluded:
                lines.append(f"• Не чіпаю (виключено власником): {', '.join(excluded)}")
        if self.mode is Mode.PASSIVE:
            lines.append("• Режим: пасивний — лише те, що бачить звичайний відвідувач")
        else:
            lines.append(
                "• Режим: безпечний активний — неруйнівні запити, без змін і без читання даних"
            )
        lines.append(
            f"• Інтенсивність: {self.intensity.label} — до {self.budget} мережевих запитів, "
            f"не більше {self.rate:g} на секунду, до {self.max_duration_s // 60} хв"
        )
        names = [c.name for tp in self.targets for c in tp.checks]
        lines.append(f"• Перевірю ({len(names)}): " + "; ".join(dict.fromkeys(names)))
        mail = any(t.target.kind is TargetKind.MAIL_DOMAIN for t in self.targets)
        web = any(t.target.kind is not TargetKind.MAIL_DOMAIN for t in self.targets)
        if self.mode is Mode.SAFE_ACTIVE and web:
            lines.append(
                "• Безпечний доказ: унікальний нешкідливий маркер у параметрі; далі «Доведено» не йду"
            )
        if self.mode is Mode.SAFE_ACTIVE and mail:
            lines.append(
                "• SMTP (банер, STARTTLS) і спроба AXFR — лише до MX/NS-серверів, явно вписаних у "
                "дозвіл; сторонніх провайдерів пропускаю з приміткою у звіті"
            )
        if mail:
            lines.append(
                "• Пошта: жодного листа не надсилаю, адреси не перевіряю (без VRFY/EXPN), висновок "
                "про підробку — лише за записами SPF і DMARC"
            )
        lines.append(
            "• Не робитиму: не надсилаю POST-форм, не підбираю паролі, не змінюю й не читаю "
            "чужі дані, не виходжу за межі перевірки"
        )
        lines.append(f"• Зупинити: кнопка «Зупинити», Ctrl+C або файл {self.stop_file}")
        lines += [f"• {note}" for note in self.notes]
        return "\n".join(lines)


class Planner:
    def __init__(
        self,
        settings: Settings,
        permissions: PermissionPolicy | None = None,
        checks: dict[str, type[Check]] | None = None,
    ) -> None:
        self.settings = settings
        # Явна політика — для тестів. Інакше: стандартна, на основі записаних дозволів.
        self.permissions = permissions
        self.checks = checks if checks is not None else load_checks()

    def policy_for(self, request: ScanRequest) -> PermissionPolicy:
        if self.permissions is not None:
            return self.permissions
        from sec_auditor.permits.policy import StandardPolicy
        from sec_auditor.permits.store import PermitStore

        return StandardPolicy(
            PermitStore(self.settings.permits_dir), confirmed_private=request.confirmed_private
        )

    def build(self, request: ScanRequest) -> ScanPlan:
        if not request.targets:
            raise PlanError("Не вказано, що перевіряти.")
        if request.kind in (TargetKind.CODE, TargetKind.IMAGE):
            raise PlanError(
                "Перевірка коду й Docker-образів з'явиться в етапах 5–6. Поки що можу перевірити сайт або домен."
            )
        if request.kind is TargetKind.HOST:
            raise PlanError(
                "Перевірка цього комп'ютера з'явиться в етапі 7. Поки що можу перевірити сайт або домен."
            )

        policy = self.policy_for(request)
        notes: list[str] = []
        pending_private: list[str] = []
        plans: list[TargetPlan] = []
        for raw in dict.fromkeys(request.targets):  # без дублікатів, порядок зберігається
            try:
                target = parse_web_target(raw, kind=request.kind)
            except ValueError as exc:
                raise PlanError(str(exc)) from exc
            if target.host is None:  # для вебцілей host є завжди; перевірка — для типізації
                raise PlanError(f"Не вдалося визначити адресу в «{raw}».")
            # Виключення власника поважаємо в БУДЬ-ЯКОМУ режимі — і в пасивному теж.
            excluded_hosts, excluded_paths = policy.exclusions(target.host)
            if target.host in excluded_hosts:
                raise PlanError(f"Власник виключив {target.host} з перевірки — його не чіпаю.")
            scope = Scope.for_target(target).with_exclusions(excluded_hosts, excluded_paths)
            wants_active = (
                not request.passive_only and request.intensity.rank >= Intensity.DEEP.rank
            )
            decision: PermissionDecision | None = None
            if wants_active:
                decision = policy.check_active(target.host, intensity=request.intensity)
            mode = Mode.SAFE_ACTIVE if decision is not None and decision.allowed else Mode.PASSIVE
            if decision is not None and not decision.allowed:
                if decision.needs_confirmation:
                    pending_private.append(target.host)
                    notes.append(
                        f"Активні перевірки для {target.display} чекають підтвердження: "
                        f"{decision.reason}"
                    )
                else:
                    notes.append(
                        f"Активні перевірки для {target.display} вимкнено: {decision.reason}"
                    )
            elif decision is not None and decision.basis is PermissionBasis.PRIVATE:
                notes.append(
                    f"Підтвердження «{target.host} — моя мережа» буде записано в аудит-лог"
                )
            selected: list[type[Check]] = []
            skipped: list[tuple[type[Check], str]] = []
            for check_cls in self.checks.values():
                if target.kind not in check_cls.target_kinds:
                    continue
                if request.categories and check_cls.category not in request.categories:
                    continue
                if request.intensity.rank < check_cls.min_intensity.rank:
                    skipped.append(
                        (check_cls, f"потрібна інтенсивність «{check_cls.min_intensity.label}»")
                    )
                elif check_cls.mode is Mode.SAFE_ACTIVE and mode is not Mode.SAFE_ACTIVE:
                    skipped.append(
                        (check_cls, "активна перевірка — потрібен записаний дозвіл власника")
                    )
                else:
                    selected.append(check_cls)
            if not selected:
                raise PlanError(f"Для {target.display} немає жодної доречної перевірки.")
            plans.append(TargetPlan(target, scope, mode, selected, skipped, decision))

        return ScanPlan(
            id=uuid.uuid4().hex[:12],
            request=request,
            targets=plans,
            intensity=request.intensity,
            budget=budget_for(request.kind, request.intensity) * len(plans),
            max_duration_s=DURATIONS_S[request.intensity],
            rate=self.settings.rate,
            concurrency=self.settings.concurrency,
            stop_file=str(self.settings.stop_file),
            notes=notes,
            policy=policy,
            pending_private=pending_private,
        )
