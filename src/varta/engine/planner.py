"""Планувальник: перетворює запит користувача на конкретний план скану.

План можна переказати людською мовою (`describe`) і показати всі заплановані запити
без їх відправки (`planned_requests` — це і є dry-run). Програма завжди спершу показує
план і лише після підтвердження запускає скан.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from varta.checks.base import Check, PlannedRequest, load_checks
from varta.code.env import MAX_COMMITS, CodeSettings, VulnMode
from varta.code.outputs import clashes
from varta.config import Settings
from varta.core.permissions import (
    PassiveOnlyPolicy,
    PermissionBasis,
    PermissionDecision,
    PermissionPolicy,
)
from varta.core.scope import Scope
from varta.models import Category, Intensity, Mode, ScanReport
from varta.targets import Target, TargetKind, parse_code_target, parse_web_target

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


# «Код»: мережа потрібна лише для баз пакетів (OSV, deps.dev) — і лише зі згоди. Один пакетний
# запит до OSV перевіряє до 1000 пакетів; решта бюджету — описи вразливостей і дати релізів.
CODE_BUDGETS = {
    Intensity.QUICK: 60,
    Intensity.STANDARD: 200,
    Intensity.DEEP: 500,
    Intensity.MAX: 1000,
}


def budget_for(kind: TargetKind, intensity: Intensity) -> int:
    if kind is TargetKind.CODE:
        return CODE_BUDGETS[intensity]
    return (MAIL_BUDGETS if kind is TargetKind.MAIL_DOMAIN else BUDGETS)[intensity]


DURATIONS_S = {
    Intensity.QUICK: 120,
    Intensity.STANDARD: 300,
    Intensity.DEEP: 900,
    Intensity.MAX: 1800,
}
# Локальна перевірка великих репозиторіїв (історія git) довша, але нікого не навантажує.
CODE_DURATIONS_S = {
    Intensity.QUICK: 300,
    Intensity.STANDARD: 900,
    Intensity.DEEP: 1800,
    Intensity.MAX: 3600,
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
    # Перевірка коду: звідки брати базу вразливостей і чи читати історію git.
    # auto — онлайн, якщо є згода на OSV.dev, інакше офлайн-знімок, інакше без вразливостей;
    # offline — жодного запиту назовні взагалі (і до deps.dev теж).
    vulns: Literal["auto", "online", "offline", "off"] = "auto"
    git_history: bool = True
    # Етап 6: аналіз коду (SAST) і конфігурацій інфраструктури (IaC); baseline — файл відомих знахідок.
    sast: bool = True
    iac: bool = True
    baseline: str | None = None
    # Під час повтору нова згода не має непомітно розширити попередній обсяг.
    allow_freshness_online: bool = True
    retest_notes: list[str] = Field(default_factory=list)


def retest_request(old: ScanReport) -> ScanRequest:
    """Лише параметри перевірки. Дозволи, згоди й шлях до baseline зі звіту не читаємо."""
    if len(old.kinds) > 1:
        raise ValueError("Різні типи цілей")
    if old.kinds:
        kind = TargetKind(old.kinds[0])
    elif set(old.by_category) == {"code"}:
        kind = TargetKind.CODE
    else:
        kind = TargetKind.MAIL_DOMAIN if set(old.by_category) == {"mail"} else TargetKind.WEB
    code = old.config.get("code", {})
    saved = old.config.get("retest")
    if not isinstance(code, dict):
        raise ValueError("Некоректні параметри перевірки коду")
    targets = old.targets
    notes = ["Повторна перевірка. Перед запуском звірте цілі, обсяг та чинні дозволи."]
    if not isinstance(saved, dict) or not {"passive_only", "categories", "schemes"} <= saved.keys():
        categories = list(dict.fromkeys(c.category for c in old.checks))
        if not categories:
            raise ValueError("Обсяг невідомий")
        passive = True
        notes.append(
            "Старий звіт не містить повного плану. Повторюю лише відомі категорії, "
            "пасивно, без онлайн-баз. Звірте протокол і список перевірок."
        )
        saved = {}
    else:
        categories = saved["categories"]
        passive = saved["passive_only"] is not False
        if kind is not TargetKind.CODE:
            schemes = saved["schemes"]
            if not isinstance(schemes, list) or any(
                s not in (None, "http", "https") for s in schemes
            ):
                raise ValueError("Невідомий протокол")
            ports = saved.get("ports", [None] * len(old.targets))
            if not isinstance(ports, list):
                raise ValueError("Невідомі порти")
            targets = []
            for target, scheme, port in zip(old.targets, schemes, ports, strict=True):
                if target.count(":") > 1:
                    if port is not None:
                        if type(port) is not int or not target.endswith(f":{port}"):
                            raise ValueError("Невідомий порт")
                        target = f"[{target.rsplit(':', 1)[0]}]:{port}"
                    else:
                        target = f"[{target}]"
                targets.append(f"{scheme}://{target}" if scheme else target)
    if code.get("baseline") == "вказано":
        notes.append(
            "Шлях до зовнішнього baseline не зберігався. Використаю файл із папки, якщо є."
        )
    # Відтворюємо межі фактичного запуску. Повтор офлайн не стане онлайн,
    # навіть коли після першого запуску користувач надав згоду для іншого проєкту.
    vulns: Literal["online", "offline", "off"] = "off"
    if saved and code.get("vulns") == "online":
        vulns = "online"
    elif saved.get("vulns") == "offline" or code.get("vulns") == "offline":
        vulns = "offline"
    return ScanRequest(
        targets=targets,
        kind=kind,
        intensity=old.intensity,
        categories=categories,
        passive_only=passive,
        vulns=vulns,
        allow_freshness_online=bool(saved) and code.get("freshness_online") is True,
        git_history=code.get("git_history") is True,
        sast=code.get("sast") is True,
        iac=code.get("iac") is True,
        retest_notes=notes,
    )


@dataclass
class TargetPlan:
    target: Target
    scope: Scope
    mode: Mode
    checks: list[type[Check]]
    skipped: list[tuple[type[Check], str]] = field(default_factory=list)
    # Рішення політики для активного режиму (None — активний режим не запитувався).
    permission: PermissionDecision | None = None
    # Для папки проєкту: звідки база вразливостей, чи читати історію git тощо.
    code: CodeSettings | None = None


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
    # Онлайн-сервіси, які людина попросила (--online), але згоди на них ще немає.
    pending_consent: list[str] = field(default_factory=list)

    def retest_settings(self) -> dict[str, Any]:
        """Не зберігаємо сирі URL, разові підтвердження та шляхи до зовнішніх файлів."""
        return {
            **self.request.model_dump(mode="json", include={"passive_only", "categories"}),
            **({"vulns": self.request.vulns} if self.is_code else {}),
            "schemes": [tp.target.scheme for tp in self.targets],
            "ports": [tp.target.port for tp in self.targets],
            "exclusions": any(
                tp.scope.excluded_paths or tp.scope.excluded_hosts for tp in self.targets
            ),
        }

    @property
    def is_code(self) -> bool:
        return bool(self.targets) and all(t.target.kind is TargetKind.CODE for t in self.targets)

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
        if self.is_code:
            return self._describe_code()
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

    def _describe_code(self) -> str:
        lines = ["**План перевірки**"]
        for tp in self.targets:
            lines.append(
                f"• Папка: **{tp.target.display}** — лише читання, нічого не запускаю й не змінюю"
            )
            code = tp.code
            if code is None:
                continue
            lines.append(f"• Вразливості пакетів: {code.vulns_reason}")
            lines.append(
                "• Дати релізів: "
                + (
                    "deps.dev онлайн (згоду дано) — лише назви пакетів"
                    if code.freshness_online
                    else "офлайн, лише з lock-файлів (uv.lock)"
                )
            )
            lines.append(
                f"• Історія git: до {code.max_commits} останніх комітів (git log, лише читання)"
                if code.history
                else "• Історія git: не перевіряю (вимкнено)"
            )
        names = [c.name for tp in self.targets for c in tp.checks]
        lines.append(f"• Перевірю ({len(names)}): " + "; ".join(dict.fromkeys(names)))
        lines.append(
            "• Секрети: у звіті лише тип, файл, рядок і відбиток — значень не зберігаю, знайдені "
            "ключі на справжніх сервісах не перевіряю"
        )
        lines.append(
            "• Не робитиму: не встановлюю пакети, не запускаю скрипти й тести, нікуди не надсилаю "
            "код чи вміст файлів"
        )
        lines.append("• SBOM (CycloneDX JSON) — у папці звіту, файл sbom.cdx.json")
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
        from varta.permits.policy import StandardPolicy
        from varta.permits.store import PermitStore

        return StandardPolicy(
            PermitStore(self.settings.permits_dir), confirmed_private=request.confirmed_private
        )

    def build(self, request: ScanRequest) -> ScanPlan:
        if not request.targets:
            raise PlanError("Не вказано, що перевіряти.")
        if request.kind is TargetKind.CODE:
            return self._build_code(request)
        if request.kind is TargetKind.IMAGE:
            raise PlanError(
                "Перевірку самих Docker-образів (шарів і пакетів у них) ще не зроблено. Dockerfile і "
                "docker-compose у папці проєкту вже перевіряю: «audit code <папка>». Також можу "
                "перевірити сайт чи домен."
            )
        if request.kind is TargetKind.HOST:
            raise PlanError(
                "Перевірка цього комп'ютера з'явиться в етапі 7. Поки що можу перевірити сайт, "
                "домен або папку проєкту."
            )

        policy = self.policy_for(request)
        notes = request.retest_notes.copy()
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
                if check_cls.mode is Mode.SAFE_ACTIVE and request.passive_only:
                    # Причина — вибір користувача, а не інтенсивність: «глибоко» тут не допоможе.
                    skipped.append((check_cls, "обрано лише пасивні перевірки"))
                elif request.intensity.rank < check_cls.min_intensity.rank:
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

    # --- папка проєкту (етап 5) ---------------------------------------------------------

    def code_settings(self, request: ScanRequest) -> tuple[CodeSettings, list[str]]:
        """Звідки брати базу вразливостей — за згодою й наявністю знімка.

        Повертає налаштування і список сервісів, які людина попросила явно, але згоди ще немає.
        """
        from varta.code.consent import ConsentStore
        from varta.code.osv import OfflineOsv

        consent = ConsentStore(self.settings.data_dir)
        snapshots = OfflineOsv.snapshots(self.settings.osv_db)
        pending: list[str] = []
        offline_reason = (
            "локальний знімок OSV ("
            + ", ".join(
                f"{eco} від {meta.get('downloaded_at', '?')[:10]}"
                for eco, meta in sorted(snapshots.items())
            )
            + "), без мережі"
        )
        vulns: VulnMode
        if request.vulns == "off":
            vulns, reason = "off", "не перевіряю (вимкнено для цього запуску)"
        elif request.vulns == "offline":
            if snapshots:
                vulns, reason = "offline", offline_reason
            else:
                vulns, reason = (
                    "off",
                    (
                        "офлайн-знімка бази OSV ще немає — завантажте його окремою командою "
                        "«audit deps update-db»"
                    ),
                )
        elif consent.granted("osv"):
            vulns, reason = (
                "online",
                "OSV.dev онлайн (згоду дано) — надсилаю лише назви й версії пакетів",
            )
        else:
            if request.vulns == "online":
                pending.append("osv")
            if snapshots:
                vulns, reason = "offline", offline_reason + "; на OSV.dev згоди немає"
            else:
                vulns, reason = (
                    "off",
                    (
                        "не перевіряю: немає ні згоди на OSV.dev, ні офлайн-знімка бази. Увімкніть одне "
                        "з двох: «audit deps consent osv» або «audit deps update-db»"
                    ),
                )
        settings = CodeSettings(
            vulns=vulns,
            vulns_reason=reason,
            # «offline» означає «жодного запиту назовні» — тоді й deps.dev не питаємо.
            freshness_online=request.allow_freshness_online
            and consent.granted("depsdev")
            and request.vulns != "offline",
            history=request.git_history,
            max_commits=MAX_COMMITS[request.intensity.value],
            sast=request.sast,
            iac=request.iac,
            baseline=request.baseline,
        )
        return settings, pending

    def _build_code(self, request: ScanRequest) -> ScanPlan:
        code, pending = self.code_settings(request)
        notes = request.retest_notes.copy()
        if pending:
            notes.append(
                "Онлайн-перевірку вразливостей увімкну після згоди на OSV.dev: буде надіслано лише "
                "назви й версії пакетів, жодного коду і секретів"
            )
        plans: list[TargetPlan] = []
        for raw in dict.fromkeys(request.targets):
            try:
                target = parse_code_target(raw)
            except ValueError as exc:
                raise PlanError(str(exc)) from exc
            inside = clashes(self.settings, Path(target.path or raw))
            if inside:
                # Лише читання: звіт, кеш, згоди чи ключ у самій папці змінили б чужий проєкт.
                raise PlanError(
                    f"Папку {target.display} перевіряю лише читанням, тож нічого в неї не пишу, а "
                    f"всередині неї опинилися: {'; '.join(inside)}. Запустіть перевірку з іншої теки "
                    "або вкажіть --out і --data поза папкою проєкту."
                )
            selected: list[type[Check]] = []
            skipped: list[tuple[type[Check], str]] = []
            for check_cls in self.checks.values():
                if TargetKind.CODE not in check_cls.target_kinds:
                    continue
                if request.categories and check_cls.category not in request.categories:
                    continue
                if check_cls.id == "code.vulns" and code.vulns == "off":
                    skipped.append((check_cls, code.vulns_reason))
                    continue
                if (check_cls.id == "code.sast" and not code.sast) or (
                    check_cls.id == "code.iac" and not code.iac
                ):
                    skipped.append((check_cls, "вимкнено для цього запуску"))
                    continue
                selected.append(check_cls)
            if not selected:
                raise PlanError(f"Для {target.display} немає жодної доречної перевірки.")
            plans.append(
                TargetPlan(
                    target, Scope.for_target(target), Mode.PASSIVE, selected, skipped, code=code
                )
            )
        return ScanPlan(
            id=uuid.uuid4().hex[:12],
            request=request,
            targets=plans,
            intensity=request.intensity,
            budget=budget_for(TargetKind.CODE, request.intensity) * len(plans),
            max_duration_s=CODE_DURATIONS_S[request.intensity],
            rate=self.settings.rate,
            concurrency=self.settings.concurrency,
            stop_file=str(self.settings.stop_file),
            notes=notes,
            policy=PassiveOnlyPolicy(),
            pending_consent=pending,
        )
