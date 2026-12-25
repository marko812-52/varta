"""Порівняння звітів без припущення, що зникла знахідка означає виправлення."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Literal, TypedDict

from varta.knowledge.catalog import builtin_catalog
from varta.models import Category, CheckStatus, Coverage, Finding, ScanReport, Severity

type Condition = tuple[str, str, str]  # ціль, перевірка, відбиток (код, місце, ключ)
type ChangeStatus = Literal["not_retested", "fixed", "new", "unchanged"]

MAX_CHANGE_GROUPS = 16
_STATUS_ORDER: tuple[ChangeStatus, ...] = ("not_retested", "fixed", "new", "unchanged")
_LABELS = {
    "WEB-COOKIE-NO-SECURE-SESSION": "Cookie сесії без Secure",
    "WEB-COOKIE-NO-SECURE": "Cookie без Secure",
    "WEB-COOKIE-NO-HTTPONLY-SESSION": "Cookie сесії без HttpOnly",
    "WEB-COOKIE-NO-SAMESITE-SESSION": "Cookie сесії без SameSite",
    "WEB-COOKIE-SAMESITE-NONE-INSECURE": "Cookie з SameSite=None без Secure",
    "MAIL-SPF-MISSING": "Немає SPF-запису",
    "MAIL-DMARC-MISSING": "Немає політики DMARC",
}


class Change(TypedDict):
    status: ChangeStatus
    label: str
    reason: str
    count: int


class Comparison(TypedDict):
    comparable: bool
    comparison_reasons: list[str]
    new: int
    unchanged: int
    fixed: int
    not_retested: int
    changes: list[Change]
    changes_omitted: int


def _label(finding: Finding) -> str:
    # У назві зі звіту можуть бути секрети, імена cookie, адреси або шляхи.
    # Не підставляємо у шаблон жодного значення навіть із замаскованого звіту.
    if finding.code in _LABELS:
        return _LABELS[finding.code]
    template = builtin_catalog().templates.get(finding.code)
    if template and "{{" not in template.title and len(template.title) <= 120:
        return template.title
    return finding.category.label


def _has_plan(report: ScanReport) -> bool:
    """Старі звіти можна читати, навіть коли план неповний або неоднозначний."""
    settings = report.config.get("retest")
    if (
        not report.targets
        or not report.kinds
        or not report.checks
        or not isinstance(settings, dict)
    ):
        return False
    schemes = settings.get("schemes")
    ports = settings.get("ports")
    categories = settings.get("categories")
    return (
        "categories" in settings
        and (
            categories is None
            or (isinstance(categories, list) and all(c in tuple(Category) for c in categories))
        )
        and isinstance(settings.get("passive_only"), bool)
        and isinstance(settings.get("exclusions"), bool)
        and isinstance(schemes, list)
        and isinstance(ports, list)
        and len(schemes) == len(ports) == len(report.targets)
        and all(s in (None, "http", "https") for s in schemes)
        and all(p is None or (type(p) is int and 1 <= p <= 65535) for p in ports)
        and (not report.is_code or isinstance(report.config.get("code"), dict))
    )


@dataclass(frozen=True)
class _Problem:
    sources: int
    label: str


@dataclass
class Observations:
    # Ключі — фіксовані пояснення. Значення залишаються локальними для порівняння.
    scope: dict[str, object]
    issues: list[str]
    found: dict[Condition, _Problem]
    verified_absent: dict[Condition, int]
    limited: set[tuple[str, str]]

    @classmethod
    def from_report(cls, report: ScanReport) -> Observations:
        issues: list[str] = []
        settings = report.config.get("retest")
        if report.stopped_early:
            issues.append("Один із запусків зупинено достроково.")
        if report.overall.incomplete or any(g.incomplete for g in report.by_category.values()):
            issues.append("Не всі заплановані перевірки завершилися.")
        if not _has_plan(report):
            issues.append("У звіті бракує даних про план перевірки.")
        elif isinstance(settings, dict) and settings["exclusions"]:
            issues.append("Не вдалося звірити виключені адреси або шляхи.")
        code = report.config.get("code")
        if isinstance(code, dict) and code.get("baseline") == "вказано":
            issues.append("Звіти не містять даних для звірки зовнішнього списку відомих знахідок.")

        found: dict[Condition, _Problem] = {}
        verified_absent: dict[Condition, int] = {}
        checks = {}
        limits = {}
        for check in report.checks:
            who = (check.target, check.check_id)
            if who in checks or check.target not in report.targets:
                issues.append("Перевірка повторюється або стосується іншої цілі.")
            checks[who] = (check.mode, check.category, check.coverage)
            if check.limits:
                limits[who] = sorted(check.limits)
            if check.coverage is None:
                issues.append("У звіті немає даних про охоплення перевірок.")
            elif check.incomplete or check.error:
                issues.append("Не всі заплановані перевірки завершилися.")
            elif check.coverage is Coverage.COMPLETE:
                has_problem = any(f.severity is not Severity.INFO for f in check.findings)
                expected = CheckStatus.FAILED if has_problem else CheckStatus.PASSED
                if check.status is not expected or check.skipped_reason:
                    issues.append("Статус перевірки суперечить її результатам.")
            elif check.status is not CheckStatus.SKIPPED or check.findings or check.verified_absent:
                issues.append("Пропущена перевірка містить суперечливі дані.")

            for finding in check.findings:
                key = (*who, finding.fingerprint)
                if (
                    finding.check_id != check.check_id
                    or finding.category != check.category
                    or finding.fingerprint in check.verified_absent
                    or key in found
                ):
                    issues.append("Не вдалося однозначно зіставити знахідки з перевірками.")
                if finding.severity is not Severity.INFO:
                    sources = {e.source.strip() for e in finding.evidence}
                    if not sources or "" in sources:
                        issues.append("Для знахідки не вказано джерело спостереження.")
                    found[key] = _Problem(len(sources), _label(finding))

            if check.coverage is Coverage.COMPLETE and not check.limits:
                for fp, count in check.verified_absent.items():
                    if count > 0:
                        verified_absent[(*who, fp)] = count

        if {target for target, _ in checks} != set(report.targets):
            issues.append("У звіті немає перевірок для частини цілей.")
        scope: dict[str, object] = {
            "Змінилася версія програми, формату звіту або баз даних.": (
                report.tool.version,
                report.schema_version,
                report.tool.databases,
            ),
            "Відрізняються цілі або межі перевірки.": (report.targets, report.kinds, report.scope),
            "Змінився режим або інтенсивність.": (report.mode, report.intensity),
            "Відрізняються параметри плану перевірки.": (settings, report.config.get("code")),
            "Змінилися ліміт запитів або параметри з’єднання.": (
                report.request_budget,
                *(
                    report.config.get(k)
                    for k in (
                        "rate_per_host",
                        "concurrency_per_host",
                        "connect_timeout_s",
                        "read_timeout_s",
                        "check_timeout_s",
                        "user_agent",
                    )
                ),
            ),
            "Змінився перелік перевірок або їхнє охоплення.": checks,
            "Змінилися обмеження під час перевірок.": limits,
        }
        return cls(scope, list(dict.fromkeys(issues)), found, verified_absent, set(limits))

    def compare(self, previous: Observations) -> Comparison:
        reasons = list(dict.fromkeys([*previous.issues, *self.issues]))
        reasons.extend(k for k, value in self.scope.items() if value != previous.scope.get(k))
        groups: Counter[tuple[ChangeStatus, str, str]] = Counter()
        for key, problem in self.found.items():
            if key in previous.found:
                groups["unchanged", problem.label, "Цю саму умову зафіксовано в обох звітах."] += 1
            else:
                groups["new", problem.label, "У попередньому звіті такої умови немає."] += 1

        for key in previous.found.keys() - self.found.keys():
            problem = previous.found[key]
            who = (key[0], key[1])
            sources = self.verified_absent.get(key, 0)
            if who in self.limited or who in previous.limited:
                reason = "Принаймні в одному запуску ця перевірка мала обмеження."
            elif reasons:
                reason = "Звіти непорівнювані. Зникнення знахідки не підтверджує виправлення."
            elif not sources:
                reason = "Повторна перевірка не підтвердила відсутність саме цієї умови."
            elif sources < problem.sources:
                reason = "Незалежних спостережень менше, ніж під час виявлення."
            else:
                groups[
                    "fixed",
                    problem.label,
                    "Підтверджено відсутність тієї самої умови за однакового охоплення.",
                ] += 1
                continue
            groups["not_retested", problem.label, reason] += 1

        totals: Counter[ChangeStatus] = Counter()
        changes: list[Change] = []
        omitted = 0
        for status, label, reason in sorted(
            groups, key=lambda k: (_STATUS_ORDER.index(k[0]), k[1:])
        ):
            count = groups[status, label, reason]
            totals[status] += count
            if len(changes) < MAX_CHANGE_GROUPS:
                changes.append(Change(status=status, label=label, reason=reason, count=count))
            else:
                omitted += count
        return {
            "comparable": not reasons,
            "comparison_reasons": reasons,
            "new": totals["new"],
            "unchanged": totals["unchanged"],
            "fixed": totals["fixed"],
            "not_retested": totals["not_retested"],
            "changes": changes,
            "changes_omitted": omitted,
        }
