"""Пояснювач знахідок.

`Explainer` — протокол (інтерфейс). Зараз його реалізує `TemplateExplainer`, який бере
готові тексти з каталогу шаблонів. Пізніше можна додати LLM-пояснювач з тим самим
інтерфейсом — решта програми (UI, розмовний режим, звіти) не зміниться.
"""

from __future__ import annotations

from collections import Counter
from enum import StrEnum
from typing import Protocol

from sec_auditor.models import Finding, ScanReport, Severity

PLATFORM_LABELS = {
    "generic": "загальна інструкція",
    "nginx": "nginx",
    "apache": "Apache",
    "iis": "IIS",
    "cloudflare": "Cloudflare",
    "php": "PHP",
    "dns": "DNS-запис",
    "panel": "панель реєстратора чи хостингу",
    # Перевірка коду (етап 5)
    "command": "команда",
    "config": "у файлі налаштувань",
    "revoke": "як відкликати",
    "history": "очистити історію git",
    "gitignore": ".gitignore",
    # SAST і IaC (етап 6): «було → стало»
    "example": "приклад: було → стало",
    "manager": "де зберігати секрети",
}

_EFFORT_RANK = {"low": 0, "medium": 1, "high": 2}


class ExplainLevel(StrEnum):
    SHORT = "short"
    SIMPLE = "simple"
    TECHNICAL = "technical"

    @property
    def label(self) -> str:
        return {"short": "коротко", "simple": "просто", "technical": "технічно"}[self.value]


class Explainer(Protocol):
    def explain(self, finding: Finding, level: ExplainLevel) -> str: ...

    def fix(self, finding: Finding, platform: str | None = None) -> tuple[str, str]: ...

    def prioritize(self, findings: list[Finding]) -> list[Finding]: ...

    def executive_summary(self, report: ScanReport) -> str: ...


class TemplateExplainer:
    """Пояснення з вбудованих шаблонів — без мережі, без LLM, детерміновано."""

    def explain(self, finding: Finding, level: ExplainLevel) -> str:
        if level is ExplainLevel.SHORT:
            return finding.summary
        if level is ExplainLevel.TECHNICAL:
            return finding.technical
        return finding.simple

    def fix(self, finding: Finding, platform: str | None = None) -> tuple[str, str]:
        """Повертає (для якої платформи інструкція, текст). Якщо такої немає — загальна."""
        if platform and platform in finding.remediation:
            return platform, finding.remediation[platform]
        return "generic", finding.remediation["generic"]

    def prioritize(self, findings: list[Finding]) -> list[Finding]:
        """Що виправляти першим: серйозніше → вище CVSS → простіше виправити.

        Info-знахідки йдуть у кінець: це примітки, а не проблеми.
        """
        return sorted(
            findings,
            key=lambda f: (
                -f.severity.rank,
                -(f.cvss.score if f.cvss else 0.0),
                _EFFORT_RANK.get(f.effort, 1),
                f.code,
            ),
        )

    def executive_summary(self, report: ScanReport) -> str:
        """Резюме для керівника: 2–3 речення без технічного жаргону."""
        findings = [f for f in report.all_findings() if f.severity is not Severity.INFO]
        grade = report.overall
        target = ", ".join(report.targets)
        if grade.score is None:
            return f"Перевірку {target} не вдалося завершити — дані для оцінки відсутні."
        counts = Counter(f.severity for f in findings)
        if not findings:
            text = (
                f"{target}: оцінка {grade.grade} ({grade.score}/100). Серйозних проблем "
                "у межах цієї перевірки не знайдено."
            )
        else:
            parts = [
                f"{counts[s]} {_severity_word(s, counts[s])}"
                for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
                if counts[s]
            ]
            top = self.prioritize(findings)[0]
            text = (
                f"{target}: оцінка {grade.grade} ({grade.score}/100). Знайдено "
                f"{', '.join(parts)}. Почати варто з пункту «{top.title}»."
            )
        if grade.incomplete:
            text += " Частину перевірок не вдалося виконати — оцінка може бути неповною."
        return text


def _severity_word(severity: Severity, count: int) -> str:
    forms = {
        Severity.CRITICAL: ("критичну проблему", "критичні проблеми", "критичних проблем"),
        Severity.HIGH: (
            "проблему високого рівня",
            "проблеми високого рівня",
            "проблем високого рівня",
        ),
        Severity.MEDIUM: (
            "проблему середнього рівня",
            "проблеми середнього рівня",
            "проблем середнього рівня",
        ),
        Severity.LOW: ("дрібне зауваження", "дрібні зауваження", "дрібних зауважень"),
        Severity.INFO: ("примітку", "примітки", "приміток"),
    }[severity]
    return forms[plural_index(count)]


def plural_index(count: int) -> int:
    """Українські форми множини: 1 проблема, 2 проблеми, 5 проблем."""
    if count % 10 == 1 and count % 100 != 11:
        return 0
    if 2 <= count % 10 <= 4 and not 12 <= count % 100 <= 14:
        return 1
    return 2
