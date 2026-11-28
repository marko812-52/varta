"""Бал 0–100 і оцінка A–F (див. METHODOLOGY.md).

Алгоритм:
1. Старт зі 100. Штраф за кожну знахідку за рівнем: Critical −40, High −20, Medium −8, Low −3.
   Сумарний штраф за Medium — не більше 40, за Low — не більше 15 (20 дрібниць ≠ один .env).
2. Бал → літера: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, E ≥ 50, F < 50.
3. Жорсткі обмеження («не вище»): є Critical → F; є High → не вище C; плюс обмеження
   з каталогу (немає HTTPS / прострочений сертифікат → F, TLS 1.0/1.1 → не вище B).
   Обмеження потрібні, щоб одна фатальна проблема не ховалася за рештою хороших результатів.
4. Перевірки зі статусом error на бал не впливають, але оцінка позначається «перевірено не все».
"""

from __future__ import annotations

from collections.abc import Iterable

from sec_auditor.models import CheckResult, CheckStatus, Finding, GradeInfo, Severity

PENALTY = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 20,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}
PENALTY_LIMIT = {Severity.MEDIUM: 40, Severity.LOW: 15}
BANDS = [(90, "A"), (80, "B"), (70, "C"), (60, "D"), (50, "E")]
GRADES = "ABCDEF"  # від найкращої до найгіршої


def score_to_grade(score: int) -> str:
    for threshold, letter in BANDS:
        if score >= threshold:
            return letter
    return "F"


def worse(a: str, b: str) -> str:
    """Гірша з двох оцінок: worse("B", "D") == "D"."""
    return a if GRADES.index(a) >= GRADES.index(b) else b


def compute_grade(results: Iterable[CheckResult]) -> GradeInfo:
    results = list(results)
    evaluated = [r for r in results if r.status in (CheckStatus.PASSED, CheckStatus.FAILED)]
    incomplete = any(r.status is CheckStatus.ERROR for r in results)
    if not evaluated:
        return GradeInfo(score=None, grade="—", incomplete=incomplete)

    findings: list[Finding] = [f for r in evaluated for f in r.findings]
    penalties: dict[Severity, int] = {}
    for finding in findings:
        penalties[finding.severity] = penalties.get(finding.severity, 0) + PENALTY[finding.severity]
    total = 0
    for severity, value in penalties.items():
        total += min(value, PENALTY_LIMIT.get(severity, value))
    score = max(0, 100 - total)
    grade = score_to_grade(score)

    caps: list[str] = []
    if any(f.severity is Severity.CRITICAL for f in findings):
        grade = worse(grade, "F")
        caps.append("є критична знахідка → F")
    if any(f.severity is Severity.HIGH for f in findings):
        if worse(grade, "C") != grade:
            caps.append("є знахідка високого рівня → не вище C")
        grade = worse(grade, "C")
    for finding in findings:
        if finding.grade_cap and worse(grade, finding.grade_cap) != grade:
            caps.append(f"{finding.title} → не вище {finding.grade_cap}")
            grade = worse(grade, finding.grade_cap)
    return GradeInfo(score=score, grade=grade, caps=caps, incomplete=incomplete)
