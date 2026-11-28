"""CVSS 3.1 і оцінка A–F."""

from __future__ import annotations

import pytest

from sec_auditor.knowledge.catalog import builtin_catalog
from sec_auditor.models import Category, CheckResult, CheckStatus, Evidence, Finding, Mode, Severity
from sec_auditor.scoring.cvss import CvssError, base_score, roundup, severity_from_score
from sec_auditor.scoring.grade import compute_grade, score_to_grade

# --- CVSS ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 4.2),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
        ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_base_scores_match_specification(vector: str, score: float) -> None:
    assert base_score(vector) == score


def test_roundup_uses_spec_integer_method() -> None:
    assert roundup(4.0) == 4.0
    assert roundup(4.02) == 4.1
    assert roundup(4.000001) == 4.0  # без похибки float, як вимагає специфікація 3.1


@pytest.mark.parametrize(
    "vector",
    [
        "CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # 3.0 приймаємо, 4.0 — інша модель
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ],
)
def test_invalid_vectors_are_rejected(vector: str) -> None:
    with pytest.raises(CvssError):
        base_score(vector)


@pytest.mark.parametrize(
    ("score", "severity"),
    [
        (0.0, Severity.INFO),
        (0.1, Severity.LOW),
        (3.9, Severity.LOW),
        (4.0, Severity.MEDIUM),
        (6.9, Severity.MEDIUM),
        (7.0, Severity.HIGH),
        (8.9, Severity.HIGH),
        (9.0, Severity.CRITICAL),
    ],
)
def test_qualitative_scale(score: float, severity: Severity) -> None:
    assert severity_from_score(score) is severity


# --- оцінка --------------------------------------------------------------------------


def finding(code: str, n: int = 0, *, severity: Severity | None = None) -> Finding:
    f = builtin_catalog().build(
        code,
        check_id="t",
        location=f"https://example.com/{n}",
        evidence=[Evidence(source=f"s{n}", summary="x")],
    )
    return f.model_copy(update={"severity": severity}) if severity else f


def result(*findings: Finding, status: CheckStatus | None = None) -> CheckResult:
    return CheckResult(
        check_id="t",
        name="t",
        category=Category.WEB,
        target="example.com",
        mode=Mode.PASSIVE,
        status=status or (CheckStatus.FAILED if findings else CheckStatus.PASSED),
        findings=list(findings),
    )


def test_bands() -> None:
    assert [score_to_grade(s) for s in (100, 90, 89, 80, 79, 70, 60, 50, 49, 0)] == list(
        "AABBCCDEFF"
    )


def test_clean_result_is_a() -> None:
    g = compute_grade([result()])
    assert (g.score, g.grade, g.caps) == (100, "A", [])


def test_info_findings_cost_nothing() -> None:
    assert (
        compute_grade([result(finding("WEB-HDR-HSTS-MISSING", severity=Severity.INFO))]).score
        == 100
    )


def test_high_caps_at_c() -> None:
    g = compute_grade([result(finding("WEB-HDR-HSTS-MISSING", severity=Severity.HIGH))])
    assert g.score == 80 and g.grade == "C" and g.caps


def test_critical_is_f() -> None:
    g = compute_grade([result(finding("WEB-HDR-HSTS-MISSING", severity=Severity.CRITICAL))])
    assert g.score == 60 and g.grade == "F"


def test_medium_and_low_penalties_are_capped() -> None:
    mediums = [finding("WEB-HDR-HSTS-MISSING", i, severity=Severity.MEDIUM) for i in range(10)]
    assert compute_grade([result(*mediums)]).score == 60  # −8 × 10, але не більше −40
    lows = [finding("WEB-HDR-HSTS-MISSING", i, severity=Severity.LOW) for i in range(10)]
    assert compute_grade([result(*lows)]).score == 85  # −3 × 10, але не більше −15


def test_catalog_grade_caps() -> None:
    g = compute_grade([result(finding("WEB-HTTPS-UNAVAILABLE"))])
    assert g.grade == "F"
    legacy = compute_grade([result(finding("TLS-LEGACY-PROTOCOL"))])
    assert legacy.score == 97 and legacy.grade == "B"


def test_errors_mark_incomplete_but_do_not_change_score() -> None:
    g = compute_grade([result(), result(status=CheckStatus.ERROR)])
    assert g.score == 100 and g.incomplete


def test_nothing_evaluated() -> None:
    g = compute_grade([result(status=CheckStatus.ERROR), result(status=CheckStatus.SKIPPED)])
    assert g.score is None and g.grade == "—"
