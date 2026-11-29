"""Готує «живий зразок звіту» для сторінки проєкту (site/) зі справжнього звіту sec-auditor.

Запуск (з кореня репозиторію):

    uv run python -m lab                                        # стенд на 127.0.0.1:8088
    uv run audit scan http://127.0.0.1:8088 -i deep --out <тека>
    uv run python packaging/site_sample.py <тека>/<скан>/report.json

Що робить:
1. Перевіряє, що звіт можна публікувати: лише стенд lab/ (цей комп'ютер) або ПАСИВНА перевірка
   google.com. Будь-яка інша ціль — відмова (правило проєкту: жодних даних про чужі сайти).
2. Пише site/js/sample-data.js — підсумок, «що виправити першим», три знахідки для картки
   «коротко / просто / технічно» і кроки симуляції F → A.
3. Копіює report.html у site/report/lab.html (повний звіт для кнопки «Відкрити повний звіт»).

Кроки F → A рахує справжня функція compute_grade() з оцінювання програми, тож цифри на сторінці
не вигадані: це «що буде з балом, якщо прибирати знахідки цього звіту по черзі».
"""

from __future__ import annotations

import json
import shutil
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

from sec_auditor.knowledge.explainer import TemplateExplainer
from sec_auditor.models import CheckResult, CheckStatus, Finding, ScanReport, Severity
from sec_auditor.scoring.grade import PENALTY, PENALTY_LIMIT, compute_grade

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

# Знахідки для інтерактивної картки: (код, частина адреси, платформа для «Як виправити»).
CARD_FINDINGS = [
    ("WEB-SQLI-ERROR", "/product", "python"),
    ("WEB-XSS-REFLECTED", "/search", "python"),
    ("WEB-EXPOSED-SECRET-FILE", "/.env", "nginx"),
]

# Кроки симуляції: що «виправляємо» на кожному кроці. Порядок — як у «що виправити першим».
Step = tuple[str, Callable[[Finding], bool]]
SIM_STEPS: list[Step] = [
    ("SQL-ін'єкція", lambda f: f.code == "WEB-SQLI-ERROR"),
    ("Усі знахідки High: .env, .git, CORS, JWT", lambda f: f.severity is Severity.HIGH),
    (
        "HTTPS, відбитий XSS і відкрите перенаправлення",
        lambda f: (
            f.code
            in {
                "WEB-HTTPS-UNAVAILABLE",
                "WEB-HTTP-NO-REDIRECT",
                "WEB-XSS-REFLECTED",
                "WEB-OPEN-REDIRECT",
            }
        ),
    ),
    (
        "Решта Medium: cookies, кеш, налагодження, застаріле ПЗ",
        lambda f: f.severity is Severity.MEDIUM,
    ),
    (
        "Усі Low: CSP, SameSite, nosniff, SRI, методи, строк JWT",
        lambda f: f.severity is Severity.LOW,
    ),
]


def ensure_publishable(report: ScanReport) -> str:
    """Повертає назву джерела або зупиняє скрипт, якщо звіт не можна викладати на сторінку."""
    # "127.0.0.1:8088" → "127.0.0.1", "[::1]:8088" → "::1", "google.com" → "google.com"
    hosts = {urlsplit("//" + target).hostname or target for target in report.targets}
    if hosts <= LOCAL_HOSTS:
        return "lab"
    if hosts == {"google.com"} and report.mode.value == "passive":
        return "google"
    sys.exit(
        f"Відмова: звіт для {', '.join(report.targets)} публікувати не можна (лише lab/ або пасивний google.com)."
    )


def explain_grade(findings: list[Finding], grade: str, caps: list[str]) -> dict[str, object]:
    """Чому саме така оцінка — з тих самих правил, що в grade.py.

    penalties — штрафи за рівнями (з позначкою, де спрацювала сумарна межа);
    reason — чому літера саме така.
    """
    penalties: list[str] = []
    for severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        count = len([f for f in findings if f.severity is severity])
        if not count:
            continue
        raw = count * PENALTY[severity]
        limit = PENALTY_LIMIT.get(severity)
        if limit is not None and raw > limit:
            penalties.append(f"{count} {severity.label}: −{limit} (межа; без неї було б −{raw})")
        else:
            penalties.append(f"{count} {severity.label}: −{raw}")

    if caps:
        reason = caps[0]
    elif grade == "F":
        reason = "бал менший за 50 → F"
    else:
        reason = f"бал у межах літери {grade}"
    # Обмеження «немає HTTPS → F» не потрапляє в caps, якщо бал і так дає F, — але про нього
    # варто сказати: інакше здається, що вистачить підняти бал.
    if any(f.grade_cap == "F" for f in findings) and not caps:
        reason += "; без HTTPS вище F однаково не буде"
    return {"penalties": penalties, "reason": reason}


def simulate(report: ScanReport) -> list[dict[str, object]]:
    """Прибирає знахідки крок за кроком і щоразу рахує оцінку справжньою compute_grade()."""
    checks = [c for c in report.checks if c.status in (CheckStatus.PASSED, CheckStatus.FAILED)]

    def grade_for(keep: Callable[[Finding], bool]) -> tuple[dict[str, object], list[Finding]]:
        results: list[CheckResult] = []
        for check in checks:
            findings = [f for f in check.findings if keep(f)]
            status = CheckStatus.FAILED if findings else CheckStatus.PASSED
            results.append(check.model_copy(update={"findings": findings, "status": status}))
        info = compute_grade(results)
        left = [f for r in results for f in r.findings]
        score = info.score or 0
        return {
            "score": score,
            "grade": info.grade,
            "left": len([f for f in left if f.severity is not Severity.INFO]),
            **explain_grade(left, info.grade, info.caps),
        }, left

    removed: list[Callable[[Finding], bool]] = []
    start, _ = grade_for(lambda f: True)
    steps: list[dict[str, object]] = [{"label": "Звіт як є", "fixed": 0, **start}]
    for label, predicate in SIM_STEPS:
        before = len([f for c in checks for f in c.findings if not any(p(f) for p in removed)])
        removed.append(predicate)
        state, left = grade_for(lambda f: not any(p(f) for p in removed))
        steps.append({"label": label, "fixed": before - len(left), **state})
    return steps


def finding_card(report: ScanReport, code: str, where: str, platform: str) -> dict[str, object]:
    finding = next(f for f in report.all_findings() if f.code == code and where in f.location)
    fix_platform, fix_code = TemplateExplainer().fix(finding, platform)
    return {
        "code": finding.code,
        "title": finding.title,
        "severity": finding.severity.value,
        "cvss": finding.cvss.score if finding.cvss else None,
        "vector": finding.cvss.vector if finding.cvss else None,
        "confidence": finding.confidence.label,
        "evidence_level": finding.evidence_level.value,
        "location": finding.location,
        "levels": {
            "short": finding.summary,
            "simple": finding.simple,
            "technical": finding.technical,
        },
        "impact": finding.impact,
        "fix": finding.remediation["generic"],
        "fix_code": fix_code if fix_platform != "generic" else None,
        "fix_platform": fix_platform if fix_platform != "generic" else None,
        "evidence": [e.summary for e in finding.evidence],
        "classification": [
            *finding.classification.cwe,
            *finding.classification.owasp,
            *finding.classification.asvs,
            *finding.classification.attack,
        ],
    }


def build(report: ScanReport, source: str) -> dict[str, object]:
    findings = report.all_findings()
    problems = [f for f in findings if f.severity is not Severity.INFO]
    basis = report.authorizations[0]["granted_by"] if report.authorizations else "пасивний режим"
    return {
        "source": source,
        "target": ", ".join(report.targets),
        "version": report.tool.version,
        "date": report.finished_at.strftime("%d.%m.%Y"),
        "mode": report.mode.label,
        "intensity": report.intensity.label,
        "basis": basis,
        "requests": report.requests_made,
        "budget": report.request_budget,
        "duration_s": round(report.duration_s, 1),
        "grade": report.overall.grade,
        "score": report.overall.score,
        "caps": report.overall.caps,
        "total": len(findings),
        "severity": {s.value: report.summary.get(s.value, 0) for s in reversed(Severity)},
        "evidence": dict(Counter(f.evidence_level.value for f in findings)),
        "priorities": [f.title for f in TemplateExplainer().prioritize(problems)[:3]],
        "findings": [finding_card(report, *spec) for spec in CARD_FINDINGS],
        "steps": simulate(report),
    }


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("Використання: uv run python packaging/site_sample.py <шлях до report.json>")
    report_json = Path(sys.argv[1])  # sec-auditor: ignore[SAST-PY-PATH-TRAVERSAL] скрипт збирання для розробника, шлях вказує він сам
    report = ScanReport.model_validate_json(report_json.read_text(encoding="utf-8"))
    source = ensure_publishable(report)

    data = build(report, source)
    js = (
        "/* Згенеровано packaging/site_sample.py зі справжнього звіту sec-auditor. Не редагуйте вручну:\n"
        " * перегенеруйте скриптом після нового скану стенду lab/. */\n"
        "window.SA_SAMPLE = " + json.dumps(data, ensure_ascii=False, indent=2) + ";\n"
    )
    (SITE / "js" / "sample-data.js").write_text(js, encoding="utf-8")

    html = (report_json.parent / "report.html").read_text(encoding="utf-8")
    home = str(Path.home())
    if home in html or (report.report_dir and report.report_dir in html):
        sys.exit("Відмова: report.html містить локальні шляхи — їх не можна публікувати.")
    (SITE / "report").mkdir(exist_ok=True)
    shutil.copyfile(report_json.parent / "report.html", SITE / "report" / "lab.html")
    print(
        f"Готово: site/js/sample-data.js і site/report/lab.html ({data['total']} знахідок, оцінка {data['grade']})"
    )


if __name__ == "__main__":
    main()
