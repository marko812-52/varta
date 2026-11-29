"""Кольоровий підсумок у терміналі (rich)."""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from sec_auditor.core.text import printable
from sec_auditor.knowledge.explainer import TemplateExplainer
from sec_auditor.models import CheckStatus, ScanReport, Severity

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red3",
    Severity.HIGH: "bold white on dark_orange3",
    Severity.MEDIUM: "bold black on gold3",
    Severity.LOW: "bold white on dodger_blue3",
    Severity.INFO: "white on grey42",
}
GRADE_STYLE = {
    "A": "green3",
    "B": "chartreuse3",
    "C": "gold3",
    "D": "dark_orange",
    "E": "orange_red1",
    "F": "red3",
}


def _safe(text: object) -> str:
    """Дані для виводу в термінал: без керівних символів і без розмітки rich."""
    return escape(printable(str(text)))


def severity_badge(severity: Severity) -> Text:
    return Text(f" {severity.label} ", style=SEVERITY_STYLE[severity])


def print_report(report: ScanReport, console: Console, *, show_info: bool = False) -> None:
    explainer = TemplateExplainer()
    g = report.overall
    style = GRADE_STYLE.get(g.grade, "grey50")
    score = f"{g.score}/100" if g.score is not None else "—"
    header = Text.assemble(
        (f" {g.grade} ", f"bold white on {style}"),
        "  ",
        (score, "bold"),
        "   ",
        (", ".join(report.targets), "bold"),
        "\n",
        (
            f"режим: {report.mode.label} · {report.intensity.label} · {report.duration_s:.1f} с · "
            f"запитів: {report.requests_made}/{report.request_budget}",
            "grey62",
        ),
    )
    console.print(Panel(header, title="sec-auditor", border_style=style, expand=False))

    counts = Text()
    for sev in reversed(Severity):
        counts.append_text(severity_badge(sev))
        counts.append(f" {report.summary.get(sev.value, 0)}   ")
    console.print(counts)
    cats = "  ".join(
        f"[{GRADE_STYLE.get(c.grade, 'grey50')}]{c.grade}[/] {name}"
        for name, c in (
            (label, report.by_category[key])
            for key, label in _CATEGORY_LABELS
            if key in report.by_category
        )
    )
    if cats:
        console.print(f"За категоріями: {cats}")
    for cap in g.caps:
        console.print(f"[gold3]• обмеження оцінки:[/] {_safe(cap)}")
    if g.incomplete:
        console.print("[gold3]• частину перевірок не виконано — оцінка неповна[/]")
    console.print()
    console.print(_safe(explainer.executive_summary(report)))

    findings = [f for f in report.all_findings() if show_info or f.severity is not Severity.INFO]
    if findings:
        table = Table(show_lines=False, header_style="bold", expand=True)
        table.add_column("#", justify="right", width=3)
        table.add_column("Рівень", width=10)
        table.add_column("CVSS", justify="right", width=5)
        table.add_column("Знахідка", ratio=3)
        table.add_column("Доказ", width=13)
        for i, f in enumerate(findings, 1):
            table.add_row(
                str(i),
                severity_badge(f.severity),
                f"{f.cvss.score:.1f}" if f.cvss else "—",
                Text.assemble(
                    (printable(f.title), "bold"), "\n", (printable(f.location), "grey62")
                ),
                f.evidence_level.label,
            )
        console.print(table)
    hidden = len(report.all_findings()) - len(findings)
    if hidden:
        console.print(f"[grey62]+ приміток (Info): {hidden} — див. HTML-звіт або --show-info[/]")

    problems = [f for f in report.all_findings() if f.severity is not Severity.INFO]
    if problems:
        console.print("\n[bold]Що виправити першим:[/]")
        for i, f in enumerate(explainer.prioritize(problems)[:3], 1):
            console.print(f"  {i}. {_safe(f.title)} — [grey62]{_safe(f.summary)}[/]")

    not_checked = [c for c in report.checks if c.status in (CheckStatus.ERROR, CheckStatus.SKIPPED)]
    for c in not_checked:
        console.print(
            f"[gold3]• не перевірено:[/] {_safe(c.name)} — {_safe(c.error or c.skipped_reason)}"
        )
    if report.stopped_early:
        console.print(f"[gold3]• скан зупинено достроково: {_safe(report.stop_reason)}[/]")
    for name, info in report.tool.databases.items():
        console.print(f"[grey62]• база {_safe(name)}: {_safe(info)}[/]")
    if report.report_dir:
        files = ["report.html", "report.json", "audit-log.jsonl", *report.artifacts.values()]
        console.print(f"\nЗвіти: {_safe(report.report_dir)}  ({_safe(', '.join(files))})")


_CATEGORY_LABELS = [
    ("web", "Вебсайт"),
    ("tls", "TLS"),
    ("mail", "Пошта/DNS"),
    ("code", "Код"),
    ("infra", "Інфраструктура"),
    ("host", "Система"),
]
