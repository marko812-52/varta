"""HTML-звіт: один файл без зовнішніх ресурсів — можна надіслати клієнту чи зберегти в PDF.

Безпека самого звіту: увесь вміст з цілі (заголовки, назви cookies, DNS-записи) екранується
Jinja2 (autoescape). Звіт має власну CSP у <meta>: дозволено лише наш вбудований CSS і JS
(за SHA-256-хешем), тож навіть якби в дані потрапив скрипт — браузер його не виконає.
"""

from __future__ import annotations

import base64
import hashlib
from functools import lru_cache
from importlib import resources

from jinja2 import Environment, PackageLoader, select_autoescape

from sec_auditor.knowledge.explainer import PLATFORM_LABELS, TemplateExplainer
from sec_auditor.models import ScanReport, Severity
from sec_auditor.report.view import good_items, not_checked_items


def _csp_hash(content: str) -> str:
    digest = hashlib.sha256(content.encode("utf-8")).digest()
    return "sha256-" + base64.b64encode(digest).decode("ascii")


@lru_cache(maxsize=1)
def _assets() -> tuple[str, str]:
    folder = resources.files("sec_auditor.report") / "templates"
    return (folder / "report.css").read_text(encoding="utf-8"), (folder / "report.js").read_text(
        encoding="utf-8"
    )


def report_csp() -> str:
    """CSP для HTML-звіту (той самий рядок ставить і локальний веб-сервер у заголовку)."""
    css, js = _assets()
    return (
        f"default-src 'none'; style-src '{_csp_hash(css)}'; script-src '{_csp_hash(js)}'; "
        "img-src data:; base-uri 'none'; form-action 'none'"
    )


@lru_cache(maxsize=1)
def _env() -> Environment:
    env = Environment(
        loader=PackageLoader("sec_auditor.report", "templates"),
        autoescape=select_autoescape(["html", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.globals["platform_label"] = lambda key: PLATFORM_LABELS.get(key, key)
    return env


def render_html(report: ScanReport) -> str:
    css, js = _assets()
    explainer = TemplateExplainer()
    findings = report.all_findings()
    problems = [f for f in findings if f.severity is not Severity.INFO]
    template = _env().get_template("report.html.j2")
    return template.render(
        report=report,
        findings=findings,
        priorities=explainer.prioritize(problems)[:5],
        summary_text=explainer.executive_summary(report),
        good=good_items(report),
        not_checked=not_checked_items(report),
        severities=list(reversed(Severity)),
        css=css,
        js=js,
        csp=report_csp(),
        grade_class=report.overall.grade.lower() if report.overall.grade != "—" else "na",
    )
