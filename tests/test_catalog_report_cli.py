"""Каталог знахідок, звіти, розбір цілей і командний рядок."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sec_auditor.checks.base import load_checks
from sec_auditor.cli import app
from sec_auditor.engine.planner import PlanError, Planner, ScanRequest
from sec_auditor.knowledge.catalog import builtin_catalog, render
from sec_auditor.knowledge.explainer import TemplateExplainer, plural_index
from sec_auditor.models import ScanReport
from sec_auditor.report.html import _assets, render_html, report_csp
from sec_auditor.report.json_out import json_schema
from sec_auditor.targets import (
    HostClass,
    TargetKind,
    classify_host,
    mail_domain_for,
    organizational_domain,
    parse_web_target,
)
from tests.conftest import ScanHarness

# --- каталог ----------------------------------------------------------------------------


def test_every_declared_code_exists_in_catalog() -> None:
    catalog = builtin_catalog()
    for check in load_checks().values():
        for code in check.codes:
            assert code in catalog.templates, f"{check.id}: {code} немає в каталозі"


def test_templates_are_complete() -> None:
    for code, t in builtin_catalog().templates.items():
        assert t.cwe or t.severity is not None, f"{code}: немає CWE"
        for text in (t.title, t.summary, t.simple, t.technical, t.impact, t.fix["generic"]):
            assert text.strip(), code
        for ref in t.references:
            assert ref.startswith("https://"), f"{code}: посилання не https — {ref}"


def test_render_leaves_unknown_placeholders_visible() -> None:
    assert render("{{a}} і {{ b }}", {"a": 1}) == "1 і {{ b }}"
    assert (
        render("server { return 301 https://$host$request_uri; }", {})
        == "server { return 301 https://$host$request_uri; }"
    )


def test_plurals() -> None:
    assert [plural_index(n) for n in (1, 2, 5, 11, 12, 21, 22, 25, 101, 111)] == [
        0,
        1,
        2,
        2,
        2,
        0,
        1,
        2,
        0,
        2,
    ]


# --- звіти -------------------------------------------------------------------------------


async def test_html_report_csp_hashes_match_assets(harness: ScanHarness) -> None:
    report = await harness.run("example.com")
    css, js = _assets()
    csp = report_csp()
    for asset in (css, js):
        digest = base64.b64encode(hashlib.sha256(asset.encode()).digest()).decode()
        assert f"sha256-{digest}" in csp
    html = render_html(report)
    assert "style=" not in html  # inline-стилі заборонені CSP — їх у шаблоні бути не повинно
    assert len(re.findall(r"<script>", html)) == 1
    # Хеші мають збігатися з тим, що справді вбудовано в готовий файл (а не лише з .css/.js):
    # зайвий пробіл чи перенос, доданий шаблоном, — і браузер заблокує стиль або скрипт.
    meta = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html)
    assert meta
    for tag in ("style", "script"):
        block = re.search(rf"<{tag}>(.*?)</{tag}>", html, re.S)
        assert block
        digest = base64.b64encode(hashlib.sha256(block.group(1).encode()).digest()).decode()
        assert f"sha256-{digest}" in meta.group(1)


async def test_html_report_fits_narrow_screens(harness: ScanHarness) -> None:
    # На телефоні (≈390 px) звіт не має бути ширшим за екран: таблиця знахідок гортається вбік
    # у власному блоці (доступному й з клавіатури), а довгі посилання переносяться.
    report = await harness.run("example.com")
    assert report.all_findings()  # інакше таблиці у звіті немає і перевіряти нічого
    html = render_html(report)
    assert re.search(
        r'<div class="table-scroll" role="region" aria-label="[^"]+" tabindex="0">\s*<table>', html
    )
    css, _ = _assets()
    assert re.search(r"(?m)^a\{[^}]*overflow-wrap:anywhere", css)
    assert ".table-scroll{overflow-x:auto}" in css


async def test_json_report_matches_schema_shape(harness: ScanHarness) -> None:
    report = await harness.run("example.com")
    data = json.loads(
        (harness.settings.reports_dir / report.scan_id / "report.json").read_text(encoding="utf-8")
    )
    schema = json_schema()
    assert set(schema["required"]) <= set(data)
    assert data["schema_version"]
    assert ScanReport.model_validate(data).overall.grade == report.overall.grade


async def test_executive_summary(harness: ScanHarness) -> None:
    report = await harness.run("example.com")
    assert "оцінка A (100/100)" in TemplateExplainer().executive_summary(report)


# --- цілі та планувальник -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "host", "port", "scheme"),
    [
        ("example.com", "example.com", None, None),
        ("https://Example.COM:8443/app", "example.com", 8443, "https"),
        ("http://localhost:8000", "localhost", 8000, "http"),
        ("приклад.укр", "xn--80aikifvh.xn--j1amh", None, None),
    ],
)
def test_parse_web_target(text: str, host: str, port: int | None, scheme: str | None) -> None:
    t = parse_web_target(text)
    assert (t.host, t.port, t.scheme) == (host, port, scheme)


@pytest.mark.parametrize(
    "text", ["", "not a domain", "http://", "ftp://example.com", "https://exa mple.com"]
)
def test_invalid_targets(text: str) -> None:
    with pytest.raises(ValueError):
        parse_web_target(text)


def test_domain_helpers() -> None:
    assert mail_domain_for("www.example.com") == "example.com"
    assert organizational_domain("mail.lpnu.ua") == "lpnu.ua"
    assert organizational_domain("shop.example.com.ua") == "example.com.ua"
    assert classify_host("127.0.0.1") is HostClass.LOCAL
    assert classify_host("192.168.1.5") is HostClass.PRIVATE
    assert classify_host("example.com") is HostClass.PUBLIC


def test_planner_rejects_unsupported_kinds_with_explanation(settings) -> None:  # type: ignore[no-untyped-def]
    planner = Planner(settings)
    with pytest.raises(PlanError, match="етап"):
        planner.build(ScanRequest(targets=["example.com"], kind=TargetKind.HOST))
    # Образи окремим етапом не заплановано: чесно «ще не зроблено» + що вже є (Dockerfile, compose).
    with pytest.raises(PlanError, match=r"ще не зроблено.*Dockerfile"):
        planner.build(ScanRequest(targets=["example.com"], kind=TargetKind.IMAGE))
    # Перевірка коду вже є (етап 5), але «example.com» — не папка.
    with pytest.raises(PlanError, match="не існує"):
        planner.build(ScanRequest(targets=["example.com"], kind=TargetKind.CODE))
    with pytest.raises(PlanError):
        planner.build(ScanRequest(targets=[]))


def test_planner_dry_run_lists_requests(settings) -> None:  # type: ignore[no-untyped-def]
    plan = Planner(settings).build(ScanRequest(targets=["example.com", "example.com"]))
    assert len(plan.targets) == 1  # дублікати прибрано
    requests = plan.planned_requests()
    assert requests and all(r.kind in {"http", "dns", "tls"} for _, r in requests)
    assert "План перевірки" in plan.describe()


# --- CLI -----------------------------------------------------------------------------------

runner = CliRunner()


def test_cli_dry_run_sends_nothing(tmp_path) -> None:  # type: ignore[no-untyped-def]
    result = runner.invoke(
        app,
        [
            "scan",
            "example.com",
            "--dry-run",
            "--out",
            str(tmp_path),
            "--permits",
            str(tmp_path / "p"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Dry-run" in result.output and "нічого не надіслано" in result.output
    assert not any(tmp_path.iterdir())


def test_cli_usage_errors(tmp_path) -> None:  # type: ignore[no-untyped-def]
    assert runner.invoke(app, ["scan", "not a domain", "--out", str(tmp_path)]).exit_code == 2
    assert (
        runner.invoke(
            app, ["scan", "example.com", "--rate", "100", "--out", str(tmp_path)]
        ).exit_code
        == 2
    )
    assert (
        runner.invoke(
            app, ["scan", "example.com", "--only", "nope", "--out", str(tmp_path)]
        ).exit_code
        == 2
    )


def test_cli_schema_and_stop(tmp_path) -> None:  # type: ignore[no-untyped-def]
    result = runner.invoke(app, ["schema"])
    assert result.exit_code == 0 and json.loads(result.output)["title"]
    result = runner.invoke(app, ["stop", "--reports", str(tmp_path)])
    assert result.exit_code == 0 and (tmp_path / "STOP").exists()


def test_cli_scan_and_exit_codes(
    harness: ScanHarness, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sec_auditor.termui as termui

    monkeypatch.setattr(
        termui, "Scanner", lambda settings, events: harness.scanner(settings, events)
    )
    out = tmp_path / "out"
    result = runner.invoke(
        app, ["scan", "example.com", "--out", str(out), "--permits", str(tmp_path / "p")]
    )
    assert result.exit_code == 0, result.output
    assert "sec-auditor" in result.output and "google" not in result.output
    assert any((out).iterdir())
    harness.site.routes["http://example.com/"] = (
        200,
        {"content-type": "text/html"},
        "<html></html>",
    )
    result = runner.invoke(
        app,
        [
            "scan",
            "example.com",
            "--out",
            str(out),
            "--fail-on",
            "medium",
            "--permits",
            str(tmp_path / "p"),
        ],
    )
    assert result.exit_code == 1, result.output


def test_terminal_chat_flow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, harness: ScanHarness
) -> None:
    import sec_auditor.termui as termui

    monkeypatch.setattr(
        termui, "Scanner", lambda settings, events: harness.scanner(settings, events)
    )
    result = runner.invoke(
        app,
        ["chat", "--reports", str(tmp_path), "--permits", str(tmp_path / "p")],
        input="перевір example.com\nтак\nщо першим?\nвихід\n",
    )
    assert result.exit_code == 0, result.output
    assert "План перевірки" in result.output
    assert "оцінка A" in result.output
