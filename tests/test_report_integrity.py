"""Повторна перевірка використовує докази, а не саму відсутність знахідки."""

from __future__ import annotations

import asyncio
import io
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from rich.console import Console

from tests.conftest import GOOD_HEADERS, ScanHarness, good_site
from tests.test_scoring import finding, result
from varta.checks.web.cookies import CookiesCheck
from varta.cli import EXIT_INCOMPLETE, _exit_code
from varta.code.consent import ConsentStore
from varta.config import Settings
from varta.core.auditlog import AuditLog
from varta.engine.context import CheckContext
from varta.engine.planner import Planner, ScanRequest, retest_request
from varta.engine.runner import _reserve_id
from varta.models import Category, CheckStatus, Coverage, Intensity, ScanReport
from varta.nlp.dialog import Conversation
from varta.report.history import Observations
from varta.report.terminal import print_report
from varta.scoring.grade import compute_grade
from varta.targets import TargetKind
from varta.ui.server import SCAN_ID_RE, UiState, create_app


def test_stop_and_skip_are_distinct() -> None:
    stopped = result(status=CheckStatus.SKIPPED)
    stopped.skipped_reason = "зупинено: тест"
    grade = compute_grade([result(), stopped])
    assert grade.score == 100 and grade.incomplete
    for reason in (Coverage.NOT_REQUESTED, Coverage.NOT_APPLICABLE):
        skipped = result(status=CheckStatus.SKIPPED)
        skipped.coverage = reason
        assert not compute_grade([result(), skipped]).incomplete


async def test_timeout_keeps_evidence_and_error(
    harness: ScanHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def partial(self: CookiesCheck, ctx: CheckContext) -> None:
        ctx.findings.append(finding("WEB-COOKIE-NO-SECURE"))
        raise TimeoutError

    monkeypatch.setattr(CookiesCheck, "run", partial)
    harness.site = good_site("example.test")
    report = await harness.run("example.test", categories=[Category.WEB])
    folder = harness.settings.reports_dir / report.scan_id
    saved = ScanReport.model_validate_json((folder / "report.json").read_bytes())
    cookies = next(c for c in saved.checks if c.check_id == "web.cookies")
    assert cookies.status is CheckStatus.ERROR and cookies.coverage is Coverage.INTERRUPTED
    assert cookies.findings and cookies.error and "перевищено час" in cookies.error
    assert saved.overall.incomplete and saved.by_category["web"].incomplete
    assert saved.overall.score is not None and saved.overall.score < 100
    assert _exit_code(saved, None) == EXIT_INCOMPLETE
    text = io.StringIO()
    print_report(saved, Console(file=text, width=200))
    assert "оцінка неповна" in text.getvalue() and "перервано" in text.getvalue()
    html = (folder / "report.html").read_text(encoding="utf-8")
    assert "неповна оцінка" in html and "перервано" in html
    assert UiState(harness.settings, "test", None).history()[0]["incomplete"]


async def test_legacy_18_to_one_is_not_six_fixes(harness: ScanHarness) -> None:
    harness.site = good_site("example.test")
    old = await harness.run("example.test", categories=[Category.WEB])
    old.targets = ["example.test"]
    old.config = {}
    old.checks = [
        result(finding("WEB-HDR-HSTS-MISSING", i)) if i < 6 else result() for i in range(18)
    ]
    for i, check in enumerate(old.checks):
        check.target = old.targets[0]
        check.check_id = f"test-{i}"
        for f in check.findings:
            f.check_id = check.check_id
    root = harness.settings.reports_dir
    old.scan_id = "20251001-010101-example.test"
    old.started_at = datetime(2025, 10, 1, tzinfo=UTC)
    folder = root / old.scan_id
    folder.mkdir()
    original = old.model_dump_json(exclude_none=True)
    (folder / "report.json").write_text(original, encoding="utf-8")
    new = old.model_copy(deep=True)
    new.started_at = (old.started_at + timedelta(seconds=1)).astimezone(
        timezone(-timedelta(hours=3))
    )
    new.scan_id = "20251001-010102-example.test"
    new.checks = [old.checks[-1]]
    (root / new.scan_id).mkdir()
    (root / new.scan_id / "report.json").write_text(new.model_dump_json(), encoding="utf-8")
    state = UiState(harness.settings, "test", None)
    row = next(r for r in state.history() if r["scan_id"] == new.scan_id)
    assert row["previous_started_at"] == old.started_at.isoformat()
    assert "_time" not in row
    assert row["fixed"] == 0 and row["not_retested"] == 6 and "previous_score" not in row
    assert row["comparison_reasons"] and not row["comparable"]
    assert all(g["status"] != "fixed" for g in row["changes"])
    assert state.load_report(old.scan_id).scan_id == old.scan_id
    assert (folder / "report.json").read_text(encoding="utf-8") == original
    replay = retest_request(new)
    assert replay.passive_only and replay.categories == [Category.WEB]
    assert "Старий звіт" in " ".join(replay.retest_notes)


async def test_history_needs_same_condition_and_complete_coverage(harness: ScanHarness) -> None:
    harness.site = good_site("example.test")
    headers = GOOD_HEADERS.copy()
    del headers["strict-transport-security"]
    del headers["content-security-policy"]
    headers["set-cookie"] = "sessionid=x; SameSite=Lax; HttpOnly"
    headers["cache-control"] = "no-store"
    harness.site.routes["https://example.test/"] = (200, headers, "<html></html>")
    old = await harness.run("example.test", categories=[Category.WEB])
    updated = GOOD_HEADERS.copy()
    del updated["content-security-policy"]
    del updated["x-content-type-options"]
    harness.site.routes["https://example.test/"] = (200, updated, "<html></html>")
    new = await harness.scanner().run(Planner(harness.settings).build(retest_request(old)))
    row = UiState(harness.settings, "test", None).history()[0]
    assert row["fixed"] == 1  # HSTS
    assert row["unchanged"] == 1  # CSP
    assert row["new"] == 1  # nosniff
    assert row["not_retested"] == 1  # cookie не було
    assert row["comparable"] and not row["comparison_reasons"] and not row["changes_omitted"]
    assert row["previous_started_at"] == old.started_at.isoformat()
    assert {g["status"] for g in row["changes"]} == {"fixed", "unchanged", "new", "not_retested"}
    assert all(g["reason"] and g["count"] == 1 for g in row["changes"])
    assert "_observations" not in row and "sessionid" not in json.dumps(row)
    prev = Observations.from_report(old)
    for reason in ("error", "skipped", "unknown", "smaller", "limited", "target", "fewer", "id"):
        changed = new.model_copy(deep=True)
        c = next(c for c in changed.checks if c.check_id == "web.headers")
        if reason in ("error", "skipped"):
            c.status = CheckStatus(reason)
        elif reason == "unknown":
            c.coverage = None
        elif reason == "smaller":
            changed.checks = [c]
        elif reason == "limited":
            c.limits = ["частковий результат"]
        elif reason == "target":
            c.target = "elsewhere.test"
        elif reason == "fewer":
            c.verified_absent = dict.fromkeys(c.verified_absent, 1)
        else:
            c.check_id = "another"
        diff = Observations.from_report(changed).compare(prev)
        assert diff["fixed"] == 0, reason
    updated["set-cookie"] = "sessionid=x; SameSite=Lax; HttpOnly; Secure"
    updated["cache-control"] = "no-store"
    after = await harness.run("example.test", categories=[Category.WEB])
    assert Observations.from_report(after).compare(prev)["fixed"] == 2


async def test_retest_only_proposes_current_plan(harness: ScanHarness) -> None:
    harness.site = good_site("example.test")
    report = await harness.run(
        "https://example.test/path?token=DO_NOT_KEEP",
        categories=[Category.WEB],
        intensity=Intensity.DEEP,
        passive_only=True,
        confirmed_private=["192.168.1.1"],
    )
    assert "DO_NOT_KEEP" not in report.model_dump_json()
    app = create_app(harness.settings, token="test")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1",
        headers={"x-session-token": "test"},
    ) as client:
        data = (await client.post(f"/api/reports/{report.scan_id}/retest")).json()
        assert data["job_id"] is None and data["reply"]["plan"]
    req = app.state.ui.conversation.pending_request
    assert req.targets == ["https://example.test"] and req.categories == [Category.WEB]
    assert req.passive_only and not req.confirmed_private


async def test_code_retest_preserves_offline_and_does_not_trust_consent(
    tmp_path: Path, harness: ScanHarness
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    report = await harness.run(
        str(project),
        kind=TargetKind.CODE,
        vulns="offline",
        git_history=False,
        sast=False,
        iac=False,
    )
    store = ConsentStore(harness.settings.data_dir)
    store.grant("osv", via="test")
    store.grant("depsdev", via="test")
    planner = Planner(harness.settings)
    replay = retest_request(report)
    code = planner.build(replay).targets[0].code
    assert code and replay.vulns == "offline"
    assert not code.history and not code.sast and not code.iac
    assert not code.freshness_online and code.vulns != "online"
    report.config["code"].update(vulns="online", freshness_online=True)
    report.config["retest"]["vulns"] = "online"
    chat = Conversation(planner)
    chat.propose(retest_request(report))
    store.revoke("osv")
    store.revoke("depsdev")
    changed = chat.handle_action("confirm")
    assert changed.plan and not changed.start_scan and not chat.take_confirmed_plan()
    plan = planner.build(retest_request(report))
    code = plan.targets[0].code
    assert code and not code.freshness_online and code.vulns != "online"
    assert plan.pending_consent == ["osv"]


async def test_retest_ipv6_port_is_unambiguous(harness: ScanHarness) -> None:
    harness.site = good_site("example.test")
    original = await harness.run("example.test", categories=[Category.WEB])
    original.targets = ["::1:8443"]
    original.config["retest"].update(schemes=["http"], ports=[8443])
    replay = Planner(harness.settings).build(retest_request(original))
    target = replay.targets[0].target
    assert (target.scheme, target.host, target.port) == ("http", "::1", 8443)


def test_reservation_is_atomic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime.now(UTC)
    with ThreadPoolExecutor(max_workers=8) as workers:
        ids = list(workers.map(lambda _: _reserve_id(tmp_path, now, "app", write=True), range(25)))
    assert len(set(ids)) == len(ids)
    assert all(SCAN_ID_RE.fullmatch(i) and (tmp_path / i).is_dir() for i in ids)
    tokens = iter(["1" * 12, "1" * 12, "2" * 12])
    monkeypatch.setattr("varta.engine.runner.secrets.token_hex", lambda n: next(tokens))
    label = "x..x" * 40
    first = _reserve_id(tmp_path, now, label, write=True)
    second = _reserve_id(tmp_path, now, label, write=True)
    assert first != second and ".." not in first and SCAN_ID_RE.fullmatch(second)


async def test_parallel_same_named_projects(
    settings: Settings, tmp_path: Path, harness: ScanHarness
) -> None:
    projects = [tmp_path / parent / "app" for parent in ("one", "two")]
    for root in projects:
        root.mkdir(parents=True)
    plans = [
        Planner(settings).build(
            ScanRequest(targets=[str(path)], kind=TargetKind.CODE, vulns="off", git_history=False)
        )
        for path in projects
    ]
    scans = await asyncio.gather(*(harness.scanner().run(plan) for plan in plans))
    state = UiState(settings, "test", None)
    assert len(state.history()) == 2
    for report in scans:
        assert state.load_report(report.scan_id).targets == report.targets
        log = state.report_dir(report.scan_id) / "audit-log.jsonl"
        assert AuditLog.verify(log)
        rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        assert [r["scan_id"] for r in rows if r["kind"] == "scan_started"] == [report.scan_id]
