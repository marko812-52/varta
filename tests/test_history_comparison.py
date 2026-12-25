"""Історія містить тільки узагальнені описи, а виправлення потребують повторних доказів."""

from __future__ import annotations

import json

import pytest

from tests.conftest import GOOD_HEADERS, FakeResolver, ScanHarness, good_dns, good_site
from tests.test_scoring import finding, result
from varta.engine.runner import Scanner
from varta.knowledge.catalog import builtin_catalog
from varta.models import Category, CheckStatus, Coverage, ScanReport, Severity
from varta.report.history import MAX_CHANGE_GROUPS, Comparison, Observations
from varta.targets import TargetKind

pytestmark = pytest.mark.usefixtures("virtual_time")


def diff(old: ScanReport, new: ScanReport) -> Comparison:
    return Observations.from_report(new).compare(Observations.from_report(old))


async def pair(harness: ScanHarness) -> tuple[ScanReport, ScanReport]:
    harness.site = good_site("example.test")
    headers = GOOD_HEADERS.copy()
    del headers["strict-transport-security"]
    harness.site.routes["https://example.test/"] = (200, headers, "<html></html>")
    old = await harness.run("example.test", categories=[Category.WEB])
    harness.site = good_site("example.test")
    new = await harness.run("example.test", categories=[Category.WEB])
    assert diff(old, new)["fixed"] == 1
    return old, new


async def test_coverage_changes_explain_why_no_fix(harness: ScanHarness) -> None:
    old, new = await pair(harness)
    for field, reason in (
        ("budget", "ліміт запитів"),
        ("timeout", "з’єднання"),
        ("scheme", "плану"),
        ("version", "версія"),
        ("database", "баз даних"),
        ("exclusions", "виключені"),
        ("missing", "бракує"),
        ("duplicate", "повторюється"),
        ("conflict", "суперечить"),
        ("stopped", "достроково"),
        ("changed_limits", "обмеження"),
        ("incomplete", "завершилися"),
    ):
        changed = new.model_copy(deep=True)
        check = next(c for c in changed.checks if c.check_id == "web.headers")
        if field == "budget":
            changed.request_budget += 1
        elif field == "timeout":
            changed.config["read_timeout_s"] += 1
        elif field == "scheme":
            changed.config["retest"]["schemes"] = ["http"]
        elif field == "version":
            changed.tool.version = "PRIVATE"
        elif field == "database":
            changed.tool.databases["PRIVATE"] = "2026"
        elif field == "exclusions":
            changed.config["retest"]["exclusions"] = True
        elif field == "missing":
            del changed.config["retest"]["ports"]
        elif field == "duplicate":
            changed.checks.append(check)
        elif field == "conflict":
            check.status = CheckStatus.FAILED
        elif field == "stopped":
            changed.stopped_early = True
        elif field == "changed_limits":
            check.limits.append("PRIVATE")
        else:
            changed.by_category["web"].incomplete = True
        row = diff(old, changed)
        assert not row["comparable"] and not row["fixed"], field
        assert reason in " ".join(row["comparison_reasons"]), field
        assert row["not_retested"] == 1 and row["changes"][0]["reason"], field
        assert "PRIVATE" not in json.dumps(row, ensure_ascii=False)


async def test_condition_requires_consistent_and_sufficient_evidence(harness: ScanHarness) -> None:
    old, new = await pair(harness)
    before = next(c for c in old.checks if c.check_id == "web.headers")
    after = next(c for c in new.checks if c.check_id == "web.headers")
    fp = before.findings[0].fingerprint
    after.verified_absent[fp] = 1
    row = diff(old, new)
    assert row["comparable"] and row["not_retested"] == 1
    assert "менше" in row["changes"][0]["reason"]

    after.verified_absent[fp] = 0
    assert "не підтвердила" in diff(old, new)["changes"][0]["reason"]
    after.verified_absent[fp] = 2
    before.verified_absent[fp] = 2
    row = diff(old, new)
    assert not row["comparable"] and not row["fixed"]
    del before.verified_absent[fp]

    before.limits.append("PRIVATE")
    assert not diff(old, new)["comparable"]
    after.limits.append("PRIVATE")
    row = diff(old, new)
    assert row["comparable"] and not row["fixed"]
    assert "обмеження" in row["changes"][0]["reason"]
    assert "PRIVATE" not in json.dumps(row, ensure_ascii=False)


async def test_identical_invalid_settings_do_not_prove_coverage(harness: ScanHarness) -> None:
    old, new = await pair(harness)
    for key, value in (
        ("schemes", ["PRIVATE"]),
        ("ports", [True]),
        ("ports", []),
        ("categories", ["PRIVATE"]),
        ("categories", {}),
        ("passive_only", 0),
        ("exclusions", None),
    ):
        before, after = old.model_copy(deep=True), new.model_copy(deep=True)
        for report in (before, after):
            report.config["retest"][key] = value
        row = diff(before, after)
        assert not row["comparable"] and not row["fixed"]
        assert "план" in " ".join(row["comparison_reasons"])
        assert "PRIVATE" not in json.dumps(row, ensure_ascii=False)


async def test_history_changes_are_private_aggregated_and_bounded(harness: ScanHarness) -> None:
    old, new = await pair(harness)
    old.targets = new.targets = ["example.com"]
    old.checks = [result()]
    old.checks[0].coverage = Coverage.COMPLETE
    # Відомі статичні назви, шаблони зі змінними, невідомий код із чужого звіту.
    codes = [
        t.code
        for t in builtin_catalog().templates.values()
        if t.category is Category.WEB and "{{" not in t.title
    ][: MAX_CHANGE_GROUPS + 3]
    items = [finding(code, i, severity=Severity.LOW) for i, code in enumerate(codes)]
    items.extend(finding("WEB-COOKIE-NO-SECURE-SESSION", i) for i in range(4))
    unknown = finding("WEB-HDR-HSTS-MISSING", len(items))
    unknown.code = "PRIVATE_CODE"
    items.append(unknown)
    for f in items:
        f.title = f.summary = f.location = "PRIVATE_TEXT"
        f.evidence[0].summary = "PRIVATE_EVIDENCE"
        f.evidence[0].data = {"PRIVATE": True}
        f.params["name"] = "PRIVATE_COOKIE"
    new.checks = [result(*items)]
    new.checks[0].coverage = Coverage.COMPLETE
    row = diff(old, new)
    assert row["comparable"] and not row["comparison_reasons"]
    assert row["new"] == len(items)
    assert len(row["changes"]) == MAX_CHANGE_GROUPS
    assert row["changes_omitted"] > 0
    assert sum(g["count"] for g in row["changes"]) + row["changes_omitted"] == len(items)
    assert any(g["count"] == 4 and "Secure" in g["label"] for g in row["changes"])
    encoded = json.dumps(row, ensure_ascii=False)
    assert "PRIVATE" not in encoded and "example.com" not in encoded and "{{" not in encoded
    assert all(f.fingerprint not in encoded for f in items)
    new.checks[0].findings.reverse()
    assert diff(old, new) == row


async def mail(harness: ScanHarness, primary: FakeResolver, secondary: FakeResolver) -> ScanReport:
    # Домен існує. Пропущений запис означає NODATA, відмінний від NXDOMAIN.
    for resolver in (primary, secondary):
        for kind in ("NS", "MX", "TXT"):
            resolver.records.setdefault(("example.test", kind), "nodata")
    scanner = Scanner(
        harness.settings,
        transport=harness.site.transport,
        resolver=primary,
        confirm_resolver=secondary,
        handshaker=harness.tls,
        write_files=False,
    )
    plan = harness.plan("example.test", kind=TargetKind.MAIL_DOMAIN, categories=[Category.MAIL])
    return await scanner.run(plan)


async def test_mail_policy_presence_uses_existing_agreeing_replies(harness: ScanHarness) -> None:
    old = await mail(harness, FakeResolver(), FakeResolver())
    primary, secondary = good_dns("example.test"), good_dns("example.test")
    new = await mail(harness, primary, secondary)
    row = diff(old, new)
    assert row["comparable"], row["comparison_reasons"]
    assert row["fixed"] == 2
    assert {g["label"] for g in row["changes"] if g["status"] == "fixed"} == {
        "Немає SPF-запису",
        "Немає політики DMARC",
    }
    for host in ("example.test", "_dmarc.example.test"):
        assert primary.queries.count((host, "TXT")) == 1
        assert secondary.queries.count((host, "TXT")) == 1

    # Відсутність необов’язкового rua дає примітку, а пряму політику видно обом.
    direct = good_dns("example.test")
    direct.records["_dmarc.example.test", "TXT"] = ["v=DMARC1; p=quarantine"]
    assert diff(old, await mail(harness, direct, FakeResolver(direct.records)))["fixed"] == 2

    for conflict in (FakeResolver(), FakeResolver({k: "timeout" for k in primary.records})):
        unknown = await mail(harness, primary, conflict)
        assert not diff(old, unknown)["fixed"]
        assert not any(c.verified_absent for c in unknown.checks)

    for spf, dmarc in (
        (["v=spf1 +all"], ["v=DMARC1; p=none"]),
        (["v=spf1 -all/9"], ["v=DMARC1; p=reject; p=none"]),
        (["v=spf1 -all", "v=spf1 mx -all"], ["v=DMARC1; p=reject", "v=DMARC1; p=none"]),
        (["v=spf1 ip4:invalid -all"], ["v=DMARC1; p=reject; t=y; rua=mailto:a@example.test"]),
    ):
        records: dict[tuple[str, str], list[str] | str] = {
            ("example.test", "TXT"): spf,
            ("_dmarc.example.test", "TXT"): dmarc,
        }
        invalid = await mail(harness, FakeResolver(records), FakeResolver(records))
        assert not diff(old, invalid)["fixed"]
        assert not any(c.verified_absent for c in invalid.checks)
