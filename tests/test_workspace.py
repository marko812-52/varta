"""Експорт і довільне порівняння старих звітів лише на ПК."""

from __future__ import annotations

import json
from datetime import timedelta

import httpx
import pytest

from tests.conftest import ScanHarness
from tests.test_history_comparison import pair
from tests.test_reviews import example
from varta.config import Settings
from varta.models import Category, Severity
from varta.report.sarif import _source_location, sarif
from varta.ui.personal import read_appearance
from varta.ui.server import create_app


async def test_appearance_across_sessions(settings: Settings) -> None:
    choice = {"language": "en", "theme": "light"}
    route = "/api/personal/appearance"
    for initial in (None, choice):
        app = create_app(settings, token="test")
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1"
        ) as c:
            assert (await c.post(route, json=choice)).status_code == 401
            c.headers["X-Session-Token"] = "test"
            assert (await c.get("/api/state")).json()["appearance"] == initial
            assert (await c.post(route, json=choice)).is_success
            for bad in (dict(choice, language="zz"), dict(choice, theme="auto"), dict(choice, a=1)):
                assert (await c.post(route, json=bad)).status_code == 422
            path = settings.key_dir / "appearance.json"
            assert json.loads(path.read_bytes()) == choice
    path.write_bytes(b"bad")
    assert read_appearance(settings.key_dir) is None


@pytest.mark.parametrize(
    "invalid",
    [
        "",
        "src//hi",
        "../file",
        "foo/../hi",
        r"\\host\folder",
        "a%2Fb",
        "file.py:0",
        "file.py:-1",
        "/path",
        r"C:\private",
        "link:alt:3",
        "file?query",
        "file#private",
        "ab\u202e.txt",
        "src/main (коміт 123456)",
        "a/\x00b",
        "a:999999999999999999999",
    ],
)
def test_invalid_sarif_locations(invalid: str) -> None:
    assert _source_location(invalid) is None


async def test_sarif_minimal_and_paths(harness: ScanHarness) -> None:
    report = await example(harness)
    report.kinds = ["code"]
    first = report.all_findings()[0]
    first.location = "src/звіт 1.py:23"
    first.title = "PRIVATE"
    first.summary = "PRIVATE"
    first.category = Category.CODE
    first.severity = Severity.CRITICAL
    report.checks[0].findings.append(first.model_copy(deep=True))
    private = sarif(report)
    serialized = json.dumps(private, ensure_ascii=False)
    assert "PRIVATE" not in serialized
    assert "example.test" not in serialized
    assert ".py" not in serialized
    assert private["version"] == "2.1.0"
    run = sarif(report, include_paths=True)["runs"][0]
    assert run["properties"]["locationsIncluded"] == 2
    assert run["results"][0]["level"] == "error"
    assert len(run["results"]) == len(report.all_findings())
    ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
    assert len(set(ids)) == len(ids)
    for row in run["results"]:
        assert ids[row["ruleIndex"]] == row["ruleId"]
    physical = run["results"][0]["locations"][0]["physicalLocation"]
    assert physical["region"] == {"startLine": 23}
    assert physical["artifactLocation"]["uri"] == "src/%D0%B7%D0%B2%D1%96%D1%82%201.py"
    first.code = "EXTRA-PERSONAL-DATA"
    assert "EXTRA-PERSONAL-DATA" not in json.dumps(sarif(report))


@pytest.mark.usefixtures("virtual_time")
async def test_workspace_endpoints(harness: ScanHarness) -> None:
    old, new = await pair(harness)
    settings = harness.settings
    path = settings.reports_dir / new.scan_id / "report.json"
    new.started_at = old.started_at + timedelta(seconds=100)
    path.write_text(new.model_dump_json(), encoding="utf8")
    diff = f"/api/personal/compare/{old.scan_id}/{new.scan_id}"
    export = f"/api/personal/sarif/{old.scan_id}"
    transport = httpx.ASGITransport(app=create_app(settings, token="session"))
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
        for url in [diff, export]:
            assert (await client.get(url)).status_code == 401
        client.headers["X-Session-Token"] = "session"
        data = (await client.get(diff)).json()
        assert data["fixed"] == 1 and "example.test" not in str(data)
        assert data["before"] == old.overall.score and data["after"] == new.overall.score
        reverse = f"/api/personal/compare/{new.scan_id}/{old.scan_id}"
        assert (await client.get(reverse)).status_code == 422
        file = await client.get(export + "?paths=true")
        assert file.headers["content-type"] == "application/sarif+json"
        assert file.json()["runs"][0]["properties"]["locationsIncluded"] == 0
        assert "example.test" not in file.text
        new.overall.incomplete = True
        path.write_text(new.model_dump_json(), encoding="utf8")
        restricted = (await client.get(diff)).json()
        assert restricted["before"] is restricted["after"] is None
        new.targets = ["different.example"]
        path.write_text(new.model_dump_json(), encoding="utf8")
        assert (await client.get(diff)).status_code == 422
        assert (await client.get("/api/personal/sarif/unknown")).status_code == 404
        reply = await client.post("/api/action", json={"id": "start:web", "language": "en"})
        assert "Which address" in reply.json()["reply"]["text"]
        assert not reply.json().get("job_id")
        bad = await client.post("/api/action", json={"id": "start:web", "language": "xx"})
        assert bad.status_code == 422
