"""Локальна черга виправлень, окрема від оригіналу звіту."""

from __future__ import annotations

import httpx
import pytest
from fastapi import HTTPException

from tests.conftest import ScanHarness, good_site
from varta.models import Category, ScanReport
from varta.ui.reviews import ReviewStore, Task, report_key
from varta.ui.server import create_app


async def example(harness: ScanHarness) -> ScanReport:
    harness.site = good_site("example.test")
    harness.site.routes["https://example.test/"] = (200, {}, "ok")
    report = await harness.run("example.test", categories=[Category.WEB])
    assert report.all_findings()
    return report


async def test_overview_and_review(harness: ScanHarness) -> None:
    report = await example(harness)
    settings = harness.settings
    path = settings.reports_dir / report.scan_id / "report.json"
    original = path.read_bytes()
    transport = httpx.ASGITransport(app=create_app(settings, token="session"))
    url = f"/api/personal/reviews/{report.scan_id}"
    view = f"/api/reports/{report.scan_id}"
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as c:
        assert (await c.post(url)).status_code == 401
        assert (await c.get("/api/personal/recent")).status_code == 401
        c.headers["X-Session-Token"] = "session"
        recent = (await c.get("/api/personal/recent")).json()
        assert recent[0]["scan_id"] == report.scan_id
        assert recent[0]["summary"] == report.summary
        assert "findings" not in recent[0]
        before = (await c.get(view)).json()
        assert recent[0]["work"] == {"open": len(before["findings"])}
        empty = before.pop("review")
        assert not empty["items"] and empty["revision"] == ""
        task = {"index": 1, "status": "progress", "owner": "developer"}
        update = dict(empty, items=[task])
        for invalid in (
            dict(update, secret="private"),
            dict(update, items=[task, task]),
            dict(update, items=[dict(task, index=len(before["findings"]) + 1)]),
            dict(update, items=[dict(task, owner="private")]),
            dict(update, items=[dict(task, status="resolved")]),
            dict(update, items=[dict(task, index=True)]),
        ):
            rejected = await c.post(url, json=invalid)
            assert rejected.status_code == 422 and "private" not in rejected.text
        assert (await c.post(url, content=b"x" * 131073)).status_code == 413
        assert (await c.post(url, json=dict(update, version="0" * 64))).status_code == 409
        saved = (await c.post(url, json=update)).json()
        assert saved["revision"] and saved["items"] == [task]
        assert (await c.post(url, json=update)).status_code == 409
        summary = (await c.get("/api/personal/recent")).json()[0]
        assert summary["work"] == {"open": len(before["findings"]) - 1, "progress": 1}
        assert "developer" not in str(summary)
        after = (await c.get(view)).json()
        assert after.pop("review") == saved and after == before
        file = settings.key_dir / "reviews" / (saved["version"] + ".json")
        assert "example.test" not in file.read_text(encoding="utf-8")
        assert (await c.post(url, json=dict(saved, items=[]))).json() == empty
        assert not file.exists()
        file.write_bytes(b"bad")
        broken = (await c.get(view)).json()
        assert broken.pop("review_unavailable") and broken == before
        assert (await c.get("/api/personal/recent")).json()[0]["review_unavailable"]
        assert (await c.post(url, json=update)).status_code == 409
        assert path.read_bytes() == original


async def test_changed_report_does_not_inherit_work(harness: ScanHarness) -> None:
    report = await example(harness)
    store = ReviewStore(harness.settings.key_dir)
    review = store.load(report)
    review.items.append(Task(index=1, status="accepted", owner="owner"))
    saved = store.save(report, review)
    changed = report.model_copy(deep=True)
    changed.all_findings()[0].title += " (2)"
    assert report_key(report) != report_key(changed)
    assert not store.load(changed).items
    with pytest.raises(HTTPException) as exc:
        store.save(changed, saved)
    assert exc.value.status_code == 409
    assert store.load(report) == saved
