"""Локальний веб-інтерфейс: захист і основні сценарії (через ASGI, без справжнього сервера)."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest

from sec_auditor.ui.server import UI_CSP, create_app
from tests.conftest import ScanHarness

TOKEN = "test-token-123"
BASE = "http://127.0.0.1:8765"


@pytest.fixture
async def client(harness: ScanHarness) -> Any:
    app = create_app(
        harness.settings,
        token=TOKEN,
        scanner_factory=lambda settings, events: harness.scanner(settings, events),
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport, base_url=BASE, headers={"x-session-token": TOKEN}
    ) as c:
        yield c


async def test_index_has_strict_headers(client: httpx.AsyncClient) -> None:
    r = await client.get("/")
    assert r.status_code == 200
    assert r.headers["content-security-policy"] == UI_CSP
    assert "'unsafe-inline'" not in UI_CSP
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "access-control-allow-origin" not in r.headers


async def test_api_requires_token(client: httpx.AsyncClient) -> None:
    assert (await client.get("/api/state", headers={"x-session-token": ""})).status_code == 401
    assert (await client.get("/api/state", headers={"x-session-token": "wrong"})).status_code == 401
    assert (await client.get("/api/state")).status_code == 200


@pytest.mark.parametrize(
    "host", ["evil.com", "127.0.0.1.evil.com", "192.168.1.10:8765", "attacker.localhost.com"]
)
async def test_dns_rebinding_host_is_rejected(client: httpx.AsyncClient, host: str) -> None:
    r = await client.get("/api/state", headers={"host": host})
    assert r.status_code == 400


async def test_cross_origin_post_is_rejected(client: httpx.AsyncClient) -> None:
    r = await client.post("/api/chat", json={"text": "так"}, headers={"origin": "https://evil.com"})
    assert r.status_code == 403
    r = await client.post("/api/chat", json={"text": "привіт"}, headers={"origin": BASE})
    assert r.status_code == 200


async def test_preflight_is_not_allowed(client: httpx.AsyncClient) -> None:
    r = await client.options(
        "/api/chat", headers={"origin": "https://evil.com", "access-control-request-method": "POST"}
    )
    assert "access-control-allow-origin" not in r.headers


async def test_input_validation(client: httpx.AsyncClient) -> None:
    assert (await client.post("/api/chat", json={"text": "x" * 2001})).status_code == 422
    assert (await client.post("/api/action", json={"id": "<script>"})).status_code == 422
    assert (await client.post("/api/settings", json={"rate": 50})).status_code == 422


async def test_report_paths_cannot_escape_reports_dir(client: httpx.AsyncClient) -> None:
    for scan_id in ["..%2F..%2Fetc", "20260101-000000-..", "nope"]:
        r = await client.get(f"/api/reports/{scan_id}")
        assert r.status_code == 404


async def wait_done(client: httpx.AsyncClient, job_id: str) -> dict[str, Any]:
    for _ in range(200):
        status = (await client.get(f"/api/jobs/{job_id}")).json()
        if status["done"]:
            return status
        await asyncio.sleep(0.05)
    raise AssertionError("скан не завершився")


async def test_full_chat_flow(client: httpx.AsyncClient, harness: ScanHarness) -> None:
    r = (await client.post("/api/chat", json={"text": "перевір example.com"})).json()
    assert r["job_id"] is None and r["reply"]["plan"]["mode"] == "passive"
    assert harness.site.requests == []  # до підтвердження — жодного запиту
    r = (await client.post("/api/action", json={"id": "confirm", "label": "Так"})).json()
    assert r["job_id"]
    status = await wait_done(client, r["job_id"])
    assert status["grade"] == "A" and status["final_reply"]["text"]
    scan_id = status["scan_id"]

    report = (await client.get(f"/api/reports/{scan_id}")).json()
    assert report["overall"]["grade"] == "A" and "findings" in report
    history = (await client.get("/api/reports")).json()
    assert history[0]["scan_id"] == scan_id

    ticket = (await client.post(f"/api/reports/{scan_id}/ticket")).json()["url"]
    page = await client.get(ticket, headers={"x-session-token": ""})
    assert (
        page.status_code == 200 and "script-src 'sha256-" in page.headers["content-security-policy"]
    )
    again = await client.get(ticket, headers={"x-session-token": ""})
    assert again.status_code == 403  # квиток одноразовий

    json_file = await client.get(f"/api/reports/{scan_id}/json")
    assert json_file.headers["content-disposition"].startswith("attachment")

    retest = (await client.post(f"/api/reports/{scan_id}/retest")).json()
    assert (
        retest["job_id"] is None and retest["reply"]["plan"]
    )  # повторна перевірка — теж лише після «так»


async def test_stop_button(client: httpx.AsyncClient, harness: ScanHarness) -> None:
    await client.post("/api/chat", json={"text": "перевір example.com"})
    r = (await client.post("/api/chat", json={"text": "так"})).json()
    await client.post("/api/stop")
    status = await wait_done(client, r["job_id"])
    assert status["done"]
