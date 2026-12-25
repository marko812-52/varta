"""Вузьке API для ПК та спільні локальні ресурси."""

import json
from pathlib import Path

import httpx
import pytest

from varta.config import Settings
from varta.ui import personal
from varta.ui.server import STATIC_DIR, create_app


def test_bundles_in_sync() -> None:
    site = Path(__file__).resolve().parents[1] / "site"
    package = STATIC_DIR / "personal"
    assert {f.name for f in package.iterdir()} == {f.name for f in (site / "personal").iterdir()}
    for file in package.iterdir():
        assert file.read_bytes() == (site / "personal" / file.name).read_bytes()
        for folder in (site, STATIC_DIR):
            assert f"personal/{file.name}" in (folder / "index.html").read_text(encoding="utf-8")
    assert (STATIC_DIR / "sample-data.js").read_bytes() == (site / "js/sample-data.js").read_bytes()
    for name in ("read.js", "jsQR.js", "LICENSE"):
        assert (STATIC_DIR / "qr" / name).read_bytes() == (site / "qr" / name).read_bytes()


def test_windows_profiles() -> None:
    rows = [
        {"profile": "Private", "kind": "wifi", "firewall": "False", "SSID": "secret"},
        {"profile": "Domain", "kind": "ethernet", "firewall": "True"},
        {"profile": "secret", "kind": "secret", "firewall": "True"},
        {"profile": "Public", "kind": "virtual", "firewall": "NotConfigured"},
    ]
    result = personal.parse_profiles(json.dumps(rows).encode())
    assert "secret" not in str(result)
    assert [r["firewall"] for r in result] == ["False", "True", "unknown", "unknown"]
    assert result[1] == rows[1]
    assert personal.parse_profiles(b"[]") == []
    with pytest.raises(ValueError):
        personal.parse_profiles(b"{}")


async def test_personal_api(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    mock = [{"kind": "wifi", "profile": "Public", "firewall": "True"}]
    monkeypatch.setattr(personal, "network", lambda: mock)
    app = create_app(settings, token="session")
    net, plan = "/api/personal/network", "/api/personal/plan"
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as c:
        assert (await c.post(net)).status_code == 401
        assert (await c.get(plan)).status_code == 401
        c.headers["X-Session-Token"] = "session"
        assert (await c.post(net, headers={"Origin": "https://foreign.test"})).status_code == 403
        assert (await c.post(net, headers={"Host": "fake.test"})).status_code == 400
        assert (await c.post(net)).json() == mock
        assert (await c.get(plan)).json() == {"items": {}}
        entry = {"status": "done", "date": "2026-01-02"}
        data = {"items": {"mfa": entry}}
        for invalid in (
            {"secret": entry},
            {"mfa": {**entry, "data": "secret"}},
            {"mfa": {**entry, "date": 0}},
            {"mfa": {**entry, "date": "2026-02-29"}},
        ):
            rejected = await c.post(plan, json={"items": invalid})
            assert rejected.status_code == 422 and "secret" not in rejected.text
        assert (await c.post(plan, content=b"X" * 4097)).status_code == 413
        assert (await c.post(plan, json=data)).is_success
        assert (await c.get(plan)).json() == data
        assert (await c.delete(plan)).is_success
        assert (await c.get(plan)).json() == {"items": {}}
