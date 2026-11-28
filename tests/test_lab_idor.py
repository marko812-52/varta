"""Сценарій IDOR у навчальному стенді lab/ — підготовка до етапу «Контроль доступу».

Сканер поки IDOR не перевіряє: HTTP-клієнт навмисно не надсилає cookies. Ці тести фіксують,
що сценарій у стенді працює так, як описано в lab/README.md, і показують, яким буде безпечний
доказ: два тестові акаунти власника, лише GET, у доказі — статус, розмір і SHA-256 відповіді.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import httpx

from lab.app import SESSION_COOKIE, create_app
from sec_auditor.config import Settings
from sec_auditor.engine.planner import Planner, ScanRequest
from sec_auditor.engine.runner import Scanner
from sec_auditor.models import Intensity
from tests.conftest import FakeResolver, FakeTls, VirtualClock
from tests.test_active import _HttpOnly, audit_records


def _client(app: object, session: str | None = None) -> httpx.AsyncClient:
    cookies = {SESSION_COOKIE: session} if session else None
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),  # type: ignore[arg-type]
        base_url="http://127.0.0.1",
        cookies=cookies,
    )


def _proof(response: httpx.Response) -> tuple[int, int, str]:
    """Єдине, що майбутня перевірка запише в доказ: статус, розмір, хеш. Не самі дані."""
    return response.status_code, len(response.content), hashlib.sha256(response.content).hexdigest()


async def _accounts(app: object) -> dict[str, str]:
    async with _client(app) as client:
        data = (await client.get("/__lab/test-accounts")).json()
    assert data["cookie"] == SESSION_COOKIE
    return {a["name"]: a["session"] for a in data["accounts"]}


async def test_test_sessions_are_random_per_start() -> None:
    first, second = await _accounts(create_app()), await _accounts(create_app())
    assert set(first) == {"alice", "bob"}
    assert first["alice"] != second["alice"]  # у коді стенду сесій немає — генеруються при старті
    assert len(first["alice"]) >= 24


async def test_without_session_everything_is_401() -> None:
    app = create_app()
    async with _client(app) as client:
        for path in ("/account/orders", "/api/orders/101", "/api/safe-orders/101"):
            assert (await client.get(path)).status_code == 401
    assert dict(app.state.idor) == {}


async def test_vulnerable_endpoint_leaks_and_safe_twin_does_not() -> None:
    app = create_app()
    sessions = await _accounts(app)
    async with _client(app, sessions["alice"]) as alice, _client(app, sessions["bob"]) as bob:
        own = await alice.get("/account/orders")
        assert own.status_code == 200 and "/api/orders/101" in own.text
        assert "/api/orders/201" not in own.text  # чужих замовлень у списку немає

        # Безпечний доказ майбутнього етапу: акаунт A читає ресурс акаунта B (обидва — тестові
        # акаунти власника). Відповідь та сама, що бачить сам B → доступ є. Даних не зберігаємо.
        as_owner = _proof(await bob.get("/api/orders/201"))
        as_other = _proof(await alice.get("/api/orders/201"))
        assert as_owner[0] == 200 and as_other == as_owner

        # Безпечний «двійник»: для чужого замовлення — та сама 404, що й для неіснуючого.
        safe_other = await alice.get("/api/safe-orders/201")
        missing = await alice.get("/api/safe-orders/999")
        assert safe_other.status_code == 404 and _proof(safe_other) == _proof(missing)
        assert (await bob.get("/api/safe-orders/201")).status_code == 200
    assert app.state.idor["cross-read"] == 1


async def test_current_scanner_never_touches_idor_pages(
    settings: Settings, virtual_time: VirtualClock
) -> None:
    """Поки етапу немає, сканер навіть з активним режимом не бачить сторінок за входом."""
    app = create_app()
    plan = Planner(settings).build(
        ScanRequest(targets=["http://127.0.0.1:8088"], intensity=Intensity.DEEP)
    )
    scanner = Scanner(
        settings, transport=_HttpOnly(app), resolver=FakeResolver({}), handshaker=FakeTls()
    )
    report = await scanner.run(plan)
    assert dict(app.state.idor) == {}
    assert report.report_dir is not None
    records = audit_records(Path(report.report_dir) / "audit-log.jsonl")
    targets = [r["target"] for r in records if r["kind"] == "http"]
    assert not any("/api/orders" in t or "/api/safe-orders" in t for t in targets)
    # Сесії тестових акаунтів не потрапляють ні в звіт, ні в аудит-лог.
    report_text = report.model_dump_json()
    log_text = (Path(report.report_dir) / "audit-log.jsonl").read_text(encoding="utf-8")
    for token in app.state.test_sessions:
        assert token not in report_text and token not in log_text
