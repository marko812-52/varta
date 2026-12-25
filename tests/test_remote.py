"""Доступ з телефона (етап 3): спарювання, обмеження з домашньої мережі, автовимкнення.

Справжніх сокетів у домашній мережі тут не відкриваємо: слухач підмінено (`FakeLan`), а запити
«з телефона» йдуть через ту саму обгортку `LanGate`, що й у справжньому сервері, з IP клієнта
192.168.1.50. Наприкінці — один тест справжнього uvicorn-слухача на 127.0.0.1.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest

from tests.conftest import ScanHarness
from varta.config import Settings
from varta.ui import remote as remote_mod
from varta.ui.remote import (
    DEVICE_TTL_S,
    IDLE_OFF_S,
    MAX_ON_S,
    MAX_PAIR_ATTEMPTS,
    PAIR_CODE_TTL_S,
    PairError,
    RemoteAccess,
    is_lan_address,
)
from varta.ui.server import (
    UVICORN_SAFE,
    LanGate,
    LanListener,
    UiOptions,
    UiState,
    create_app,
)

PC_TOKEN = "pc-session-token"
PC = "http://127.0.0.1:8765"
LAN_IP = "192.168.1.10"
PHONE_IP = "192.168.1.50"
PHONE = f"http://{LAN_IP}:8766"


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@dataclass
class FakeLan:
    started: list[str] = field(default_factory=list)
    stops: int = 0

    async def start(self, ip: str) -> int:
        self.started.append(ip)
        return 8766

    async def stop(self) -> None:
        self.stops += 1


# --- RemoteAccess без мережі ---------------------------------------------------------


@pytest.mark.parametrize(
    ("ip", "ok"),
    [
        ("192.168.0.5", True),
        ("10.1.2.3", True),
        ("172.16.0.1", True),
        ("172.31.255.1", True),
        ("172.32.0.1", False),
        ("127.0.0.1", False),
        ("8.8.8.8", False),
        ("169.254.1.1", False),
        ("fe80::1", False),
        ("::ffff:192.168.0.5", False),
        ("", False),
        (None, False),
        ("не-адреса", False),
    ],
)
def test_only_private_ipv4_counts_as_home_network(ip: str | None, ok: bool) -> None:
    assert is_lan_address(ip) is ok


def _paired(clock: Clock | None = None) -> tuple[RemoteAccess, str]:
    remote = RemoteAccess(clock=clock or Clock())
    remote.enable(LAN_IP, 8766)
    assert remote.code is not None
    request_id, secret, _ = remote.request_pairing(remote.code, "Мій телефон", PHONE_IP, "UA")
    remote.approve(request_id)
    token = remote.poll(request_id, secret)["token"]
    return remote, token


def test_disabled_by_default_and_refuses_pairing() -> None:
    remote = RemoteAccess()
    assert remote.enabled is False
    with pytest.raises(PairError):
        remote.request_pairing("000000", "x", PHONE_IP, "UA")


@pytest.mark.parametrize("ip", ["127.0.0.1", "8.8.8.8", "0.0.0.0"])  # noqa: S104
def test_enable_refuses_non_lan_address(ip: str) -> None:
    with pytest.raises(PairError):
        RemoteAccess().enable(ip, 8766)


def test_pairing_flow_gives_token_once_and_only_hash_is_kept() -> None:
    remote = RemoteAccess(clock=Clock())
    remote.enable(LAN_IP, 8766)
    code = remote.code
    assert code is not None and len(code) == 6 and code.isdigit()
    request_id, secret, check = remote.request_pairing(code, "Мій\x00 телефон", PHONE_IP, "UA")
    pending = remote.status(available_ip=LAN_IP)["pending"]
    assert [p["check"] for p in pending] == [check]
    assert pending[0]["name"] == "Мій телефон"  # керівні символи прибрано
    assert remote.poll(request_id, secret) == {"state": "pending"}
    assert remote.poll(request_id, "чужий секрет") == {"state": "expired"}

    remote.approve(request_id)
    assert remote.code is None  # код одноразовий
    first = remote.poll(request_id, secret)
    assert first["state"] == "approved"
    token = first["token"]
    assert remote.poll(request_id, secret) == {"state": "expired"}  # токен віддається один раз

    assert remote.device_for(token, PHONE_IP) is not None
    assert remote.device_for(token, "192.168.1.51") is None  # прив'язано до IP
    assert remote.device_for("інший", PHONE_IP) is None
    assert token not in repr(vars(remote))  # на сервері лише SHA-256


def test_wrong_code_locks_after_limit_and_new_code_only_from_pc() -> None:
    remote = RemoteAccess(clock=Clock())
    remote.enable(LAN_IP, 8766)
    good = remote.code
    assert good is not None
    wrong = "000000" if good != "000000" else "111111"
    for _ in range(MAX_PAIR_ATTEMPTS - 1):
        with pytest.raises(PairError, match="Неправильний"):
            remote.request_pairing(wrong, "x", PHONE_IP, "UA")
    with pytest.raises(PairError, match="Забагато"):
        remote.request_pairing(wrong, "x", PHONE_IP, "UA")
    assert remote.code is None
    with pytest.raises(PairError):  # навіть правильний старий код більше не діє
        remote.request_pairing(good, "x", PHONE_IP, "UA")
    assert remote.new_code() != ""


def test_code_expires() -> None:
    clock = Clock()
    remote = RemoteAccess(clock=clock)
    remote.enable(LAN_IP, 8766)
    clock.now += PAIR_CODE_TTL_S + 1
    with pytest.raises(PairError, match="застарів"):
        remote.request_pairing(remote.code or "", "x", PHONE_IP, "UA")


def test_pairing_from_non_lan_ip_is_refused() -> None:
    remote = RemoteAccess(clock=Clock())
    remote.enable(LAN_IP, 8766)
    with pytest.raises(PairError, match="домашньої мережі"):
        remote.request_pairing(remote.code or "", "x", "8.8.8.8", "UA")


def test_pending_requests_are_limited_and_deny_works() -> None:
    remote = RemoteAccess(clock=Clock())
    remote.enable(LAN_IP, 8766)
    ids = [remote.request_pairing(remote.code or "", f"t{i}", PHONE_IP, "UA") for i in range(3)]
    with pytest.raises(PairError, match="Забагато запитів"):
        remote.request_pairing(remote.code or "", "t4", PHONE_IP, "UA")
    request_id, secret, _ = ids[0]
    remote.deny(request_id)
    assert remote.poll(request_id, secret) == {"state": "denied"}
    with pytest.raises(PairError):
        remote.approve(request_id)


def test_device_limit() -> None:
    remote = RemoteAccess(clock=Clock())
    remote.enable(LAN_IP, 8766)
    for i in range(remote_mod.MAX_DEVICES):
        remote.new_code()
        request_id, _, _ = remote.request_pairing(remote.code or "", f"d{i}", PHONE_IP, "UA")
        remote.approve(request_id)
    remote.new_code()
    request_id, _, _ = remote.request_pairing(remote.code or "", "зайвий", PHONE_IP, "UA")
    with pytest.raises(PairError, match="відкличте"):
        remote.approve(request_id)


def test_device_token_expires_and_can_be_revoked() -> None:
    clock = Clock()
    remote, token = _paired(clock)
    device_id = next(iter(remote.devices))
    clock.now += DEVICE_TTL_S - 60
    assert remote.device_for(token, PHONE_IP) is not None  # і рахується як активність
    clock.now += 120
    assert remote.device_for(token, PHONE_IP) is None
    remote2, token2 = _paired()
    assert remote2.revoke(next(iter(remote2.devices)))
    assert remote2.device_for(token2, PHONE_IP) is None
    assert device_id


def test_idle_auto_off_forgets_all_devices() -> None:
    clock = Clock()
    remote, token = _paired(clock)
    clock.now += IDLE_OFF_S + 1
    assert remote.tick() == "30 хвилин без активності"
    assert remote.enabled is False and not remote.devices and remote.code is None
    assert remote.device_for(token, PHONE_IP) is None


def test_max_on_time_even_with_activity() -> None:
    clock = Clock()
    remote, token = _paired(clock)
    for _ in range(MAX_ON_S // 600 + 1):
        clock.now += 600
        remote.device_for(token, PHONE_IP)  # активність кожні 10 хв
        if remote.tick():
            break
    assert remote.enabled is False
    assert remote.off_reason is not None and "4 години" in remote.off_reason


# --- сервер: комп'ютер і телефон ------------------------------------------------------


@dataclass
class Env:
    app: Any
    lan: FakeLan
    clock: Clock
    pc: httpx.AsyncClient
    quits: list[int] = field(default_factory=list)
    wakes: list[int] = field(default_factory=list)

    @property
    def state(self) -> UiState:
        state: UiState = self.app.state.ui
        return state

    def phone(self, ip: str = PHONE_IP, token: str | None = None, **kw: Any) -> httpx.AsyncClient:
        headers = {"x-session-token": token} if token else {}
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=LanGate(self.app), client=(ip, 50000)),
            base_url=kw.pop("base_url", PHONE),
            headers=headers,
        )

    async def enable(self) -> dict[str, Any]:
        r = await self.pc.post("/api/remote/enable")
        assert r.status_code == 200, r.text
        data: dict[str, Any] = r.json()
        return data

    async def pair(self, name: str = "Pixel") -> str:
        status = await self.enable()
        async with self.phone() as phone:
            r = await phone.post("/pair/request", json={"code": status["code"], "name": name})
            assert r.status_code == 200, r.text
            req = r.json()
            pending = (await self.pc.get("/api/remote")).json()["pending"]
            assert pending[0]["check"] == req["check"]  # те саме число на обох екранах
            assert (await self.pc.post("/api/remote/approve", json={"id": req["id"]})).is_success
            r = await phone.post("/pair/status", json={"id": req["id"], "secret": req["secret"]})
            token: str = r.json()["token"]
            return token


@pytest.fixture
async def env(settings: Settings) -> AsyncIterator[Env]:
    lan, clock = FakeLan(), Clock()
    quits: list[int] = []
    wakes: list[int] = []
    options = UiOptions(
        lan=lan,
        lan_ip=lambda: LAN_IP,
        wake_nonce="wake-nonce",
        on_wake=lambda _new: wakes.append(1),
        on_quit=lambda: quits.append(1),
    )
    app = create_app(settings, token=PC_TOKEN, options=options)
    app.state.ui.remote = RemoteAccess(clock=clock)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=PC,
        headers={"x-session-token": PC_TOKEN},
    ) as pc:
        yield Env(app=app, lan=lan, clock=clock, pc=pc, quits=quits, wakes=wakes)


async def test_phone_is_refused_while_access_is_off(env: Env) -> None:
    async with env.phone() as phone:
        for path in ("/", "/pair", "/api/state"):
            assert (await phone.get(path)).status_code == 403


async def test_phone_view_omits_internal_report_metadata(env: Env, harness: ScanHarness) -> None:
    sample = await harness.run("example.test")
    path = f"/api/reports/{sample.scan_id}"
    pc = (await env.pc.get(path)).json()
    token = await env.pair()
    async with env.phone(token=token) as phone:
        view = (await phone.get(path)).json()
    assert view["overall"] == pc["overall"]
    for key in ("report_dir", "authorizations", "config", "tool", "scope", "artifacts"):
        assert key in pc and key not in view
    assert all("data" not in e for f in view["findings"] for e in f["evidence"])


async def test_enable_starts_listener_on_lan_ip(env: Env) -> None:
    status = await env.enable()
    assert env.lan.started == [LAN_IP]
    assert status["enabled"] is True
    assert status["url"] == f"http://{LAN_IP}:8766/pair"
    assert len(status["code"]) == 6
    assert "без шифрування" in status["warning"]


async def test_full_pairing_flow_and_phone_ui(env: Env) -> None:
    token = await env.pair("Pixel")
    async with env.phone(token=token) as phone:
        assert (await phone.get("/")).status_code == 200
        assert (await phone.get("/static/app.js")).status_code == 200
        state = (await phone.get("/api/state")).json()
        assert state["via_lan"] is True
        assert state["device"] == "Pixel"
        assert state["can_quit"] is False
        assert (await phone.post("/api/chat", json={"text": "привіт"})).status_code == 200
        assert (await phone.get("/api/settings")).status_code == 200
        assert (await phone.post("/api/stop")).json() == {"stopped": False}
    pc_state = (await env.pc.get("/api/state")).json()
    assert pc_state["via_lan"] is False and pc_state["remote"]["devices"] == 1


@pytest.mark.parametrize(
    ("method", "path", "status"),
    [
        ("GET", "/api/permits", 403),
        ("POST", "/api/permits/letter", 403),
        ("GET", "/api/remote", 403),
        ("POST", "/api/remote/enable", 403),
        ("POST", "/api/remote/approve", 403),
        ("POST", "/api/settings", 403),
        ("GET", "/api/consents", 403),  # згоди на OSV.dev / deps.dev — лише на комп'ютері
        ("GET", "/api/reports/any-scan/sbom", 403),  # повний склад залежностей — лише на комп'ютері
        ("GET", "/api/reports/any-scan/sbom/", 403),
        ("POST", "/api/consents/osv", 403),
        ("POST", "/api/quit", 403),
        ("POST", "/api/personal/network", 403),
        ("POST", "/api/personal/device", 403),
        ("POST", "/api/personal/network-status", 403),
        ("POST", "/api/personal/breaches", 403),
        ("POST", "/api/personal/reviews/example", 403),
        ("GET", "/api/personal/recent", 403),
        ("POST", "/api/personal/appearance", 403),
        ("GET", "/api/personal/sarif/example?paths=true", 403),
        ("GET", "/api/personal/compare/old/new", 403),
        ("GET", "/api/personal/plan", 403),
        ("POST", "/api/personal/plan", 403),
        ("DELETE", "/api/personal/plan", 403),
        ("POST", "/__desktop/wake", 404),
        ("GET", "/docs", 404),
        ("GET", "/openapi.json", 404),
    ],
)
async def test_pc_only_routes_are_closed_for_phone(
    env: Env, method: str, path: str, status: int
) -> None:
    token = await env.pair()
    async with env.phone(token=token) as phone:
        r = await phone.request(method, path, json={})
        assert r.status_code == status, (path, r.text)


async def test_phone_cannot_confirm_private_network_or_open_permit_wizard(env: Env) -> None:
    token = await env.pair()
    async with env.phone(token=token) as phone:
        for call in (
            phone.post("/api/chat", json={"text": "так, це моя мережа"}),
            phone.post("/api/action", json={"id": "private_ok"}),
            phone.post("/api/action", json={"id": "wizard"}),
        ):
            reply = (await call).json()["reply"]
            assert "лише на самому комп'ютері" in reply["text"]
            assert reply.get("open_screen") is None
    # з комп'ютера ті самі дії працюють як раніше
    reply = (await env.pc.post("/api/action", json={"id": "wizard"})).json()["reply"]
    assert reply["open_screen"] == "permit_wizard"


async def test_phone_cannot_confirm_code_plan_made_on_pc(env: Env, tmp_path: Path) -> None:
    """План «перевір папку» створено на комп'ютері; «Так, починай» з телефона його не запускає."""
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    reply = (await env.pc.post("/api/chat", json={"text": f'перевір папку "{project}"'})).json()[
        "reply"
    ]
    assert any(a["id"] == "confirm" for a in reply["actions"]), reply
    token = await env.pair()
    async with env.phone(token=token) as phone:
        reply = (await phone.post("/api/action", json={"id": "confirm"})).json()["reply"]
    assert "лише на самому комп'ютері" in reply["text"] and not reply.get("start_scan")
    assert env.state.conversation.confirmed_plan is None
    reply = (await env.pc.post("/api/action", json={"id": "confirm"})).json()["reply"]
    assert reply.get("start_scan")  # з комп'ютера — запускається


async def test_pc_session_token_is_not_accepted_from_lan(env: Env) -> None:
    await env.enable()
    async with env.phone(token=PC_TOKEN) as phone:
        assert (await phone.get("/api/state")).status_code == 401


@pytest.mark.parametrize("ip", ["8.8.8.8", "127.0.0.1", "100.64.0.1"])
async def test_non_lan_clients_are_refused(env: Env, ip: str) -> None:
    token = await env.pair()
    async with env.phone(ip=ip, token=token) as phone:
        assert (await phone.get("/api/state")).status_code == 403
        assert (await phone.get("/pair")).status_code == 403


async def test_lan_host_and_origin_are_checked(env: Env) -> None:
    token = await env.pair()
    async with env.phone(token=token, base_url="http://evil.example:8766") as phone:
        assert (await phone.get("/api/state")).status_code == 400  # DNS rebinding
    async with env.phone(token=token) as phone:
        bad = await phone.post(
            "/api/chat", json={"text": "привіт"}, headers={"origin": "http://evil.example"}
        )
        assert bad.status_code == 403
        good = await phone.post("/api/chat", json={"text": "привіт"}, headers={"origin": PHONE})
        assert good.status_code == 200


async def test_device_token_is_bound_to_phone_ip(env: Env) -> None:
    token = await env.pair()
    async with env.phone(ip="192.168.1.77", token=token) as other:
        assert (await other.get("/api/state")).status_code == 401


async def test_pairing_endpoints_only_work_from_lan(env: Env) -> None:
    status = await env.enable()
    r = await env.pc.post("/pair/request", json={"code": status["code"]})
    assert r.status_code == 403
    async with env.phone() as phone:
        r = await phone.post("/pair/request", json={"code": "000000"})
        assert r.status_code == 403 and "код" in r.json()["detail"].lower()


async def test_disable_closes_listener_and_forgets_devices(env: Env) -> None:
    token = await env.pair()
    status = (await env.pc.post("/api/remote/disable")).json()
    assert status["enabled"] is False and env.lan.stops >= 1
    async with env.phone(token=token) as phone:
        assert (await phone.get("/api/state")).status_code == 403
    await env.enable()  # знову ввімкнули — старий токен однаково недійсний
    async with env.phone(token=token) as phone:
        assert (await phone.get("/api/state")).status_code == 401


async def test_auto_off_closes_listener(env: Env) -> None:
    await env.pair()
    stops = env.lan.stops
    env.clock.now += IDLE_OFF_S + 1
    await env.state.remote_tick()
    assert env.lan.stops == stops + 1
    status = (await env.pc.get("/api/remote")).json()
    assert status["enabled"] is False and "без активності" in status["off_reason"]


async def test_no_home_network_and_container_mode(env: Env, settings: Settings) -> None:
    env.state.options.lan_ip = lambda: None
    r = await env.pc.post("/api/remote/enable")
    assert r.status_code == 409 and "домашньої мережі" in r.json()["detail"]

    app = create_app(settings, token=PC_TOKEN, options=UiOptions(container=True, lan=FakeLan()))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=PC, headers={"x-session-token": PC_TOKEN}
    ) as pc:
        status = (await pc.get("/api/remote")).json()
        assert status["available"] is False and status["container"] is True
        r = await pc.post("/api/remote/enable")
        assert r.status_code == 409 and "Docker" in r.json()["detail"]


async def test_quit_and_wake_hooks(env: Env, settings: Settings) -> None:
    assert (
        await env.pc.post("/__desktop/wake", headers={"x-desktop-wake": "nope"})
    ).status_code == 404
    assert (await env.pc.post("/__desktop/wake")).status_code == 404
    r = await env.pc.post("/__desktop/wake", headers={"x-desktop-wake": "wake-nonce"})
    assert r.status_code == 200 and env.wakes == [1]
    # «Розбудити» з чужої сторінки в браузері не вийде: чужий Origin відхиляється.
    r = await env.pc.post(
        "/__desktop/wake", headers={"x-desktop-wake": "wake-nonce", "origin": "https://evil.com"}
    )
    assert r.status_code == 403

    assert (await env.pc.post("/api/quit")).json() == {"ok": True}
    await asyncio.sleep(0.4)  # вихід відкладено, щоб встигла піти відповідь
    assert env.quits == [1]

    plain = create_app(settings, token=PC_TOKEN)  # звичайний `audit ui`: виходу через API немає
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=plain), base_url=PC, headers={"x-session-token": PC_TOKEN}
    ) as pc:
        assert (await pc.post("/api/quit")).status_code == 404
        assert (await pc.get("/api/state")).json()["can_quit"] is False


def test_uvicorn_does_not_trust_forwarded_headers() -> None:
    # Інакше X-Forwarded-For підмінив би IP клієнта, який ми перевіряємо для телефона.
    assert UVICORN_SAFE["proxy_headers"] is False


async def test_real_lan_listener_wraps_requests(settings: Settings) -> None:
    """Справжній uvicorn у тому самому циклі. На 127.0.0.1, тож брама має відмовити за IP."""
    app = create_app(settings, token=PC_TOKEN)
    listener = LanListener(app)
    port = await listener.start("127.0.0.1")
    try:
        state: UiState = app.state.ui
        state.remote.enabled, state.remote.lan_ip, state.remote.port = True, "127.0.0.1", port
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", trust_env=False) as c:
            r = await c.get("/api/state", headers={"x-session-token": PC_TOKEN})
            assert r.status_code == 403  # запит пройшов через LanGate: 127.0.0.1 — не телефон
            assert "домашньої мережі" in r.json()["detail"]
            assert "server" not in r.headers
    finally:
        await listener.stop()
    with pytest.raises(httpx.ConnectError):
        async with httpx.AsyncClient(trust_env=False) as c:
            await c.get(f"http://127.0.0.1:{port}/")
