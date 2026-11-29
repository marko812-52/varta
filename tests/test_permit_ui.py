"""Майстер «Додати дозвіл»: API інтерфейсу, діалог і команди `audit permit ...`."""

from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from sec_auditor.cli import app
from sec_auditor.engine.planner import Planner
from sec_auditor.models import Mode
from sec_auditor.nlp.dialog import Conversation
from sec_auditor.permits.store import PermitStore
from tests.conftest import ScanHarness
from tests.test_ui import client  # noqa: F401 — фікстура клієнта UI

REPLY_TEXT = "From: owner@example.com\n\nДозволяю перевірку example.com"


def permit_body(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "requested_by": "Аудитор",
        "grantor_name": "Власник",
        "grantor_email": "owner@example.com",
        "targets": ["example.com"],
        "valid_from": date.today().isoformat(),
        "valid_to": (date.today() + timedelta(days=30)).isoformat(),
        "emergency_contact": "+380 00",
        "exclusions": ["/admin"],
        "user_attested": True,
        "evidence": {"text": REPLY_TEXT},
    }
    body.update(overrides)
    return body


# --- API інтерфейсу ---------------------------------------------------------------------------


async def test_permit_wizard_api(client: httpx.AsyncClient, harness: ScanHarness) -> None:  # noqa: F811
    letter = await client.post(
        "/api/permits/letter",
        json={
            "requester_name": "Марко",
            "requester_contact": "m@example.org",
            "targets": ["example.com"],
        },
    )
    assert letter.status_code == 200
    assert "Дозволяю" in letter.json()["body"]
    assert letter.json()["request_code"].startswith("SA-REQ-")
    assert not harness.settings.permits_dir.exists()  # лист нічого не зберігає

    preview = (
        await client.post(
            "/api/permits/preview",
            json={"targets": ["example.com"], "evidence": {"text": REPLY_TEXT}},
        )
    ).json()
    assert preview["strength"] == "strong" and len(preview["sha256"]) == 64
    assert not harness.settings.permits_dir.exists()  # попередній аналіз теж нічого не зберігає

    added = await client.post("/api/permits", json=permit_body())
    assert added.status_code == 200, added.text
    permit = added.json()
    assert permit["status"] == "active" and permit["excluded_paths"] == ["/admin"]
    assert "text" not in permit["evidence"]  # сам доказ інтерфейс не віддає — лише хеш і підказки

    listed = (await client.get("/api/permits")).json()
    assert [p["id"] for p in listed] == [permit["id"]]
    revoked = (
        await client.post(f"/api/permits/{permit['id']}/revoke", json={"reason": "тест"})
    ).json()
    assert revoked["status"] == "revoked"
    assert (await client.get("/api/permits/p-20260101-abcdef")).status_code == 404
    assert (await client.get("/api/permits/..%2Fpermit.json")).status_code == 404


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"user_attested": False}, "підтвердити"),
        ({"evidence": {}}, "щось одне"),
        ({"evidence": {"text": "x", "name": "a.txt", "data_b64": "eA=="}}, "щось одне"),
        ({"evidence": {"name": "a.png", "data_b64": "@@@"}}, "пошкоджено"),
        ({"evidence": {"name": "a.pdf", "data_b64": "bm90IHBkZg=="}}, "не схожий"),
        ({"targets": ["*.example.com"]}, "маски"),
        # Регресія з ручного проходу майстра: було «String should have at least 1 character».
        ({"grantor_name": ""}, "«ім'я того, хто дозволив»: поле порожнє"),
        ({"requested_by": ""}, "«хто проводить перевірку»: поле порожнє"),
    ],
)
async def test_permit_add_rejects_bad_input(
    client: httpx.AsyncClient,  # noqa: F811
    overrides: dict[str, Any],
    message: str,
) -> None:
    r = await client.post("/api/permits", json=permit_body(**overrides))
    assert r.status_code == 422 and message in r.json()["detail"], r.text
    assert "should" not in r.text  # жодних сирих англійських повідомлень pydantic
    assert (await client.get("/api/permits")).json() == []


async def test_permits_api_is_protected_like_the_rest(client: httpx.AsyncClient) -> None:  # noqa: F811
    assert (await client.get("/api/permits", headers={"x-session-token": ""})).status_code == 401
    r = await client.post(
        "/api/permits", json=permit_body(), headers={"origin": "https://evil.com"}
    )
    assert r.status_code == 403


async def test_claim_in_chat_opens_wizard_but_plan_stays_passive(
    client: httpx.AsyncClient,  # noqa: F811
) -> None:
    r = (
        await client.post(
            "/api/chat", json={"text": "мені власник дозволив перевірити example.com глибоко"}
        )
    ).json()
    reply = r["reply"]
    assert reply["open_screen"] == "permit_wizard" and reply["wizard_targets"] == ["example.com"]
    assert reply["plan"]["mode"] == "passive"


# --- діалог -----------------------------------------------------------------------------------


@pytest.fixture
def conv(harness: ScanHarness) -> Conversation:
    return Conversation(Planner(harness.settings))


def test_claim_prefills_wizard_targets(conv: Conversation) -> None:
    reply = conv.handle("мені дозволили перевірити example.com і shop.example.com")
    assert reply.open_screen == "permit_wizard"
    assert reply.wizard_targets == ["example.com", "shop.example.com"]
    assert any(a.id == "wizard" for a in reply.actions)
    assert conv.handle_action("wizard").wizard_targets == ["example.com", "shop.example.com"]


def test_private_network_needs_explicit_words(conv: Conversation) -> None:
    reply = conv.handle("перевір http://192.168.1.20 глибоко")
    assert reply.plan is not None and reply.plan.mode is Mode.PASSIVE
    assert any(a.id == "private_ok" for a in reply.actions)
    reply = conv.handle("це моя мережа")
    assert reply.plan is not None and reply.plan.mode is Mode.SAFE_ACTIVE
    assert conv.pending_request is not None
    assert conv.pending_request.confirmed_private == ["192.168.1.20"]


def test_private_confirmation_does_nothing_for_public_sites(conv: Conversation) -> None:
    assert conv.handle("це моя мережа").plan is None
    conv.handle("перевір example.com глибоко")
    reply = conv.handle("це моя мережа")
    assert reply.plan is None or reply.plan.mode is Mode.PASSIVE


# --- CLI ------------------------------------------------------------------------------------

runner = CliRunner()


def add_args(permits: Path, *extra: str) -> list[str]:
    return [
        "permit",
        "add",
        "example.com",
        "--grantor-name",
        "Власник",
        "--grantor-email",
        "owner@example.com",
        "--emergency",
        "+380 00",
        "--by",
        "Аудитор",
        "--text",
        "Дозволяю перевірку example.com",
        "--permits",
        str(permits),
        *extra,
    ]


def test_cli_letter(tmp_path: Path) -> None:
    out = tmp_path / "letter.txt"
    result = runner.invoke(
        app,
        [
            "permit",
            "letter",
            "example.com",
            "--name",
            "Марко",
            "--contact",
            "m@example.org",
            "-o",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "SA-REQ-" in out.read_text(encoding="utf-8")


def test_cli_add_list_show_revoke(tmp_path: Path) -> None:
    permits = tmp_path / "permits"
    # Без --attest дозвіл не записується: користувач має взяти відповідальність на себе.
    refused = runner.invoke(app, add_args(permits, "--exclude", "/admin"))
    assert refused.exit_code != 0 and PermitStore(permits).list() == []

    added = runner.invoke(app, add_args(permits, "--exclude", "/admin", "--attest"))
    assert added.exit_code == 0, added.output
    [auth] = PermitStore(permits).list()
    assert auth.excluded_paths == ["/admin"]

    listed = runner.invoke(app, ["permit", "list", "--permits", str(permits)])
    assert listed.exit_code == 0 and auth.id in listed.output
    shown = runner.invoke(app, ["permit", "show", auth.id, "--permits", str(permits)])
    assert shown.exit_code == 0 and auth.evidence.sha256 in shown.output.replace("\n", "")

    revoked = runner.invoke(
        app, ["permit", "revoke", auth.id, "--reason", "тест", "--permits", str(permits)]
    )
    assert revoked.exit_code == 0, revoked.output
    assert PermitStore(permits).get(auth.id).revoked_at is not None
    assert runner.invoke(app, ["permit", "show", "p-1", "--permits", str(permits)]).exit_code != 0


def test_cli_wildcard_target_is_refused(tmp_path: Path) -> None:
    args = add_args(tmp_path, "--attest")
    args[2] = "*.example.com"
    result = runner.invoke(app, args)
    assert result.exit_code != 0 and "маски" in result.output


def test_cli_dry_run_shows_permit_basis(tmp_path: Path) -> None:
    permits = tmp_path / "permits"
    assert runner.invoke(app, add_args(permits, "--attest")).exit_code == 0
    result = runner.invoke(
        app,
        [
            "scan",
            "example.com",
            "-i",
            "deep",
            "--dry-run",
            "--permits",
            str(permits),
            "--out",
            str(tmp_path / "r"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Підстава для активних перевірок" in result.output
    assert "web.reflection" in result.output
