"""Синтетичні записи та HTTP-транспорт у пам’яті. Жодних зовнішніх запитів."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, HTTPException

from varta import USER_AGENT
from varta.ui import breaches

NOW = datetime(2026, 5, 18, tzinfo=UTC)
SAMPLE = {
    "Name": "Sample",
    "Title": "Зразок",
    "Domain": "sample.test",
    "AddedDate": "2026-05-17T21:00:00+03:00",
    "BreachDate": "2021-01-03",
    "IsVerified": True,
    "Description": '<img src="https://private.test/image">',
    "DataClasses": ["private"],
    "LogoPath": "https://private.test/",
}
CONSENT = {"consent": "hibp-public-catalog-v1"}


def catalog(*rows: object) -> dict[str, Any]:
    return breaches._catalog(json.dumps(rows).encode(), NOW)


def test_recent_by_added_date_no_html_or_external_fields() -> None:
    result = catalog(
        SAMPLE,
        SAMPLE,
        {
            **SAMPLE,
            "Name": "Stripped",
            "IsVerified": False,
            "Domain": None,
            "IsMalware": True,
            "AddedDate": "2026-05-17T19:30:00Z",
        },
        {**SAMPLE, "Name": "Old", "AddedDate": "2026-04-17T23:59:59Z"},
        {**SAMPLE, "Name": "Spam", "IsSpamList": True},
        {**SAMPLE, "Name": "Fake", "IsFabricated": True},
        {**SAMPLE, "Name": "Removed", "IsRetired": True},
        {**SAMPLE, "Name": "NoDate", "BreachDate": "unknown"},
    )
    assert "private" not in json.dumps(result)
    assert result["checked_at"] == "2026-05-18T00:00:00Z"
    assert result["skipped"] == 2
    assert result["truncated"] is False
    newest, older = result["items"]
    assert newest["tags"] == ["unverified", "malware"]
    assert newest["domain"] == ""
    assert older == {
        "id": "Sample",
        "title": "Зразок",
        "domain": "sample.test",
        "added": "2026-05-17T18:00:00.000000Z",
        "occurred": "2021-01-03",
        "tags": [],
    }


def test_truncated_and_no_recent() -> None:
    result = catalog(*[{**SAMPLE, "Name": str(i)} for i in range(110)])
    assert len(result["items"]) == 100 and result["truncated"] is True
    assert catalog({**SAMPLE, "AddedDate": "2021-03-05T18:00:00Z"})["items"] == []


@pytest.mark.parametrize(
    "row",
    [
        {"Title": "<b>broken</b>"},
        {"Title": "name@example.test"},
        {"Name": "\ud800"},
        {"Domain": "https://sample.test"},
        {"Domain": False},
        {"AddedDate": "2026-05-15"},
        {"AddedDate": "2036-01-01T00:00:00Z"},
        {"IsVerified": "true"},
        {"BreachDate": "2026-02-30"},
        {"BreachDate": "2099-01-01"},
    ],
)
def test_no_malformed_snapshot(row: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        catalog({**SAMPLE, **row})


def app_client() -> httpx.AsyncClient:
    app = FastAPI()
    app.include_router(breaches.breach_routes())
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


async def test_consent_before_fetch_and_no_extra_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = []

    def remote(req: httpx.Request) -> httpx.Response:
        sent.append(req)
        return httpx.Response(200, json=[{**SAMPLE, "AddedDate": datetime.now(UTC).isoformat()}])

    fetch = breaches._fetch
    monkeypatch.setattr(breaches, "_fetch", lambda: fetch(httpx.MockTransport(remote)))
    async with app_client() as client:
        assert (await client.get("/breaches")).status_code == 405
        assert (await client.post("/breaches")).status_code == 422
        assert (await client.post("/breaches?extra=1", json=CONSENT)).status_code == 422
        for data in (
            {},
            True,
            {"consent": 1},
            list(CONSENT.items()),
            {**CONSENT, "extra": "private"},
        ):
            rejected = await client.post("/breaches", json=data)
            assert rejected.status_code == 422 and "private" not in rejected.text
        duplicate = b'{"consent":null,"consent":"hibp-public-catalog-v1"}'
        headers = {"content-type": "application/json"}
        assert (
            await client.post("/breaches", content=duplicate, headers=headers)
        ).status_code == 422
        assert (await client.post("/breaches", json="X" * 180)).status_code == 413
        assert not sent
        ok = await client.post(
            "/breaches", json=CONSENT, headers={"Cookie": "hidden", "X-Session-Token": "hidden"}
        )
        assert ok.status_code == 200 and ok.json()["items"][0]["title"] == "Зразок"
        assert ok.headers["cache-control"] == "no-store"
        again = await client.post("/breaches", json=CONSENT)
        assert again.status_code == 429 and 0 < int(again.headers["retry-after"]) <= 60
    [request] = sent
    assert str(request.url) == "https://haveibeenpwned.com/api/v3/breaches"
    assert request.method == "GET" and not request.content
    assert request.headers["user-agent"] == USER_AGENT
    assert request.headers["accept-encoding"] == "identity"
    assert not {"authorization", "cookie", "x-session-token", "hibp-api-key", "referer"} & set(
        request.headers
    )


async def test_parallel_requests_and_cooldown(monkeypatch: pytest.MonkeyPatch) -> None:
    started = asyncio.Event()
    proceed = asyncio.Event()

    async def upstream() -> None:
        started.set()
        await proceed.wait()
        raise breaches._limited(240)

    monkeypatch.setattr(breaches, "_fetch", upstream)
    async with app_client() as client:
        first = asyncio.create_task(client.post("/breaches", json=CONSENT))
        await asyncio.wait_for(started.wait(), timeout=3)
        assert (await client.post("/breaches", json=CONSENT)).status_code == 429
        proceed.set()
        assert (await first).headers["retry-after"] == "240"
        again = await client.post("/breaches", json=CONSENT)
        assert int(again.headers["retry-after"]) >= 239


@pytest.mark.parametrize(
    ("status", "headers", "content", "expected"),
    [
        (302, {"Location": "https://private.test/"}, b"", 502),
        (429, {"Retry-After": "600"}, b"private", 429),
        (200, {"content-type": "text/html"}, b"[]", 502),
        (200, {"content-length": "999999999"}, b"[]", 502),
        (200, {"content-length": "x"}, b"[]", 502),
        (200, {}, b"{}", 502),
        (200, {}, b"[null]", 502),
        (200, {}, b"[]", 502),
        (200, {}, b"\xff", 502),
        (200, {}, b"{" * 5000, 502),
        (200, {}, b"[" * 5000, 502),
        (503, {}, b"private", 502),
        (0, {}, b"", 504),
    ],
)
async def test_upstream_errors_fail_closed(
    status: int, headers: dict[str, str], content: bytes, expected: int
) -> None:
    calls = []

    def remote(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        if not status:
            raise httpx.ReadTimeout("private")
        return httpx.Response(
            status, headers={"content-type": "application/json", **headers}, content=content
        )

    with pytest.raises(HTTPException) as error:
        await breaches._fetch(httpx.MockTransport(remote))
    assert len(calls) == 1
    assert error.value.status_code == expected and "private" not in str(error.value.detail)
    if expected == 429:
        assert error.value.headers == {"Retry-After": "600"}


async def test_chunked_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    class Chunks(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"[" + b" " * 89
            yield b" " * 90
            pytest.fail("The stream must stop at the configured size limit")

    monkeypatch.setattr(breaches, "_MAX_BYTES", 100)
    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200, headers={"content-type": "application/json"}, stream=Chunks()
        )
    )
    with pytest.raises(HTTPException) as error:
        await breaches._fetch(transport)
    assert error.value.status_code == 502
