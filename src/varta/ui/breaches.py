"""Один запит до публічного каталогу HIBP після згоди. Жодних запитів про акаунти."""

from __future__ import annotations

import asyncio
import json
import math
import re
import time
from datetime import UTC, date, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, Request, Response

from varta import USER_AGENT

_URL = "https://haveibeenpwned.com/api/v3/breaches"
_MAX_BYTES = 6 * 1024 * 1024
_WINDOW = timedelta(days=30)
_MAX_ITEMS = 100
_INTERVAL = 60


def _field(value: object, limit: int = 160) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > limit
        or not value.isprintable()
        or any(char in value for char in "<>@")
    ):
        raise ValueError
    return value.strip()


def _catalog(raw: bytes, now: datetime) -> dict[str, Any]:
    rows = json.loads(raw.decode("utf-8"))
    if not isinstance(rows, list) or not 1 <= len(rows) <= 5000:
        raise ValueError
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    skipped = 0
    for row in rows:
        try:
            if not isinstance(row, dict):
                raise ValueError
            added = datetime.fromisoformat(_field(row.get("AddedDate"), 40))
            if added.tzinfo is None:
                raise ValueError
            added = added.astimezone(UTC)
            if added > now + timedelta(minutes=5):
                raise ValueError
            occurred = date.fromisoformat(_field(row.get("BreachDate"), 10))
            if occurred > now.date() + timedelta(days=1):
                raise ValueError
            if added < now - _WINDOW:
                continue
            flags = ("IsFabricated", "IsSpamList", "IsRetired", "IsVerified", "IsMalware")
            if any(key in row and not isinstance(row[key], bool) for key in flags):
                raise ValueError
            if row.get("IsFabricated") or row.get("IsSpamList") or row.get("IsRetired"):
                continue
            key = _field(row.get("Name"))
            if key in seen:
                raise ValueError
            title = _field(row.get("Title"))
            domain = row.get("Domain")
            if domain is None:
                domain = ""
            if not isinstance(domain, str) or not re.fullmatch(r"[A-Za-z0-9.-]{0,253}", domain):
                raise ValueError
            tags = []
            if row.get("IsVerified") is not True:
                tags.append("unverified")
            if row.get("IsMalware"):
                tags.append("malware")
            seen.add(key)
            items.append(
                {
                    "id": key,
                    "title": title,
                    "domain": domain,
                    "added": added.isoformat(timespec="microseconds").replace("+00:00", "Z"),
                    "occurred": occurred.isoformat(),
                    "tags": tags,
                }
            )
        except (OverflowError, ValueError):
            skipped += 1
    if not items and skipped:
        raise ValueError
    items.sort(key=lambda item: item["added"], reverse=True)
    return {
        "checked_at": now.isoformat().replace("+00:00", "Z"),
        "items": items[:_MAX_ITEMS],
        "skipped": skipped,
        "truncated": len(items) > _MAX_ITEMS,
    }


def _retry_after(value: str) -> int:
    try:
        delay = (
            int(value)
            if value.isdecimal()
            else math.ceil((parsedate_to_datetime(value) - datetime.now(UTC)).total_seconds())
        )
        return max(_INTERVAL, min(delay, 86400))
    except (ValueError, TypeError, OverflowError):
        return _INTERVAL


def _limited(wait: int) -> HTTPException:
    return HTTPException(
        429, "Запити до каталогу тимчасово обмежені.", headers={"Retry-After": str(wait)}
    )


async def _fetch(transport: httpx.AsyncBaseTransport | None = None) -> dict[str, Any]:
    try:
        async with (
            asyncio.timeout(15),
            httpx.AsyncClient(
                trust_env=False,
                follow_redirects=False,
                timeout=8,
                transport=transport,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept": "application/json",
                    "Accept-Encoding": "identity",
                },
            ) as client,
            client.stream("GET", _URL) as response,
        ):
            headers = response.headers
            if response.status_code == 429:
                raise _limited(_retry_after(headers.get("retry-after", "")))
            if (
                response.status_code != 200
                or headers.get("content-type", "").split(";")[0].strip().lower()
                != "application/json"
                or headers.get("content-encoding", "identity").lower() != "identity"
                or not 0 <= int(headers.get("content-length", "0")) <= _MAX_BYTES
            ):
                raise ValueError
            raw = bytearray()
            async for part in response.aiter_bytes():
                if len(raw) + len(part) > _MAX_BYTES:
                    raise ValueError
                raw.extend(part)
        return _catalog(bytes(raw), datetime.now(UTC))
    except (TimeoutError, httpx.TimeoutException):
        raise HTTPException(504, "Час очікування HIBP вичерпано.") from None
    except (ValueError, httpx.HTTPError, OSError, RecursionError):
        raise HTTPException(502, "Каталог HIBP недоступний або має невідомий формат.") from None


async def _consent(request: Request) -> None:
    if (
        request.url.query
        or request.headers.get("content-type", "").split(";")[0].lower() != "application/json"
    ):
        raise HTTPException(422, "Потрібне явне підтвердження.")
    data = bytearray()
    async for part in request.stream():
        if len(part) + len(data) > 128:
            raise HTTPException(413, "Завеликий запит.")
        data.extend(part)
    # Порівнюємо пари, щоб відхилити повторені ключі та будь-які додаткові параметри.
    try:
        fields = json.loads(data.decode("utf-8"), object_pairs_hook=tuple)
    except ValueError:
        fields = None
    if fields != (("consent", "hibp-public-catalog-v1"),):
        raise HTTPException(422, "Потрібне явне підтвердження.")


def breach_routes() -> APIRouter:
    router = APIRouter()
    next_request = 0.0

    @router.post("/breaches")
    async def breaches(request: Request, response: Response) -> dict[str, Any]:
        nonlocal next_request
        await _consent(request)
        now = time.monotonic()
        if now < next_request:
            raise _limited(math.ceil(next_request - now))
        # Між перевіркою й резервуванням немає await. Ліміт часу запиту коротший за інтервал.
        next_request = now + _INTERVAL
        response.headers["Cache-Control"] = "no-store"
        try:
            return await _fetch()
        except HTTPException as exc:
            if exc.status_code == 429 and exc.headers:
                next_request = time.monotonic() + int(exc.headers["Retry-After"])
            raise

    return router
