"""Спільний клієнт для публічних баз пакетів (OSV.dev, deps.dev) — з тими самими запобіжниками,
що й мережевий шар сканера, плюс згода.

Перед КОЖНИМ запитом (і кожним повтором): адреса з білого списку цього сервісу → чинна згода →
«Зупинити»/час → circuit breaker → бюджет запитів → ліміт швидкості. Кожен запит — рядок у
аудит-лозі: метод, адреса, навіщо, скільки пакетів і SHA-256 тіла запиту (не самі назви пакетів).

Ще кілька меж:
* одна адреса: хост фіксований для сервісу, перенаправлення не виконуються, проксі й `.netrc`
  з оточення не підхоплюються (`trust_env=False`) — інакше `.netrc` міг би додати чужий пароль;
* таймаут, не більше `RETRIES` повторів (лише при збої з'єднання, 429 і 5xx), відповідь не
  більша за `MAX_RESPONSE_BYTES` — читаємо потоком і обриваємо, щойно межу перевищено;
* будь-який збій — `NetworkError`, і перевірка отримує статус «помилка», а НЕ «чисто».
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from collections.abc import Iterable
from typing import Any

import httpx

from sec_auditor import USER_AGENT
from sec_auditor.code.consent import SERVICES, ConsentStore
from sec_auditor.core.errors import NetworkError, PermissionRequired
from sec_auditor.net.base import NetworkGuard

MAX_RESPONSE_BYTES = 8_000_000
RETRIES = 2  # отже, щонайбільше 3 спроби
RETRY_DELAYS = (1.0, 3.0)
_sleep = asyncio.sleep  # тести підміняють, щоб не чекати по-справжньому


class ExternalRefused(PermissionRequired):
    """Запит до зовнішнього сервісу не надіслано (немає згоди або адреса не з білого списку)."""


class ExternalClient:
    def __init__(
        self,
        service_id: str,
        allowed: Iterable[tuple[str, str]],
        guard: NetworkGuard,
        consent: ConsentStore,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 20.0,
    ) -> None:
        self.service = SERVICES[service_id]
        self.base = f"https://{self.service.host}"
        # (метод, регулярний вираз шляху) — усе інше клієнт відмовляється надсилати.
        self.allowed = [(m, re.compile(p)) for m, p in allowed]
        self.guard = guard
        self.consent = consent
        self.requests = 0
        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=timeout,
            headers={"User-Agent": USER_AGENT},
            follow_redirects=False,  # перенаправлення могло б повести на інший хост
            trust_env=False,  # без проксі з оточення і без паролів з .netrc
        )

    async def __aenter__(self) -> ExternalClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._client.aclose()

    def check(self, method: str, path: str) -> None:
        if not any(m == method and p.fullmatch(path) for m, p in self.allowed):
            raise ExternalRefused(
                f"{self.service.name}: {method} {path} не дозволено цьому клієнту"
            )

    async def request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        why: str,
        packages: int = 0,
    ) -> dict[str, Any]:
        self.check(method, path)
        url = self.base + path
        if httpx.URL(url).host != self.service.host:  # шлях на кшталт «@інший-хост» не пройде
            raise ExternalRefused(f"{self.service.name}: адреса {url} не цього сервісу")
        payload = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
        attempt = 0
        while True:
            try:
                return await self._send(method, url, payload, why=why, packages=packages)
            except _Retryable as exc:
                if attempt >= RETRIES:
                    raise exc.error from None
                delay = max(RETRY_DELAYS[min(attempt, len(RETRY_DELAYS) - 1)], exc.pause)
                attempt += 1
                await _sleep(delay)

    async def _send(
        self, method: str, url: str, payload: bytes | None, *, why: str, packages: int
    ) -> dict[str, Any]:
        guard = self.guard
        guard.stop.check()
        if not self.consent.granted(self.service.id):
            guard.audit.record("refused", net=self.service.id, target=url, outcome="no_consent")
            raise ExternalRefused(
                f"згоди на {self.service.name} немає або її відкликано — запит не надіслано"
            )
        host = self.service.host
        guard.breaker.check(host)
        guard.budget.consume()
        request_id = guard.audit.record(
            "external",
            service=self.service.id,
            method=method,
            url=url,
            why=why,
            packages=packages or None,
            payload_sha256=hashlib.sha256(payload).hexdigest() if payload else None,
        )
        started = time.monotonic()
        name = self.service.name
        async with guard.limiter.slot(host):
            try:
                request = self._client.build_request(
                    method,
                    url,
                    content=payload,
                    headers={"Content-Type": "application/json"} if payload else None,
                )
                response = await self._client.send(request, stream=True)
                try:
                    status = response.status_code
                    content = await _read_limited(response, MAX_RESPONSE_BYTES)
                finally:
                    await response.aclose()
            except _TooLarge:
                guard.breaker.record(host, False, time.monotonic() - started)
                guard.audit.record("external_response", request=request_id, outcome="too_large")
                raise NetworkError(
                    "protocol",
                    f"{name}: відповідь більша за {MAX_RESPONSE_BYTES // 10**6} МБ — обірвано",
                    request_id,
                ) from None
            except httpx.HTTPError as exc:
                guard.breaker.record(host, False, time.monotonic() - started)
                guard.audit.record(
                    "external_response", request=request_id, outcome=type(exc).__name__
                )
                raise _Retryable(
                    NetworkError("connect", f"{name} недоступний: {type(exc).__name__}", request_id)
                ) from None
        self.requests += 1
        guard.breaker.record(host, status < 500, time.monotonic() - started)
        guard.audit.record(
            "external_response", request=request_id, status=status, bytes=len(content)
        )
        if status == 404:
            return {}
        if status == 429 or status >= 500:
            pause = 10.0 if status == 429 else 0.0
            if status == 429:
                guard.limiter.pause(host, pause)
            raise _Retryable(
                NetworkError("protocol", f"{name} відповів {status}", request_id), pause
            )
        if status != 200:
            raise NetworkError("protocol", f"{name} відповів {status}", request_id)
        try:
            data = json.loads(content)
        except ValueError:
            raise NetworkError("protocol", f"{name} повернув не JSON", request_id) from None
        if not isinstance(data, dict):
            raise NetworkError("protocol", f"{name} повернув несподіваний формат", request_id)
        return data


class _TooLarge(Exception):
    pass


class _Retryable(Exception):
    """Збій, після якого варто спробувати ще раз (з'єднання, 429, 5xx)."""

    def __init__(self, error: NetworkError, pause: float = 0.0) -> None:
        super().__init__(str(error))
        self.error = error
        self.pause = pause


async def _read_limited(response: httpx.Response, limit: int) -> bytes:
    declared = response.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise _TooLarge
    chunks: list[bytes] = []
    total = 0
    async for chunk in response.aiter_bytes():
        total += len(chunk)
        if total > limit:
            raise _TooLarge
        chunks.append(chunk)
    return b"".join(chunks)
