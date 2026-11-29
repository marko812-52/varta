"""HTTP-клієнт з етичними запобіжниками.

Особливості:
* лише безпечні методи (GET, HEAD, OPTIONS) — ніщо, що може змінити дані;
* редиректи обробляються вручну: кожен крок звіряється зі scope;
* тіло відповіді читається не більше `max_body` байт;
* 429/503 → пауза для хоста; збої й повільність → circuit breaker;
* кожен запит (і кожна відмова) — рядок в аудит-лозі.
"""

from __future__ import annotations

import re
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from sec_auditor.core.errors import ForbiddenAction, NetworkError
from sec_auditor.core.scope import Scope
from sec_auditor.net.base import NetworkGuard, RequestReason

# Методи, які за стандартом HTTP не змінюють стан сервера. POST/PUT/PATCH/DELETE —
# заборонені на рівні коду (розділ 1 ТЗ: «будь-які зміни чи видалення даних у цілі»).
ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
# Які заголовки перевірка може додати до запиту. Лише ті, що надсилає звичайний браузер.
# Cookie, Authorization та інші облікові дані — заборонені назавжди (розділ 1 ТЗ: «вхід чужими
# обліковими даними», «обхід автентифікації»). Range — щоб читати лише перші байти відповіді.
ALLOWED_EXTRA_HEADERS = frozenset({"origin", "accept", "accept-language", "range"})
MAX_RETRY_AFTER_S = 30.0


@dataclass
class HttpResponseData:
    request_id: int
    method: str
    url: str
    status: int
    headers: httpx.Headers
    body: bytes
    truncated: bool
    elapsed_ms: int
    http_version: str

    @property
    def scheme(self) -> str:
        return urlsplit(self.url).scheme

    def text(self) -> str:
        match = re.search(r"charset=([\w.-]+)", self.headers.get("content-type", ""), re.I)
        encoding = match.group(1) if match else "utf-8"
        try:
            return self.body.decode(encoding, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    @property
    def source(self) -> str:
        """Ідентифікатор спостереження для доказів: `http#12`."""
        return f"http#{self.request_id}"


@dataclass
class HttpExchange:
    """Результат запиту з урахуванням редиректів."""

    responses: list[HttpResponseData] = field(default_factory=list)
    blocked_redirect: str | None = None  # куди сервер перенаправляв, але це поза scope
    error: NetworkError | None = None  # якщо якийсь крок не вдався
    verified_tls: bool = True

    @property
    def final(self) -> HttpResponseData | None:
        return self.responses[-1] if self.responses else None


def _classify_error(exc: Exception) -> tuple[str, str]:
    """Перетворює виняток httpx на (тип, людське повідомлення)."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, ssl.SSLCertVerificationError):
            return "tls", f"сертифікат не пройшов перевірку: {current.verify_message}"
        if isinstance(current, ssl.SSLError):
            return "tls", f"помилка TLS: {current.reason or current}"
        current = current.__cause__ or current.__context__
    text = str(exc) or type(exc).__name__
    if isinstance(exc, httpx.TimeoutException):
        return "timeout", "сервер не відповів вчасно"
    if isinstance(exc, httpx.ConnectError):
        if "CERTIFICATE_VERIFY_FAILED" in text or "SSL" in text:
            return "tls", f"помилка TLS: {text}"
        return "connect", f"не вдалося з'єднатися: {text}"
    if isinstance(exc, (httpx.RemoteProtocolError, httpx.LocalProtocolError)):
        return "protocol", f"порушення протоколу HTTP: {text}"
    return "other", text


class GuardedHttpClient:
    def __init__(
        self,
        scope: Scope,
        guard: NetworkGuard,
        *,
        user_agent: str,
        connect_timeout: float = 5.0,
        read_timeout: float = 10.0,
        max_body: int = 1_048_576,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._scope = scope
        self._guard = guard
        self._max_body = max_body
        timeout = httpx.Timeout(read_timeout, connect=connect_timeout)
        common = {
            "timeout": timeout,
            "follow_redirects": False,  # редиректи — тільки вручну, зі звіркою scope
            "headers": {"User-Agent": user_agent, "Accept": "*/*"},
            # trust_env=False: не підхоплювати проксі й .netrc з оточення —
            # інакше httpx міг би сам додати облікові дані до запиту.
            "trust_env": False,
        }
        # Два клієнти: з перевіркою сертифіката і без. Другий потрібен, щоб проаналізувати
        # заголовки сайту, навіть якщо сертифікат зламаний (про сертифікат звітує TLS-перевірка).
        self._verified = httpx.AsyncClient(verify=True, transport=transport, **common)  # type: ignore[arg-type]
        # sec-auditor: ignore[SAST-PY-TLS-VERIFY] окремий клієнт для аналізу поганих сертифікатів цілі
        self._unverified = httpx.AsyncClient(verify=False, transport=transport, **common)  # type: ignore[arg-type]  # noqa: S501

    async def aclose(self) -> None:
        await self._verified.aclose()
        await self._unverified.aclose()

    async def fetch(
        self,
        url: str,
        reason: RequestReason,
        *,
        method: str = "GET",
        follow_redirects: bool = True,
        max_redirects: int = 5,
        verify: bool = True,
        headers: dict[str, str] | None = None,
        max_body: int | None = None,
    ) -> HttpExchange:
        """Надсилає запит (і, за потреби, проходить редиректи в межах scope).

        Мережеві збої не кидаються, а повертаються в `HttpExchange.error`.
        Етичні обмеження (scope, стоп, бюджет) — кидаються винятками.
        """
        exchange = HttpExchange(verified_tls=verify)
        current = url
        for _ in range(max_redirects + 1):
            try:
                response = await self._send_one(method, current, reason, verify, headers, max_body)
            except NetworkError as err:
                exchange.error = err
                return exchange
            exchange.responses.append(response)
            location = response.headers.get("location")
            if not follow_redirects or response.status not in REDIRECT_CODES or not location:
                return exchange
            next_url = urljoin(current, location)
            if not self._scope.allows_url(next_url):
                # Не йдемо за межі scope — лише фіксуємо, куди нас відправляли.
                exchange.blocked_redirect = next_url
                self._guard.audit.record(
                    "note",
                    check=reason.check_id,
                    target=next_url,
                    outcome="redirect_not_followed_out_of_scope",
                )
                return exchange
            current = next_url
        exchange.error = NetworkError("other", f"забагато редиректів (понад {max_redirects})")
        return exchange

    async def _send_one(
        self,
        method: str,
        url: str,
        reason: RequestReason,
        verify: bool,
        headers: dict[str, str] | None,
        max_body: int | None = None,
    ) -> HttpResponseData:
        method = method.upper()
        host = urlsplit(url).hostname or ""
        extra = {k.lower() for k in headers or {}}
        if extra - ALLOWED_EXTRA_HEADERS:
            self._guard.audit.record(
                "refused",
                net="http",
                method=method,
                target=url,
                check=reason.check_id,
                why=reason.why,
                mode=reason.mode.value,
                outcome="forbidden_header",
            )
            raise ForbiddenAction(
                "Заголовки "
                + ", ".join(sorted(extra - ALLOWED_EXTRA_HEADERS))
                + " заборонено: інструмент не надсилає облікових даних і не підробляє запити"
            )
        if method not in ALLOWED_METHODS:
            self._guard.audit.record(
                "refused",
                net="http",
                method=method,
                target=url,
                check=reason.check_id,
                why=reason.why,
                mode=reason.mode.value,
                outcome="forbidden_method",
            )
            raise ForbiddenAction(f"Метод {method} заборонено: він може змінити дані на цілі")
        decision = self._guard.admit(
            kind="http",
            host=host,
            what=f"{method} {url}",
            reason=reason,
            in_scope=self._scope.allows_url(url),
            path=urlsplit(url).path or "/",
        )
        # Для активних запитів — яким дозволом покрито (id запису або «local»/«private»).
        permit = (decision.authorization_id or decision.basis.value) if decision else None
        async with self._guard.limiter.slot(host):
            # Поки чекали в черзі ліміту, могли натиснути «Зупинити» — перевіряємо ще раз.
            self._guard.stop.check()
            client = self._verified if verify else self._unverified
            started = time.perf_counter()
            try:
                async with client.stream(method, url, headers=headers) as resp:
                    limit = min(max_body, self._max_body) if max_body else self._max_body
                    body, truncated = await _read_limited(resp, limit)
                    status, resp_headers, version = (
                        resp.status_code,
                        resp.headers,
                        resp.http_version,
                    )
            except (httpx.HTTPError, ssl.SSLError, OSError) as exc:
                elapsed = time.perf_counter() - started
                kind, message = _classify_error(exc)
                # TLS-помилка сертифіката — не ознака перевантаження цілі.
                self._guard.breaker.record(host, ok=kind == "tls", latency_s=elapsed)
                rid = self._guard.audit.record(
                    "http",
                    method=method,
                    target=url,
                    check=reason.check_id,
                    why=reason.why,
                    mode=reason.mode.value,
                    outcome=f"error:{kind}",
                    duration_ms=int(elapsed * 1000),
                    verify_tls=verify,
                    **({"permit": permit} if permit else {}),
                )
                raise NetworkError(kind, message, rid) from exc
        elapsed = time.perf_counter() - started
        ok = status < 500 and status != 429
        self._guard.breaker.record(host, ok=ok, latency_s=elapsed)
        if status in (429, 503):
            self._guard.limiter.pause(host, _retry_after(resp_headers))
        rid = self._guard.audit.record(
            "http",
            method=method,
            target=url,
            check=reason.check_id,
            why=reason.why,
            mode=reason.mode.value,
            outcome="ok",
            status=status,
            bytes=len(body),
            duration_ms=int(elapsed * 1000),
            verify_tls=verify,
            **({"permit": permit} if permit else {}),
        )
        return HttpResponseData(
            request_id=rid,
            method=method,
            url=url,
            status=status,
            headers=resp_headers,
            body=body,
            truncated=truncated,
            elapsed_ms=int(elapsed * 1000),
            http_version=version,
        )


async def _read_limited(resp: httpx.Response, limit: int) -> tuple[bytes, bool]:
    """Читає тіло не більше `limit` байт — захист від гігантських відповідей."""
    buffer = bytearray()
    async for chunk in resp.aiter_bytes():
        buffer.extend(chunk)
        if len(buffer) > limit:
            return bytes(buffer[:limit]), True
    return bytes(buffer), False


def _retry_after(headers: httpx.Headers) -> float:
    value = headers.get("retry-after", "")
    try:
        seconds = float(value)
    except ValueError:
        seconds = 5.0
    return max(1.0, min(seconds, MAX_RETRY_AFTER_S))
