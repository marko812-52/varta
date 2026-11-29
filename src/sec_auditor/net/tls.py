"""TLS-рукостискання з етичними запобіжниками.

Рукостискання — це те, що робить будь-який браузер на початку з'єднання, тому воно пасивне.
Ми робимо їх кілька (з різними налаштуваннями), щоб з'ясувати: версію TLS, сертифікат,
чи довіряють йому системне сховище й сховище Mozilla (certifi), чи приймає сервер TLS 1.0/1.1.

Мережева частина (`blocking_handshake`) відокремлена від аналізу сертифіката
(`checks/web/tls.py::analyze_certificate`) — тому аналіз легко тестувати без мережі.
"""

from __future__ import annotations

import asyncio
import socket
import ssl
import time
import warnings
from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import StrEnum

import certifi

from sec_auditor.core.scope import Scope
from sec_auditor.net.base import NetworkGuard, RequestReason


class TrustStore(StrEnum):
    NONE = "none"  # без перевірки — щоб отримати сертифікат навіть зламаний
    SYSTEM = "system"  # сховище Windows/Linux
    CERTIFI = "certifi"  # сховище Mozilla (як у Firefox)


# Коди помилок OpenSSL, які нам потрібні (X509_V_ERR_*).
VERIFY_NOT_YET_VALID = 9
VERIFY_EXPIRED = 10
VERIFY_SELF_SIGNED = 18
VERIFY_SELF_SIGNED_IN_CHAIN = 19
VERIFY_NO_LOCAL_ISSUER = 20
VERIFY_LEAF_SIGNATURE = 21
VERIFY_HOSTNAME_MISMATCH = 62


@dataclass
class TlsResult:
    ok: bool
    version: str | None = None
    cipher: str | None = None
    cert_der: bytes | None = None
    verify_code: int | None = None
    verify_error: str | None = None
    error: str | None = None
    # "connect" | "timeout" | "refused_protocol" | "local_unsupported" | "verify" | "other"
    error_kind: str | None = None
    request_id: int = 0
    trust: str = "none"
    protocol: str | None = None

    @property
    def source(self) -> str:
        return f"tls:{self.trust}#{self.request_id}"


Handshaker = Callable[..., TlsResult]

# Набори шифрів для перевірки «чи сервер ще приймає слабкі шифри» (лише TLS 1.2: у TLS 1.3
# слабких шифрів немає). Ми пропонуємо серверу ТІЛЬКИ ці шифри — як старий клієнт.
# 3DES і RC4 сучасний OpenSSL 3 узагалі не вміє, тож їх ми перевірити не можемо (це вказано у звіті).
CIPHER_GROUPS = {
    # Обмін ключами статичним RSA: немає forward secrecy — викрадений ключ сервера
    # розшифрує й записаний раніше трафік.
    "no_fs": "kRSA:!aNULL:!eNULL",
    # Режим CBC (без AEAD): історично вразливий до padding-oracle атак (Lucky13 тощо).
    "cbc": "AES:CAMELLIA:ARIA:!AESGCM:!AESCCM:!CHACHA20:!ARIAGCM:!aNULL:!eNULL",
}


def _make_context(
    trust: TrustStore, protocol: str | None, cipher_group: str | None = None
) -> ssl.SSLContext:
    if trust is TrustStore.NONE:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False  # sec-auditor: ignore[SAST-PY-TLS-VERIFY] сканер TLS навмисно приймає будь-який сертифікат, щоб його оцінити
        ctx.verify_mode = ssl.CERT_NONE
    elif trust is TrustStore.SYSTEM:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.create_default_context(cafile=certifi.where())
    if protocol is not None:
        versions = {"TLSv1": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1}
        with warnings.catch_warnings():
            # Python попереджає, що TLS 1.0/1.1 застарілі, — ми якраз і перевіряємо, чи
            # сервер їх ще приймає.
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = versions[protocol]
            ctx.maximum_version = versions[protocol]
        # OpenSSL 3 за замовчуванням не дозволяє старі протоколи; SECLEVEL=0 знімає обмеження
        # лише для цієї тестової спроби.
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    if cipher_group is not None:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(CIPHER_GROUPS[cipher_group] + ":@SECLEVEL=0")
    return ctx


def blocking_handshake(
    host: str,
    port: int,
    trust: TrustStore,
    protocol: str | None,
    timeout: float,
    cipher_group: str | None = None,
) -> TlsResult:
    """Одне рукостискання (блокуючий код — викликається в окремому потоці)."""
    try:
        ctx = _make_context(trust, protocol, cipher_group)
    except (ssl.SSLError, ValueError) as exc:
        return TlsResult(False, error=str(exc), error_kind="local_unsupported")
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except TimeoutError:
        return TlsResult(False, error="сервер не відповів вчасно", error_kind="timeout")
    except OSError as exc:
        return TlsResult(False, error=f"не вдалося з'єднатися: {exc}", error_kind="connect")
    try:
        with sock, ctx.wrap_socket(sock, server_hostname=host) as tls:
            cipher = tls.cipher()
            return TlsResult(
                True,
                version=tls.version(),
                cipher=cipher[0] if cipher else None,
                cert_der=tls.getpeercert(binary_form=True),
            )
    except ssl.SSLCertVerificationError as exc:
        return TlsResult(
            False,
            verify_code=exc.verify_code,
            verify_error=exc.verify_message,
            error=exc.verify_message,
            error_kind="verify",
        )
    except ssl.SSLError as exc:
        if exc.reason in ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE"):
            # Локальний OpenSSL узагалі не вміє цей протокол — це не відповідь сервера.
            return TlsResult(False, error=str(exc), error_kind="local_unsupported")
        return TlsResult(False, error=exc.reason or str(exc), error_kind="refused_protocol")
    except TimeoutError:
        return TlsResult(False, error="рукостискання не завершилось вчасно", error_kind="timeout")
    except (ConnectionError, OSError) as exc:
        # Обрив з'єднання під час рукостискання — типова реакція сервера на старий протокол.
        return TlsResult(False, error=str(exc) or type(exc).__name__, error_kind="refused_protocol")


class GuardedTls:
    def __init__(
        self,
        scope: Scope,
        guard: NetworkGuard,
        *,
        timeout: float = 10.0,
        handshaker: Handshaker = blocking_handshake,
    ) -> None:
        self._scope = scope
        self._guard = guard
        self._timeout = timeout
        self._handshaker = handshaker

    async def handshake(
        self,
        host: str,
        port: int,
        reason: RequestReason,
        *,
        trust: TrustStore = TrustStore.NONE,
        protocol: str | None = None,
        cipher_group: str | None = None,
    ) -> TlsResult:
        mode = protocol or (f"ciphers:{cipher_group}" if cipher_group else "auto")
        label = f"TLS {mode} {host}:{port} ({trust.value})"
        self._guard.admit(
            kind="tls",
            host=host,
            what=label,
            reason=reason,
            in_scope=self._scope.allows_host(host),
        )
        async with self._guard.limiter.slot(host):
            self._guard.stop.check()
            started = time.perf_counter()
            extra = {"cipher_group": cipher_group} if cipher_group else {}
            result = await asyncio.to_thread(
                self._handshaker, host, port, trust, protocol, self._timeout, **extra
            )
        elapsed = time.perf_counter() - started
        # Для circuit breaker збій — лише таймаут чи неможливість з'єднатися;
        # відмова у старому протоколі — нормальна поведінка сервера.
        self._guard.breaker.record(
            host, ok=result.error_kind not in ("timeout", "connect"), latency_s=elapsed
        )
        rid = self._guard.audit.record(
            "tls",
            method=mode,
            target=f"{host}:{port}",
            check=reason.check_id,
            why=reason.why,
            mode=reason.mode.value,
            outcome="ok" if result.ok else f"error:{result.error_kind}",
            version=result.version,
            trust=trust.value,
            duration_ms=int(elapsed * 1000),
        )
        return replace(result, request_id=rid, trust=trust.value, protocol=protocol)
