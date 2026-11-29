"""SMTP-зонд: лише банер, EHLO, STARTTLS і сертифікат. Жодного листа.

Що саме відбувається на з'єднанні (і нічого більше):
    S: 220 банер              ← читаємо (до 1 КБ на рядок)
    C: EHLO sec-auditor.invalid
    S: 250-розширення ...     ← запам'ятовуємо лише назви розширень (STARTTLS, SIZE, ...)
    C: STARTTLS               ← лише якщо сервер його оголосив
    S: 220 ...
    [TLS-рукостискання — читаємо версію, шифр і сертифікат]
    C: QUIT

Білий список команд (`ALLOWED_COMMANDS`) перевіряється перед кожним надсиланням: MAIL FROM,
RCPT TO, DATA, VRFY, EXPN, AUTH, будь-яка інша команда кидає `ForbiddenAction` — тобто
надіслати лист, перевірити open relay чи перебрати адреси цей код не може фізично.
Ім'я в EHLO — `sec-auditor.invalid` (зарезервований домен): чесно називаємо себе й не
видаємо свою IP-адресу за чуже ім'я.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace

from sec_auditor.core.errors import ForbiddenAction
from sec_auditor.core.scope import Scope
from sec_auditor.net.addr import service_port
from sec_auditor.net.base import NetworkGuard, RequestReason
from sec_auditor.net.dns import DnsReferences
from sec_auditor.net.service import admit_service

ALLOWED_COMMANDS = frozenset({"EHLO", "STARTTLS", "QUIT"})
EHLO_NAME = "sec-auditor.invalid"
MAX_LINE = 1024
MAX_LINES = 64
MAX_BANNER = 200  # у звіт і аудит-лог — не більше 200 символів банера


def clean_text(text: str, limit: int = MAX_BANNER) -> str:
    """Банер — недовірені дані цілі: без керівних символів і не довший за ліміт."""
    printable = "".join(ch if ch.isprintable() else " " for ch in text)
    return printable[:limit].strip()


@dataclass
class SmtpResult:
    ok: bool
    banner: str | None = None
    banner_code: int | None = None
    extensions: list[str] = field(default_factory=list)
    starttls_offered: bool = False
    tls_ok: bool = False
    tls_version: str | None = None
    tls_cipher: str | None = None
    cert_der: bytes | None = None
    error: str | None = None
    error_kind: str | None = None  # connect | timeout | protocol | tls
    commands: list[str] = field(default_factory=list)  # що саме ми надіслали (для аудит-логу)
    request_id: int = 0
    port: int = 25

    @property
    def source(self) -> str:
        return f"smtp#{self.request_id}"


class SmtpConversation:
    """Мінімальна SMTP-розмова з білим списком команд."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock: socket.socket | ssl.SSLSocket = sock
        self._reader = sock.makefile("rb")
        self.sent: list[str] = []

    def send(self, command: str) -> None:
        verb = command.split(" ", 1)[0].upper()
        if verb not in ALLOWED_COMMANDS or "\r" in command or "\n" in command:
            raise ForbiddenAction(
                f"SMTP-команда {verb!r} заборонена: перевірка лише читає банер, EHLO і STARTTLS"
            )
        self._sock.sendall(command.encode("ascii") + b"\r\n")
        self.sent.append(verb)

    def reply(self) -> tuple[int, list[str]]:
        lines: list[str] = []
        while len(lines) < MAX_LINES:
            raw = self._reader.readline(MAX_LINE)
            if not raw:
                raise ConnectionError("сервер закрив з'єднання")
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            lines.append(line)
            if len(line) < 4 or line[3] != "-":
                break
        last = lines[-1] if lines else ""
        code = int(last[:3]) if last[:3].isdigit() else 0
        return code, [line[4:] for line in lines]

    def start_tls(self, context: ssl.SSLContext, server_hostname: str) -> ssl.SSLSocket:
        self._reader.close()
        tls = context.wrap_socket(self._sock, server_hostname=server_hostname)
        self._sock = tls
        self._reader = tls.makefile("rb")
        return tls

    def close(self) -> None:
        try:
            self._reader.close()
        finally:
            self._sock.close()


def _tls_context() -> ssl.SSLContext:
    # Сертифікат лише читаємо й аналізуємо окремо (строк, ім'я, самопідписаний) —
    # тому без перевірки ланцюжка: інакше зламаний сертифікат ми б просто не побачили.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False  # sec-auditor: ignore[SAST-PY-TLS-VERIFY] сертифікат MX читаємо для аналізу, листів і паролів не надсилаємо
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


SmtpProber = Callable[[str, int, str, float], SmtpResult]


def blocking_smtp_probe(ip: str, port: int, server_name: str, timeout: float) -> SmtpResult:
    """Одне з'єднання з поштовим сервером (блокуючий код — викликається в окремому потоці)."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except TimeoutError:
        return SmtpResult(False, error="сервер не відповів вчасно", error_kind="timeout", port=port)
    except OSError as exc:
        return SmtpResult(
            False, error=f"не вдалося з'єднатися: {exc}", error_kind="connect", port=port
        )
    talk = SmtpConversation(sock)
    result = SmtpResult(False, port=port)
    try:
        code, lines = talk.reply()
        result.banner_code = code
        result.banner = clean_text(" ".join(lines))
        if code != 220:
            result.error, result.error_kind = f"сервер відповів {code} замість 220", "protocol"
            talk.send("QUIT")
            return result
        talk.send(f"EHLO {EHLO_NAME}")
        code, lines = talk.reply()
        if code != 250:
            result.error, result.error_kind = f"EHLO: відповідь {code}", "protocol"
            talk.send("QUIT")
            return result
        result.ok = True
        # Перший рядок — привітання з ім'ям сервера, далі — по одному розширенню в рядку.
        result.extensions = [
            clean_text(line.split()[0].upper(), 40) for line in lines[1:] if line.split()
        ]
        result.starttls_offered = "STARTTLS" in result.extensions
        if result.starttls_offered:
            talk.send("STARTTLS")
            code, _ = talk.reply()
            if code == 220:
                try:
                    tls = talk.start_tls(_tls_context(), server_name)
                except (ssl.SSLError, OSError) as exc:
                    result.error, result.error_kind = f"TLS: {exc}", "tls"
                    return result
                cipher = tls.cipher()
                result.tls_ok = True
                result.tls_version = tls.version()
                result.tls_cipher = cipher[0] if cipher else None
                result.cert_der = tls.getpeercert(binary_form=True)
            else:
                result.error, result.error_kind = f"STARTTLS: відповідь {code}", "tls"
        talk.send("QUIT")
        return result
    except TimeoutError:
        result.error, result.error_kind = "сервер перестав відповідати", "timeout"
        return result
    except (ConnectionError, OSError, ValueError) as exc:
        result.error, result.error_kind = str(exc) or type(exc).__name__, "protocol"
        return result
    finally:
        result.commands = list(talk.sent)
        with contextlib.suppress(OSError):
            talk.close()


class GuardedSmtp:
    def __init__(
        self,
        scope: Scope,
        guard: NetworkGuard,
        references: DnsReferences,
        *,
        prober: SmtpProber = blocking_smtp_probe,
        timeout: float = 10.0,
        loopback_ports: dict[str, int] | None = None,
    ) -> None:
        self._scope = scope
        self._guard = guard
        self._references = references
        self._prober = prober
        self._timeout = timeout
        self._ports = loopback_ports or {}

    async def probe(self, host: str, ip: str, reason: RequestReason) -> SmtpResult:
        port = service_port("smtp", ip, self._ports)
        what = f"SMTP {host} ({ip}):{port} — банер, EHLO, STARTTLS"
        admit_service(
            self._scope,
            self._guard,
            self._references,
            kind="smtp",
            host=host,
            ip=ip,
            what=what,
            reason=reason,
        )
        async with self._guard.limiter.slot(host):
            self._guard.stop.check()
            started = time.perf_counter()
            result = await asyncio.to_thread(self._prober, ip, port, host, self._timeout)
        elapsed = time.perf_counter() - started
        self._guard.breaker.record(
            host, ok=result.error_kind not in ("timeout", "connect"), latency_s=elapsed
        )
        rid = self._guard.audit.record(
            "smtp",
            method="EHLO/STARTTLS",
            target=f"{host}:{port}",
            ip=ip,
            check=reason.check_id,
            why=reason.why,
            mode=reason.mode.value,
            outcome="ok" if result.ok else f"error:{result.error_kind}",
            commands=result.commands,
            starttls=result.starttls_offered,
            tls=result.tls_version,
            duration_ms=int(elapsed * 1000),
        )
        return replace(result, request_id=rid, port=port)
