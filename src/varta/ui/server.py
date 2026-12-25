"""Локальний веб-інтерфейс.

Інтерфейс керує сканером, тож захищаємо його як адмінку:

* слухає лише 127.0.0.1 — з мережі недоступний;
* перевіряє заголовок Host — захист від DNS rebinding (коли чужий домен раптом вказує
  на 127.0.0.1 і сторінка зловмисника намагається звертатися до нашого API);
* випадковий токен сесії: браузер отримує його у фрагменті URL (`#token=…` не потрапляє
  ні в логи, ні в Referer), далі шле в заголовку `X-Session-Token`. Чужа сторінка не знає
  токена, а без CORS не може й прочитати відповіді;
* жодного CORS; запити з чужим `Origin` відхиляються;
* сувора CSP: лише власні файли скриптів і стилів, без inline-коду;
* дані з перевірених сайтів фронтенд виводить тільки через `textContent` (ніколи як HTML).

Доступ з телефона (етап 3, типово вимкнено) — це ОКРЕМИЙ слухач на IP домашньої мережі, який
вмикається лише з самого комп'ютера. Його запити проходять через `LanGate` і перевіряються
суворіше: свій Host, лише приватні адреси клієнтів, токен конкретного пристрою, і частина API
(дозволи, налаштування, керування доступом) з телефона закрита. Подробиці — у `remote.py`.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import logging
import re
import secrets
import socket
import threading
import time
import webbrowser
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, date, timedelta
from pathlib import Path
from typing import Any, Literal, Protocol

import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError
from starlette.types import ASGIApp, Receive, Scope, Send

from varta import __version__
from varta.code.redact import mask_secrets
from varta.config import MAX_CONCURRENCY_PER_HOST, MAX_RATE_PER_HOST, Settings
from varta.core.guard import StopToken
from varta.engine.events import EventLog
from varta.engine.planner import Planner, ScanPlan, retest_request
from varta.engine.runner import Scanner, masked_traceback
from varta.knowledge.explainer import PLATFORM_LABELS, TemplateExplainer
from varta.models import Category, Intensity, ScanReport, Severity
from varta.nlp.dialog import Conversation, Reply
from varta.permits.evidence import MAX_EVIDENCE_BYTES, EvidenceRejected
from varta.permits.letter import LetterRequest, render_letter
from varta.permits.model import (
    DEFAULT_DAYS,
    MAX_DAYS,
    MAX_TARGETS,
    Authorization,
    Grantor,
    PermitDraft,
    PermitStatus,
)
from varta.permits.store import PermitNotFound, PermitStore
from varta.report.history import Observations
from varta.report.html import render_html, report_csp
from varta.report.sarif import sarif
from varta.report.view import good_items, not_checked_items
from varta.targets import TargetKind
from varta.ui.personal import personal_routes, read_appearance
from varta.ui.remote import PairError, RemoteAccess, detect_lan_ip, is_lan_address
from varta.ui.reviews import ReviewStore

log = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).parent / "static"
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
TOKEN_HEADER = "x-session-token"  # noqa: S105 — це назва заголовка, а не секрет
WAKE_HEADER = "x-desktop-wake"
TICKET_TTL_S = 60
MAX_REPORT_BYTES = 20 * 1024 * 1024
SCAN_ID_RE = re.compile(r"^\d{8}-\d{6}-[A-Za-z0-9._-]{1,60}$")

# --- доступ з телефона ---------------------------------------------------------------
LAN_SCOPE_KEY = "varta.via_lan"  # позначка в ASGI scope, а не заголовок: підробити неможливо
LAN_PORT = 8766  # бажаний порт у домашній мережі: стала адреса, яку зручно зберегти на телефоні
REMOTE_TICK_S = 10
# З телефона доступні лише ці сторінки й префікси. Решта — 404, навіть якщо маршрут існує.
LAN_PAGES = frozenset({"/", "/pair", "/pair/request", "/pair/status"})
LAN_PREFIXES = ("/static/", "/api/", "/report/")
# Лише на самому комп'ютері: керування доступом, дозволи власників (там персональні дані),
# згоди на онлайн-бази пакетів, вихід.
PC_ONLY_PREFIXES = ("/api/remote", "/api/permits", "/api/consents", "/api/quit", "/api/personal")
# SBOM — повний склад залежностей проєкту (назви приватних пакетів, хеші): лише на комп'ютері.
PC_ONLY_PATTERN = re.compile(r"/api/reports/[^/]+/sbom/?")
# Для uvicorn: X-Forwarded-For не довіряємо (ми перевіряємо IP клієнта), зайвих заголовків не шлемо.
UVICORN_SAFE: dict[str, Any] = {"proxy_headers": False, "server_header": False, "access_log": False}

UI_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
}

ScannerFactory = Callable[[Settings, EventLog], Scanner]


# --- запити API ------------------------------------------------------------------


class ChatIn(BaseModel):
    text: str = Field(min_length=1, max_length=2000)


class ActionIn(BaseModel):
    language: Literal["uk", "en"] | None = None
    id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z_]+(:[a-z0-9_]+)?$")
    label: str | None = Field(default=None, max_length=100)


class SettingsIn(BaseModel):
    rate: float = Field(gt=0, le=MAX_RATE_PER_HOST)


class ConsentIn(BaseModel):
    granted: bool


# Файли доказів приходять як base64 у JSON — без multipart і без додаткових бібліотек.
_MAX_B64 = (MAX_EVIDENCE_BYTES // 3 + 1) * 4


class EvidenceIn(BaseModel):
    text: str | None = Field(default=None, max_length=200_000)  # вставлений текст відповіді
    name: str | None = Field(default=None, max_length=200)  # ім'я файлу (для розширення)
    data_b64: str | None = Field(default=None, max_length=_MAX_B64)

    def payload(self) -> tuple[bytes, str]:
        if (self.text is None) == (self.data_b64 is None):
            raise HTTPException(422, "Додайте або текст відповіді, або файл — щось одне")
        if self.text is not None:
            return self.text.encode("utf-8"), "reply.txt"
        try:
            data = base64.b64decode(self.data_b64 or "", validate=True)
        except (binascii.Error, ValueError):
            raise HTTPException(422, "Файл пошкоджено під час передачі") from None
        return data, self.name or "evidence"


class LetterIn(BaseModel):
    requester_name: str = Field(max_length=200)
    requester_contact: str = Field(max_length=300)
    organization: str = Field(default="", max_length=200)
    targets: list[str] = Field(max_length=MAX_TARGETS)
    days: int = Field(default=DEFAULT_DAYS, ge=1, le=MAX_DAYS)
    max_intensity: Intensity = Intensity.DEEP
    emergency_contact: str = Field(default="", max_length=300)


class PreviewIn(BaseModel):
    targets: list[str] = Field(max_length=MAX_TARGETS)
    evidence: EvidenceIn


class PermitIn(BaseModel):
    requested_by: str = Field(max_length=200)
    grantor_name: str = Field(max_length=200)
    grantor_role: str = Field(default="", max_length=200)
    grantor_email: str = Field(default="", max_length=254)
    organization: str = Field(default="", max_length=200)
    targets: list[str] = Field(max_length=MAX_TARGETS)
    valid_from: date
    valid_to: date
    max_intensity: Intensity = Intensity.DEEP
    exclusions: list[str] = Field(default_factory=list, max_length=50)
    emergency_contact: str = Field(max_length=300)
    user_attested: bool = False
    evidence: EvidenceIn


class RevokeIn(BaseModel):
    reason: str = Field(default="", max_length=300)


class PairIn(BaseModel):
    code: str = Field(min_length=1, max_length=12)
    name: str = Field(default="", max_length=100)


class PairPollIn(BaseModel):
    id: str = Field(min_length=1, max_length=32, pattern=r"^[0-9a-f]+$")
    secret: str = Field(min_length=1, max_length=100)


class RemoteItemIn(BaseModel):
    id: str = Field(min_length=1, max_length=32, pattern=r"^[0-9a-f]+$")


# Назви полів для повідомлень про помилки: користувач бачить мітки з форми, а не «grantor.name».
_FIELD_LABELS = {
    "name": "ім'я",
    "grantor_name": "ім'я того, хто дозволив",
    "role": "посада",
    "email": "пошта",
    "organization": "організація",
    "requested_by": "хто проводить перевірку",
    "targets": "цілі",
    "valid_from": "діє з",
    "valid_to": "діє по",
    "max_intensity": "інтенсивність",
    "emergency_contact": "контакт для екстреної зупинки",
    "exclusions": "виключення",
    "reason": "причина",
}

# Типові помилки pydantic — українською (решта — наші ValueError, вони вже українською).
_ERROR_TEXT = {
    "missing": "не заповнено",
    "string_too_short": "поле порожнє",
    "too_short": "порожньо",
    "string_too_long": "занадто довге",
    "too_long": "забагато значень",
    "string_pattern_mismatch": "неправильний формат",
    "date_from_datetime_parsing": "неправильна дата",
    "date_parsing": "неправильна дата",
    "date_type": "неправильна дата",
    "enum": "недопустиме значення",
    "literal_error": "недопустиме значення",
    "bool_parsing": "недопустиме значення",
}


def _human_errors(exc: ValidationError) -> str:
    """Помилки перевірки — українською, з назвою поля (регресія: показувало
    «String should have at least 1 character»)."""
    parts: list[str] = []
    for err in exc.errors():
        kind = str(err.get("type", ""))
        if kind == "value_error":
            parts.append(str(err.get("msg", "")).removeprefix("Value error, "))
            continue
        names = [str(x) for x in err.get("loc", ()) if isinstance(x, str)]
        label = _FIELD_LABELS.get(names[-1], names[-1]) if names else ""
        if names and names[-1] == "name" and (exc.title == "Grantor" or names[:1] == ["grantor"]):
            label = _FIELD_LABELS["grantor_name"]
        text = _ERROR_TEXT.get(kind, "неправильне значення")
        parts.append(f"«{label}»: {text}" if label else text)
    return "; ".join(dict.fromkeys(parts))


def permit_view(auth: Authorization, status: PermitStatus) -> dict[str, Any]:
    """Дозвіл для інтерфейсу. Сам доказ не віддаємо — лише хеш, тип і підказки."""
    a = auth.evidence.assessment
    return {
        "id": auth.id,
        "targets": auth.targets,
        "grantor": auth.grantor.model_dump(),
        "grantor_display": auth.grantor.display(),
        "organization": auth.organization,
        "requested_by": auth.requested_by,
        "valid_from": auth.valid_from.isoformat(),
        "valid_to": auth.valid_to.isoformat(),
        "max_intensity": auth.max_intensity.value,
        "excluded_hosts": auth.excluded_hosts,
        "excluded_paths": auth.excluded_paths,
        "emergency_contact": auth.emergency_contact,
        "created_at": auth.created_at.isoformat(),
        "revoked_at": auth.revoked_at.isoformat() if auth.revoked_at else None,
        "revoke_reason": auth.revoke_reason,
        "record_sha256": auth.record_sha256,
        "status": status.value,
        "status_label": status.label,
        "evidence": {
            "kind": auth.evidence.kind,
            "original_name": auth.evidence.original_name,
            "sha256": auth.evidence.sha256,
            "size": auth.evidence.size,
            "strength": a.strength,
            "strength_label": a.strength_label,
            "sender": a.sender,
            "hints": a.hints,
            "warnings": a.warnings,
        },
    }


# --- слухач у домашній мережі -------------------------------------------------------


class LanControl(Protocol):
    """Вмикає й вимикає слухач у домашній мережі (у тестах — підробка без сокетів)."""

    async def start(self, ip: str) -> int: ...

    async def stop(self) -> None: ...


class LanGate:
    """ASGI-обгортка слухача в домашній мережі: кожен запит через неї позначено «з телефона».

    Позначка живе у внутрішньому `scope` сервера, а не в заголовку, тож підробити її неможливо:
    запити через 127.0.0.1 цієї обгортки просто не проходять.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            await self.app({**scope, LAN_SCOPE_KEY: True}, receive, send)
        elif scope["type"] == "websocket":  # вебсокетів інтерфейс не має — з мережі тим паче
            await send({"type": "websocket.close", "code": 1008})


class _EmbeddedServer(uvicorn.Server):
    """uvicorn усередині вже запущеного циклу подій: сигнали (Ctrl+C) лишаються головному."""

    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


def bind_socket(host: str, port: int) -> socket.socket:
    """Сокет на конкретній адресі; якщо бажаний порт зайнятий — будь-який вільний."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
    except OSError:
        sock.close()
        if port == 0:
            raise
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind((host, 0))
    return sock


class LanListener:
    """Другий uvicorn-сервер у тому самому циклі подій, що й головний, — на IP домашньої мережі.

    Слухаємо саме цю адресу, а не 0.0.0.0: інтерфейси VPN, Docker тощо лишаються закритими.
    Lifespan вимкнено, щоб вимкнення доступу з телефона не зупиняло скани.
    """

    def __init__(self, app: ASGIApp) -> None:
        self._app = app
        self._server: _EmbeddedServer | None = None
        self._task: asyncio.Task[None] | None = None

    async def start(self, ip: str) -> int:
        await self.stop()
        sock = bind_socket(ip, LAN_PORT)
        port = int(sock.getsockname()[1])
        config = uvicorn.Config(
            LanGate(self._app), lifespan="off", log_config=None, log_level="warning", **UVICORN_SAFE
        )
        self._server = server = _EmbeddedServer(config)
        self._task = asyncio.create_task(self._serve(server, sock))
        for _ in range(50):  # чекаємо до 5 с, поки слухач справді запрацює
            if server.started or self._task.done():
                break
            await asyncio.sleep(0.1)
        if not server.started:
            await self.stop()
            raise OSError("слухач у домашній мережі не запустився")
        return port

    @staticmethod
    async def _serve(server: uvicorn.Server, sock: socket.socket) -> None:
        # Збій цього слухача не повинен зупиняти головний інтерфейс (uvicorn інколи кличе sys.exit).
        try:
            await server.serve(sockets=[sock])
        except (Exception, SystemExit):
            log.exception("слухач у домашній мережі завершився з помилкою")

    async def stop(self) -> None:
        server, task = self._server, self._task
        self._server = self._task = None
        if server is None or task is None:
            return
        server.should_exit = True
        with contextlib.suppress(Exception):
            await asyncio.wait_for(task, timeout=5)


@dataclass
class UiOptions:
    """Як запущено інтерфейс. Типові значення — звичайний `audit ui`."""

    container: bool = False  # Docker: IP контейнера — не домашня мережа, тож телефон вимкнено
    lan_ip: Callable[[], str | None] = detect_lan_ip
    lan: LanControl | None = None  # None — справжній слухач uvicorn
    wake_nonce: str | None = None  # застосунок: друге вікно просить перше відкрити браузер
    # Повертає необов'язкові дані для другого запуску (напр. pid вікна, щоб вивести його вперед).
    on_wake: Callable[[bool], object] | None = None
    on_quit: Callable[[], None] | None = None
    on_heartbeat: Callable[[], None] | None = None  # вікно програми: сторінка ще відкрита


# --- стан ------------------------------------------------------------------------


@dataclass
class ScanJob:
    """Один запущений скан: його події, кнопка зупинки й результат."""

    plan: ScanPlan
    events: EventLog
    stop: StopToken
    scanner: Scanner
    started: float = field(default_factory=time.time)
    task: asyncio.Task[None] | None = None
    report: ScanReport | None = None
    error: str | None = None
    final_reply: Reply | None = None

    @property
    def id(self) -> str:
        return self.plan.id

    @property
    def done(self) -> bool:
        return self.report is not None or self.error is not None

    def status(self, since: int = 0) -> dict[str, Any]:
        events = self.events.since(since)
        last_step = next((e.message for e in reversed(self.events.events) if e.kind == "step"), "")
        return {
            "id": self.id,
            "targets": [t.target.display for t in self.plan.targets],
            "mode": self.plan.mode.value,
            "intensity": self.plan.intensity.value,
            "started": self.started,
            "done": self.done,
            "stopping": self.stop.stopped and not self.done,
            "checks_total": self.plan.check_count,
            "checks_done": self.scanner.progress.checks_done,
            "requests_used": self.scanner.requests_used,
            "budget": self.plan.budget,
            "current_step": last_step,
            "events": [e.model_dump(mode="json") for e in events],
            "scan_id": self.report.scan_id if self.report else None,
            "grade": self.report.overall.grade if self.report else None,
            "incomplete": self.report.overall.incomplete if self.report else False,
            "error": self.error,
            "final_reply": self.final_reply.model_dump(mode="json") if self.final_reply else None,
        }


class UiState:
    def __init__(
        self,
        settings: Settings,
        token: str,
        scanner_factory: ScannerFactory | None,
        options: UiOptions | None = None,
    ) -> None:
        self.settings = settings
        self.token = token
        self.scanner_factory = scanner_factory or (lambda s, events: Scanner(s, events=events))
        self.options = options or UiOptions()
        self.conversation = Conversation(Planner(settings))
        self.permits = PermitStore(settings.permits_dir)
        self.jobs: dict[str, ScanJob] = {}
        self.current: ScanJob | None = None
        self.tickets: dict[str, tuple[str, float]] = {}
        self.remote = RemoteAccess()
        self.lan: LanControl | None = self.options.lan  # справжній слухач створює create_app
        self.loop: asyncio.AbstractEventLoop | None = None  # для дій з іконки в треї (інший потік)
        self.conversation.greet()

    @property
    def scanning(self) -> bool:
        return self.current is not None and not self.current.done

    def stop_all(self, reason: str) -> bool:
        """«Зупинити всі скани» (кнопка, іконка в треї, вихід з програми)."""
        if self.current is None or self.current.done:
            return False
        self.current.stop.request_stop(reason)
        return True

    # --- доступ з телефона -------------------------------------------------------------

    def lan_ip(self) -> str | None:
        return None if self.options.container else self.options.lan_ip()

    def remote_status(self) -> dict[str, Any]:
        return {
            **self.remote.status(available_ip=self.lan_ip()),
            "container": self.options.container,
        }

    async def remote_enable(self) -> None:
        if self.options.container:
            raise HTTPException(
                409,
                "У контейнері Docker доступ з телефона вимкнено: адреса контейнера — не ваша "
                "домашня мережа. Запустіть програму без Docker, щоб підключити телефон.",
            )
        if self.remote.enabled:
            return
        ip = await asyncio.to_thread(self.lan_ip)
        if ip is None:
            raise HTTPException(
                409,
                "Не знайшов домашньої мережі: потрібне підключення Wi-Fi або кабелем з приватною "
                "адресою (192.168.x.x, 10.x.x.x або 172.16–31.x.x).",
            )
        if self.lan is None:
            raise HTTPException(500, "Слухач для домашньої мережі не налаштовано")
        try:
            port = await self.lan.start(ip)
        except OSError as exc:
            raise HTTPException(409, f"Не вдалося відкрити порт у мережі: {exc}") from None
        self.remote.enable(ip, port)

    async def remote_disable(self, reason: str) -> None:
        if self.lan is not None:
            await self.lan.stop()
        if self.remote.enabled:
            self.remote.disable(reason)

    async def remote_tick(self) -> None:
        """Автовимкнення: після нього слухач у мережі закривається, а не лише «забуває» пристрої."""
        reason = self.remote.tick()
        if reason is not None and self.lan is not None:
            await self.lan.stop()

    def apply_settings(self, settings: Settings) -> None:
        self.settings = settings
        self.conversation.planner = Planner(settings)
        self.permits = PermitStore(settings.permits_dir)

    def permit_list(self) -> list[dict[str, Any]]:
        today = date.today()
        return [
            permit_view(auth, auth.status(today, evidence_ok=ok))
            for auth, ok in self.permits.entries()
        ]

    def permit(self, permit_id: str) -> Authorization:
        try:
            return self.permits.get(permit_id)
        except PermitNotFound:
            raise HTTPException(404, "Дозвіл не знайдено") from None

    # --- скани ---------------------------------------------------------------------

    def start(self, plan: ScanPlan) -> ScanJob:
        # Завершені скани містять звіт, журнал і сканер. Для запізнілих
        # опитувань тримаємо два останні. Історія на диску не змінюється.
        finished = [key for key, value in self.jobs.items() if value.done]
        for key in finished[:-2]:
            del self.jobs[key]
        events = EventLog()
        stop = StopToken(
            stop_file=self.settings.stop_file, global_stop_file=self.settings.global_stop_file
        )
        job = ScanJob(
            plan=plan, events=events, stop=stop, scanner=self.scanner_factory(self.settings, events)
        )
        self.jobs[job.id] = job
        self.current = job
        self.conversation.scan_started()
        job.task = asyncio.get_running_loop().create_task(self._run(job))
        return job

    async def _run(self, job: ScanJob) -> None:
        try:
            job.report = await job.scanner.run(job.plan, job.stop)
            job.final_reply = self.conversation.scan_finished(job.report)
        except Exception as exc:  # збій усього скану (не окремої перевірки) — показуємо людям
            log.error("Скан завершився помилкою:\n%s", masked_traceback(exc))
            job.error = f"Скан завершився помилкою: {type(exc).__name__}: {mask_secrets(str(exc), max_len=300)}"
            job.final_reply = self.conversation.scan_finished(None, job.error)

    def after_reply(self, reply: Reply) -> dict[str, Any]:
        """Виконує те, що вирішив діалог: запуск або зупинку скану."""
        job_id = None
        if reply.start_scan:
            plan = self.conversation.take_confirmed_plan()
            if plan is not None and not self.scanning:
                job_id = self.start(plan).id
        if reply.stop_scan and self.current is not None:
            self.current.stop.request_stop("натиснуто «Зупинити»")
            job_id = self.current.id
        return {"reply": reply.model_dump(mode="json"), "job_id": job_id}

    # --- звіти ---------------------------------------------------------------------

    def report_dir(self, scan_id: str) -> Path:
        if not SCAN_ID_RE.fullmatch(scan_id) or ".." in scan_id:
            raise HTTPException(404, "Звіт не знайдено")
        root = self.settings.reports_dir.resolve()
        folder = (root / scan_id).resolve()
        if folder.parent != root or not (folder / "report.json").is_file():
            raise HTTPException(404, "Звіт не знайдено")
        return folder

    def load_report(self, scan_id: str) -> ScanReport:
        path = self.report_dir(scan_id) / "report.json"
        try:
            if path.stat().st_size > MAX_REPORT_BYTES:
                raise HTTPException(413, "Звіт завеликий")
            report = ScanReport.model_validate_json(path.read_text(encoding="utf-8"))
            # Старі JSON могли не позначати зупинку або частковий результат.
            # Відображаємо уточнення лише в пам'яті, оригінал лишається на диску.
            if report.stopped_early or any(c.incomplete for c in report.checks):
                report.overall.incomplete = True
            return report
        except (ValidationError, ValueError):
            raise HTTPException(422, "Файл звіту пошкоджено або створено іншою версією") from None
        except OSError:
            raise HTTPException(404, "Файл звіту недоступний") from None

    def history(
        self, limit: int = 100, *, reviews: ReviewStore | None = None
    ) -> list[dict[str, Any]]:
        root = self.settings.reports_dir
        if not root.is_dir():
            return []
        folders = sorted(
            (p for p in root.iterdir() if p.is_dir() and SCAN_ID_RE.fullmatch(p.name)), reverse=True
        )
        items: list[dict[str, Any]] = []
        for folder in reversed(folders[:limit]):  # від старіших до новіших — для порівнянь
            try:
                report = self.load_report(folder.name)
            except HTTPException:
                continue
            items.append(
                {
                    "scan_id": folder.name,
                    "targets": report.targets,
                    "started_at": report.started_at.isoformat(),
                    "_time": report.started_at.replace(tzinfo=report.started_at.tzinfo or UTC),
                    "mode": report.mode.value,
                    "intensity": report.intensity.value,
                    "grade": report.overall.grade,
                    "score": report.overall.score,
                    "summary": report.summary,
                    "kinds": report.kinds,
                    "incomplete": report.overall.incomplete,
                    "_observations": Observations.from_report(report),
                }
            )
            if reviews is not None:
                try:
                    items[-1]["work"] = reviews.counts(report)
                except HTTPException:
                    items[-1]["review_unavailable"] = True
        last_by_target: dict[tuple[str, ...], dict[str, Any]] = {}
        # ISO-рядки з різними часовими поясами можуть давати зворотний порядок.
        items.sort(key=lambda item: item["_time"])
        for item in items:
            key = tuple(sorted(item["targets"]))
            prev = last_by_target.get(key)
            if prev is not None:
                item.update(item["_observations"].compare(prev["_observations"]))
                item["previous_started_at"] = prev["started_at"]
                if item["comparable"]:
                    item["previous_score"] = prev["score"]
            last_by_target[key] = item
        for item in items:
            del item["_observations"]
            del item["_time"]
        return list(reversed(items))

    def issue_ticket(self, scan_id: str) -> str:
        now = time.monotonic()
        self.tickets = {t: v for t, v in self.tickets.items() if v[1] > now}
        ticket = secrets.token_urlsafe(24)
        self.tickets[ticket] = (scan_id, now + TICKET_TTL_S)
        return ticket

    def redeem_ticket(self, ticket: str, scan_id: str) -> bool:
        entry = self.tickets.pop(ticket, None)  # квиток одноразовий
        return entry is not None and entry[0] == scan_id and entry[1] > time.monotonic()


def report_payload(report: ScanReport) -> dict[str, Any]:
    """Звіт для екрана «Результат»: знахідки вже впорядковані й пронумеровані як у HTML."""
    explainer = TemplateExplainer()
    findings = report.all_findings()
    problems = [f for f in findings if f.severity is not Severity.INFO]
    data = report.model_dump(mode="json", exclude={"checks"})
    data["findings"] = [f.model_dump(mode="json") for f in findings]
    data["priorities"] = [f.fingerprint for f in explainer.prioritize(problems)[:5]]
    data["executive_summary"] = explainer.executive_summary(report)
    data["good"] = good_items(report)
    data["not_checked"] = not_checked_items(report)
    data["checks"] = [
        {
            "id": c.check_id,
            "name": c.name,
            "category": c.category.value,
            "status": c.status.value,
            "coverage": c.coverage.value if c.coverage else None,
            "findings": len(c.findings),
            "duration_ms": c.duration_ms,
        }
        for c in report.checks
    ]
    data["platform_labels"] = PLATFORM_LABELS
    data["category_labels"] = {c.value: c.label for c in Category}
    return data


def _host_allowed(host_header: str | None) -> bool:
    if not host_header:
        return False
    host = host_header.strip().lower()
    if host.startswith("["):
        name = host.split("]")[0] + "]"
    else:
        name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    return name in ALLOWED_HOSTS


def _origin_allowed(origin: str | None) -> bool:
    if origin is None:
        return True  # не браузерний запит або той самий origin без заголовка
    match = re.fullmatch(r"https?://([^/]+)", origin.strip().lower())
    return match is not None and _host_allowed(match.group(1))


def via_lan(request: Request) -> bool:
    """Запит прийшов через слухач у домашній мережі (з телефона)."""
    return bool(request.scope.get(LAN_SCOPE_KEY))


def _deny(status: int, detail: str) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=status)


def _local_problem(state: UiState, request: Request) -> Response | None:
    """Перевірки для 127.0.0.1: Host, Origin і токен сесії для /api/."""
    if not _host_allowed(request.headers.get("host")):
        return _deny(400, "Недозволений Host")
    if request.method not in ("GET", "HEAD") and not _origin_allowed(request.headers.get("origin")):
        return _deny(403, "Недозволене джерело запиту")
    if request.url.path.startswith("/api/"):
        supplied = request.headers.get(TOKEN_HEADER, "")
        if not secrets.compare_digest(supplied.encode(), state.token.encode()):
            return _deny(401, "Потрібен токен сесії — відкрийте посилання з терміналу")
    return None


def _lan_problem(state: UiState, request: Request) -> Response | None:
    """Перевірки для запитів з домашньої мережі — суворіші, ніж для самого комп'ютера."""
    remote = state.remote
    if not remote.enabled:
        return _deny(403, "Доступ з телефона вимкнено на комп'ютері")
    client = request.client.host if request.client else None
    if not is_lan_address(client):
        return _deny(403, "Підключатися можна лише з домашньої мережі")
    own = f"{remote.lan_ip}:{remote.port}"
    if (request.headers.get("host") or "").strip().lower() != own:
        return _deny(400, "Недозволений Host")  # той самий захист від DNS rebinding
    origin = request.headers.get("origin")
    unsafe = request.method not in ("GET", "HEAD")
    if unsafe and origin is not None and origin.strip().lower() != f"http://{own}":
        return _deny(403, "Недозволене джерело запиту")
    path = request.url.path
    if path not in LAN_PAGES and not path.startswith(LAN_PREFIXES):
        return _deny(404, "Не знайдено")
    pc_only = path.startswith(PC_ONLY_PREFIXES) or PC_ONLY_PATTERN.fullmatch(path) is not None
    if pc_only or (path == "/api/settings" and request.method != "GET"):
        return _deny(403, "Це можна зробити лише на самому комп'ютері")
    if path.startswith("/api/"):
        device = remote.device_for(request.headers.get(TOKEN_HEADER, ""), client)
        if device is None:
            return _deny(401, "Цей пристрій не підключено або строк минув — відкрийте /pair")
        request.scope["varta.device"] = device.name
    return None


async def _remote_ticker(state: UiState) -> None:
    while True:
        await asyncio.sleep(REMOTE_TICK_S)
        await state.remote_tick()


# --- застосунок --------------------------------------------------------------------


def create_app(
    settings: Settings,
    *,
    token: str | None = None,
    scanner_factory: ScannerFactory | None = None,
    options: UiOptions | None = None,
) -> FastAPI:
    state = UiState(settings, token or secrets.token_urlsafe(32), scanner_factory, options)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        state.loop = asyncio.get_running_loop()
        ticker = asyncio.create_task(_remote_ticker(state))
        try:
            yield
        finally:
            ticker.cancel()
            await state.remote_disable("інтерфейс закрито")
            if state.stop_all("інтерфейс закрито") and state.current and state.current.task:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(state.current.task, timeout=10)

    app = FastAPI(title="varta", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.ui = state
    if state.lan is None:
        state.lan = LanListener(app)

    @app.middleware("http")
    async def guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        lan = via_lan(request)
        problem = _lan_problem(state, request) if lan else _local_problem(state, request)
        response = problem or await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        response.headers.setdefault("Content-Security-Policy", UI_CSP)
        if request.url.path.startswith(("/api/", "/report/", "/pair/", "/__desktop/")):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html; charset=utf-8")

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    app.include_router(personal_routes(settings.key_dir))
    reviews = ReviewStore(settings.key_dir)
    app.include_router(reviews.router(state.load_report))

    # --- API: розмова ---------------------------------------------------------------

    @app.get("/api/state")
    async def get_state(request: Request) -> dict[str, Any]:
        conv = state.conversation
        lan = via_lan(request)
        return {
            "version": __version__,
            "appearance": None
            if lan
            else await asyncio.to_thread(read_appearance, settings.key_dir),
            "scanning": state.scanning,
            "job": state.current.status(since=10**9) if state.current else None,
            "history": [t.model_dump(mode="json") for t in conv.history[-100:]],
            "last_scan_id": conv.last_report.scan_id if conv.last_report else None,
            "settings": _settings_view(state.settings),
            "via_lan": lan,  # інтерфейс на телефоні ховає те, що доступне лише на комп'ютері
            "device": request.scope.get("varta.device"),
            "can_quit": state.options.on_quit is not None and not lan,
            "heartbeat": state.options.on_heartbeat is not None and not lan,
            "remote": state.remote.brief(),
        }

    @app.post("/api/chat")
    async def chat(body: ChatIn, request: Request) -> dict[str, Any]:
        reply = state.conversation.handle(body.text, from_phone=via_lan(request))
        return state.after_reply(reply)

    @app.post("/api/action")
    async def action(body: ActionIn, request: Request) -> dict[str, Any]:
        if body.language is not None:
            state.conversation.lang = body.language
        reply = state.conversation.handle_action(body.id, body.label, from_phone=via_lan(request))
        return state.after_reply(reply)

    # --- API: хід перевірки ---------------------------------------------------------

    @app.get("/api/jobs/{job_id}")
    async def job_status(job_id: str, since: int = 0) -> dict[str, Any]:
        job = state.jobs.get(job_id)
        if job is None:
            raise HTTPException(404, "Скан не знайдено")
        return job.status(since=since)

    @app.post("/api/stop")
    async def stop(request: Request) -> dict[str, Any]:
        reason = "натиснуто «Зупинити» на телефоні" if via_lan(request) else "натиснуто «Зупинити»"
        if state.current is None or not state.stop_all(reason):
            return {"stopped": False}
        return {"stopped": True, "job_id": state.current.id}

    # --- API: звіти та історія ------------------------------------------------------

    @app.get("/api/reports")
    async def reports() -> list[dict[str, Any]]:
        return await asyncio.to_thread(state.history)

    @app.get("/api/personal/recent")
    async def recent_reports() -> list[dict[str, Any]]:
        return await asyncio.to_thread(state.history, 8, reviews=reviews)

    @app.get("/api/personal/compare/{base}/{current}")
    def compare_reports(base: str, current: str) -> dict[str, Any]:
        previous = state.load_report(base)
        latest = state.load_report(current)
        before = previous.started_at.replace(tzinfo=previous.started_at.tzinfo or UTC)
        after = latest.started_at.replace(tzinfo=latest.started_at.tzinfo or UTC)
        if (
            before >= after
            or sorted(previous.targets) != sorted(latest.targets)
            or sorted(previous.kinds) != sorted(latest.kinds)
            or not previous.targets
        ):
            raise HTTPException(422, "Виберіть пізніший звіт для тих самих цілей.")
        changes = Observations.from_report(latest).compare(Observations.from_report(previous))
        return {
            **changes,
            "before": previous.overall.score if changes["comparable"] else None,
            "after": latest.overall.score if changes["comparable"] else None,
        }

    @app.get("/api/personal/sarif/{scan_id}")
    def export_sarif(scan_id: str, paths: bool = False) -> JSONResponse:
        stored = state.load_report(scan_id)
        return JSONResponse(
            sarif(stored, include_paths=paths),
            media_type="application/sarif+json",
            headers={
                "Content-Disposition": 'attachment; filename="varta.sarif"',
                "Cache-Control": "no-store",
            },
        )

    @app.get("/api/reports/{scan_id}")
    async def report(scan_id: str, request: Request) -> dict[str, Any]:
        stored = await asyncio.to_thread(state.load_report, scan_id)
        data = report_payload(stored)
        if via_lan(request):
            # Телефону для відображення не потрібні службові дані ПК.
            for key in ("report_dir", "authorizations", "config", "tool", "scope", "artifacts"):
                data.pop(key, None)
            for finding in data["findings"]:
                for evidence in finding["evidence"]:
                    evidence.pop("data", None)
        else:
            try:
                data["review"] = (await asyncio.to_thread(reviews.load, stored)).model_dump(
                    mode="json"
                )
            except HTTPException:
                data["review_unavailable"] = True
        return data

    @app.get("/api/reports/{scan_id}/sbom")
    async def report_sbom(scan_id: str) -> Response:
        """SBOM (CycloneDX JSON) перевірки папки — для Dependency-Track, Grype, Trivy."""
        folder = state.report_dir(scan_id)
        name = state.load_report(scan_id).artifacts.get("sbom")
        path = folder / name if name else None
        # Лише файл із самого звіту і лише з теки цього звіту — без шляхів ззовні.
        if path is None or path.parent != folder or not path.is_file():
            raise HTTPException(404, "У цьому звіті немає SBOM")
        return Response(
            path.read_bytes(),
            media_type="application/vnd.cyclonedx+json",
            headers={"Content-Disposition": f'attachment; filename="sbom-{scan_id}.cdx.json"'},
        )

    @app.get("/api/reports/{scan_id}/json")
    async def report_json(scan_id: str) -> Response:
        path = state.report_dir(scan_id) / "report.json"
        return Response(
            path.read_bytes(),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="varta-{scan_id}.json"'},
        )

    @app.post("/api/reports/{scan_id}/ticket")
    async def ticket(scan_id: str) -> dict[str, str]:
        state.report_dir(scan_id)  # 404, якщо такого звіту немає
        return {"url": f"/report/{scan_id}?ticket={state.issue_ticket(scan_id)}"}

    @app.post("/api/reports/{scan_id}/retest")
    async def retest(scan_id: str, request: Request) -> dict[str, Any]:
        old = state.load_report(scan_id)
        try:
            proposal = retest_request(old)
        except (TypeError, ValueError):
            raise HTTPException(422, "Параметри повтору невідомі. Створіть новий план.") from None
        if via_lan(request) and (old.is_code or proposal.kind is TargetKind.CODE):
            raise HTTPException(403, "Папку проєкту можна перевірити лише на самому комп'ютері")
        return state.after_reply(state.conversation.propose(proposal))

    @app.get("/report/{scan_id}", include_in_schema=False)
    async def open_report(scan_id: str, ticket: str = "") -> HTMLResponse:
        # Звіт відкривається в новій вкладці, тож токена в заголовку немає — замість нього
        # одноразовий квиток на 60 с, виданий через API з токеном.
        if not state.redeem_ticket(ticket, scan_id):
            return HTMLResponse(
                "<h1>Посилання застаріло</h1><p>Відкрийте звіт з інтерфейсу ще раз.</p>",
                status_code=403,
            )
        report = state.load_report(scan_id)
        html_path = state.report_dir(scan_id) / "report.html"
        html = html_path.read_text(encoding="utf-8") if html_path.is_file() else render_html(report)
        return HTMLResponse(html, headers={"Content-Security-Policy": report_csp()})

    # --- API: дозволи (майстер «Додати дозвіл», розділ 2 ТЗ) -----------------------

    @app.get("/api/permits")
    async def permits() -> list[dict[str, Any]]:
        return await asyncio.to_thread(state.permit_list)

    @app.post("/api/permits/letter")
    async def permit_letter(body: LetterIn) -> dict[str, str]:
        """Крок 1: лист-запит. Нічого не зберігає й нікуди не надсилає."""
        try:
            req = LetterRequest(
                requester_name=body.requester_name,
                requester_contact=body.requester_contact,
                organization=body.organization,
                targets=body.targets,
                valid_to=date.today() + timedelta(days=body.days),
                max_intensity=body.max_intensity,
                emergency_contact=body.emergency_contact,
            )
        except ValidationError as exc:
            raise HTTPException(422, _human_errors(exc)) from None
        subject, text = render_letter(req)
        return {
            "subject": subject,
            "body": text,
            "request_code": req.request_code,
        }

    @app.post("/api/permits/preview")
    async def permit_preview(body: PreviewIn) -> dict[str, Any]:
        """Крок 2: аналіз доказу без збереження — підказки, а не гарантія."""
        data, name = body.evidence.payload()
        try:
            hosts = PermitDraft.model_validate(
                {
                    "requested_by": "-",
                    "grantor": {"name": "-"},
                    "targets": body.targets,
                    "emergency_contact": "---",
                    "user_attested": True,
                }
            ).targets
            parsed, assessment = await asyncio.to_thread(state.permits.preview, data, name, hosts)
        except ValidationError as exc:
            raise HTTPException(422, _human_errors(exc)) from None
        except (EvidenceRejected, ValueError) as exc:
            raise HTTPException(422, str(exc)) from None
        return {
            **assessment.model_dump(),
            "strength_label": assessment.strength_label,
            "kind": parsed.kind,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "targets": hosts,
        }

    @app.post("/api/permits")
    async def permit_add(body: PermitIn) -> dict[str, Any]:
        """Крок 3: записати дозвіл з копією доказу і його SHA-256."""
        data, name = body.evidence.payload()
        try:
            draft = PermitDraft(
                requested_by=body.requested_by,
                grantor=Grantor(
                    name=body.grantor_name, role=body.grantor_role, email=body.grantor_email
                ),
                organization=body.organization,
                targets=body.targets,
                valid_from=body.valid_from,
                valid_to=body.valid_to,
                max_intensity=body.max_intensity,
                exclusions=body.exclusions,
                emergency_contact=body.emergency_contact,
                user_attested=body.user_attested,
            )
            auth = await asyncio.to_thread(state.permits.add, draft, data, name)
        except ValidationError as exc:
            raise HTTPException(422, _human_errors(exc)) from None
        except (EvidenceRejected, ValueError) as exc:
            raise HTTPException(422, str(exc)) from None
        return permit_view(auth, state.permits.status(auth))

    @app.get("/api/permits/{permit_id}")
    async def permit_detail(permit_id: str) -> dict[str, Any]:
        auth = state.permit(permit_id)
        return permit_view(auth, state.permits.status(auth))

    @app.post("/api/permits/{permit_id}/revoke")
    async def permit_revoke(permit_id: str, body: RevokeIn) -> dict[str, Any]:
        """Відкликання діє миттєво — і на вже запущений скан (політика перечитує файл)."""
        state.permit(permit_id)
        auth = await asyncio.to_thread(state.permits.revoke, permit_id, body.reason)
        return permit_view(auth, state.permits.status(auth))

    # --- API: налаштування ----------------------------------------------------------

    @app.get("/api/settings")
    async def get_settings() -> dict[str, Any]:
        return _settings_view(state.settings)

    @app.post("/api/settings")
    async def set_settings(body: SettingsIn) -> dict[str, Any]:
        state.apply_settings(Settings(**{**state.settings.model_dump(), "rate": body.rate}))
        return _settings_view(state.settings)

    # --- API: згоди на онлайн-бази пакетів (лише з комп'ютера — див. PC_ONLY_PREFIXES) ------

    @app.get("/api/consents")
    async def consents() -> dict[str, Any]:
        from varta.code.consent import ConsentStore, consent_text

        status = ConsentStore(state.settings.data_dir).status()
        return {sid: {**entry, "text": consent_text(sid)} for sid, entry in status.items()}

    @app.post("/api/consents/{service_id}")
    async def set_consent(service_id: str, body: ConsentIn) -> dict[str, Any]:
        from varta.code.consent import SERVICES, ConsentStore, consent_text

        if service_id not in SERVICES:
            raise HTTPException(404, "Невідомий сервіс")
        store = ConsentStore(state.settings.data_dir)
        if body.granted:
            store.grant(service_id, via="ui")
        else:
            store.revoke(service_id)
        status = store.status()
        return {sid: {**entry, "text": consent_text(sid)} for sid, entry in status.items()}

    # --- API: доступ з телефона (керується ЛИШЕ з комп'ютера — див. PC_ONLY_PREFIXES) ----

    @app.get("/api/remote")
    async def remote_status() -> dict[str, Any]:
        return await asyncio.to_thread(state.remote_status)

    @app.post("/api/remote/enable")
    async def remote_enable() -> dict[str, Any]:
        await state.remote_enable()
        return await asyncio.to_thread(state.remote_status)

    @app.post("/api/remote/disable")
    async def remote_disable() -> dict[str, Any]:
        await state.remote_disable("вимкнено на комп'ютері")
        return await asyncio.to_thread(state.remote_status)

    @app.post("/api/remote/code")
    async def remote_code() -> dict[str, Any]:
        if not state.remote.enabled:
            raise HTTPException(409, "Спершу увімкніть доступ з телефона")
        state.remote.new_code()
        return await asyncio.to_thread(state.remote_status)

    @app.post("/api/remote/{verb}")
    async def remote_item(verb: str, body: RemoteItemIn) -> dict[str, Any]:
        try:
            if verb == "approve":
                state.remote.approve(body.id)
            elif verb == "deny":
                state.remote.deny(body.id)
            elif verb == "revoke":
                state.remote.revoke(body.id)
            else:
                raise HTTPException(404, "Невідома дія")
        except PairError as exc:
            raise HTTPException(409, str(exc)) from None
        return await asyncio.to_thread(state.remote_status)

    # --- спарювання телефона (без токена: його телефон тут і отримує) --------------------

    @app.get("/pair", include_in_schema=False)
    async def pair_page() -> FileResponse:
        return FileResponse(STATIC_DIR / "pair.html", media_type="text/html; charset=utf-8")

    @app.post("/pair/request", include_in_schema=False)
    async def pair_request(body: PairIn, request: Request) -> dict[str, str]:
        if not via_lan(request) or request.client is None:
            raise HTTPException(403, "Спарювання — лише з телефона в домашній мережі")
        try:
            request_id, secret, check = state.remote.request_pairing(
                body.code, body.name, request.client.host, request.headers.get("user-agent", "")
            )
        except PairError as exc:
            raise HTTPException(403, str(exc)) from None
        return {"id": request_id, "secret": secret, "check": check}

    @app.post("/pair/status", include_in_schema=False)
    async def pair_status(body: PairPollIn, request: Request) -> dict[str, Any]:
        if not via_lan(request):
            raise HTTPException(403, "Спарювання — лише з телефона в домашній мережі")
        return state.remote.poll(body.id, body.secret)

    # --- застосунок для робочого столу ----------------------------------------------------

    @app.post("/__desktop/wake", include_in_schema=False)
    async def desktop_wake(request: Request) -> dict[str, Any]:
        """Друге подвійне клацання по .exe: перше вікно відкриває браузер, друге завершується.

        Ключ (nonce) — не токен сесії: він дозволяє лише попросити відкрити вкладку.
        """
        nonce, supplied = state.options.wake_nonce, request.headers.get(WAKE_HEADER, "")
        if (
            via_lan(request)
            or not nonce
            or not secrets.compare_digest(supplied.encode(), nonce.encode())
        ):
            raise HTTPException(404, "Не знайдено")
        extra: object = None
        if state.options.on_wake is not None:
            # ?new=1 — другий запуск не зміг вивести наявне вікно вперед: відкрити нове.
            extra = state.options.on_wake(request.query_params.get("new") == "1")
        info = (
            {k: v for k, v in extra.items() if k == "window_pid"} if isinstance(extra, dict) else {}
        )
        return {"ok": True, **info}

    @app.post("/api/heartbeat")
    async def heartbeat() -> dict[str, bool]:
        """Вікно програми ще відкрите. Без серцебиття застосунок вважає вікно закритим."""
        if state.options.on_heartbeat is None:
            raise HTTPException(404, "Не знайдено")
        state.options.on_heartbeat()
        return {"ok": True}

    @app.post("/api/quit")
    async def quit_app() -> dict[str, bool]:
        on_quit = state.options.on_quit
        if on_quit is None:
            raise HTTPException(404, "Закрити можна лише застосунок для робочого столу")
        state.stop_all("програму закрито")
        asyncio.get_running_loop().call_later(0.3, on_quit)  # спершу віддаємо відповідь
        return {"ok": True}

    return app


def _settings_view(settings: Settings) -> dict[str, Any]:
    return {
        "reports_dir": str(settings.reports_dir.resolve()),
        "rate": settings.rate,
        "max_rate": MAX_RATE_PER_HOST,
        "concurrency": settings.concurrency,
        "max_concurrency": MAX_CONCURRENCY_PER_HOST,
        "connect_timeout": settings.connect_timeout,
        "read_timeout": settings.read_timeout,
        "check_timeout": settings.check_timeout,
        "user_agent": settings.user_agent,
    }


def in_container() -> bool:
    """Чи працюємо в контейнері (Docker створює /.dockerenv, Podman — /run/.containerenv)."""
    return Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()


class UiServer:
    """Головний сервер інтерфейсу — спільний для `audit ui`, застосунку й Docker-образу.

    Слухає 127.0.0.1. Виняток — контейнер: там 127.0.0.1 — це сам контейнер, і браузер на
    комп'ютері до нього не дістанеться, тож слухаємо 0.0.0.0 УСЕРЕДИНІ контейнера, а назовні
    порт публікується лише на 127.0.0.1 комп'ютера (`docker run -p 127.0.0.1:8765:8765`).
    """

    def __init__(
        self,
        settings: Settings,
        *,
        port: int = 0,
        options: UiOptions | None = None,
        quiet_logs: bool = False,
    ) -> None:
        self.options = options or UiOptions()
        if self.options.container and not in_container():
            raise RuntimeError("Режим контейнера працює лише всередині Docker/Podman")
        self.token = secrets.token_urlsafe(32)
        self.app = create_app(settings, token=self.token, options=self.options)
        host = "0.0.0.0" if self.options.container else "127.0.0.1"  # noqa: S104 — див. докстрінг
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind((host, port))
        self.port = int(self.sock.getsockname()[1])
        logs: dict[str, Any] = {"log_config": None} if quiet_logs else {}
        config = uvicorn.Config(self.app, log_level="warning", **logs, **UVICORN_SAFE)
        self.server = uvicorn.Server(config)

    @property
    def state(self) -> UiState:
        state: UiState = self.app.state.ui
        return state

    @property
    def url(self) -> str:
        """Адреса з токеном у фрагменті (#…) — фрагмент не потрапляє ні в логи, ні в мережу."""
        return f"http://127.0.0.1:{self.port}/#token={self.token}"

    @property
    def started(self) -> bool:
        return bool(self.server.started)

    def run(self) -> None:
        """Блокує потік, доки сервер не зупиниться (Ctrl+C або `request_exit`)."""
        self.server.run(sockets=[self.sock])

    def request_exit(self) -> None:
        """Можна кликати з будь-якого потоку: uvicorn перевіряє прапорець у своєму циклі."""
        self.server.should_exit = True

    def stop_all_scans(self, reason: str) -> None:
        """З іншого потоку (іконка в треї): дію виконує цикл подій сервера."""
        loop = self.state.loop
        if loop is not None and not loop.is_closed():
            loop.call_soon_threadsafe(self.state.stop_all, reason)


def serve(
    settings: Settings, *, port: int = 0, open_browser: bool = True, container: bool = False
) -> None:
    """Запускає інтерфейс і відкриває браузер з токеном у фрагменті URL."""
    server = UiServer(settings, port=port, options=UiOptions(container=container))
    print(f"varta {__version__}: інтерфейс працює на {server.url}", flush=True)
    if container:
        print(
            "У контейнері: відкрийте на комп'ютері http://127.0.0.1:<порт з docker run -p>/"
            f"#token={server.token}",
            flush=True,
        )
    print("Посилання містить токен сесії — не діліться ним. Зупинити: Ctrl+C.", flush=True)
    if open_browser and not container:
        threading.Timer(0.7, webbrowser.open, args=(server.url,)).start()
    server.run()


__all__ = ["LanGate", "UiOptions", "UiServer", "create_app", "report_payload", "serve"]
