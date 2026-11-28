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
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import re
import secrets
import socket
import threading
import time
import webbrowser
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError

from sec_auditor import __version__
from sec_auditor.config import MAX_CONCURRENCY_PER_HOST, MAX_RATE_PER_HOST, Settings
from sec_auditor.core.guard import StopToken
from sec_auditor.engine.events import EventLog
from sec_auditor.engine.planner import Planner, ScanPlan, ScanRequest
from sec_auditor.engine.runner import Scanner
from sec_auditor.knowledge.explainer import PLATFORM_LABELS, TemplateExplainer
from sec_auditor.models import Category, Intensity, ScanReport, Severity
from sec_auditor.nlp.dialog import Conversation, Reply
from sec_auditor.permits.evidence import MAX_EVIDENCE_BYTES, EvidenceRejected
from sec_auditor.permits.letter import LetterRequest, render_letter
from sec_auditor.permits.model import (
    DEFAULT_DAYS,
    MAX_DAYS,
    MAX_TARGETS,
    Authorization,
    Grantor,
    PermitDraft,
    PermitStatus,
)
from sec_auditor.permits.store import PermitNotFound, PermitStore
from sec_auditor.report.html import render_html, report_csp
from sec_auditor.report.view import good_items, not_checked_items
from sec_auditor.targets import TargetKind

STATIC_DIR = Path(__file__).parent / "static"
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
TOKEN_HEADER = "x-session-token"  # noqa: S105 — це назва заголовка, а не секрет
TICKET_TTL_S = 60
MAX_REPORT_BYTES = 20 * 1024 * 1024
SCAN_ID_RE = re.compile(r"^\d{8}-\d{6}-[A-Za-z0-9._-]{1,60}$")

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
    id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z_]+(:[a-z0-9_]+)?$")
    label: str | None = Field(default=None, max_length=100)


class SettingsIn(BaseModel):
    rate: float = Field(gt=0, le=MAX_RATE_PER_HOST)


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


def _human_errors(exc: ValidationError) -> str:
    return "; ".join(str(e.get("msg", "")).removeprefix("Value error, ") for e in exc.errors())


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
            "error": self.error,
            "final_reply": self.final_reply.model_dump(mode="json") if self.final_reply else None,
        }


class UiState:
    def __init__(
        self, settings: Settings, token: str, scanner_factory: ScannerFactory | None
    ) -> None:
        self.settings = settings
        self.token = token
        self.scanner_factory = scanner_factory or (lambda s, events: Scanner(s, events=events))
        self.conversation = Conversation(Planner(settings))
        self.permits = PermitStore(settings.permits_dir)
        self.jobs: dict[str, ScanJob] = {}
        self.current: ScanJob | None = None
        self.tickets: dict[str, tuple[str, float]] = {}
        self.conversation.greet()

    @property
    def scanning(self) -> bool:
        return self.current is not None and not self.current.done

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
        events = EventLog()
        stop = StopToken(stop_file=self.settings.stop_file)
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
            job.error = f"Скан завершився помилкою: {type(exc).__name__}: {exc}"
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
        if path.stat().st_size > MAX_REPORT_BYTES:
            raise HTTPException(413, "Звіт завеликий")
        try:
            return ScanReport.model_validate_json(path.read_text(encoding="utf-8"))
        except (ValidationError, ValueError):
            raise HTTPException(422, "Файл звіту пошкоджено або створено іншою версією") from None

    def history(self, limit: int = 100) -> list[dict[str, Any]]:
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
            fingerprints = {
                f.fingerprint for f in report.all_findings() if f.severity is not Severity.INFO
            }
            items.append(
                {
                    "scan_id": report.scan_id,
                    "targets": report.targets,
                    "started_at": report.started_at.isoformat(),
                    "mode": report.mode.value,
                    "intensity": report.intensity.value,
                    "grade": report.overall.grade,
                    "score": report.overall.score,
                    "summary": report.summary,
                    "incomplete": report.overall.incomplete,
                    "_fp": fingerprints,
                }
            )
        last_by_target: dict[tuple[str, ...], dict[str, Any]] = {}
        for item in items:
            key = tuple(item["targets"])
            prev = last_by_target.get(key)
            if prev is not None:
                item["new"] = len(item["_fp"] - prev["_fp"])
                item["fixed"] = len(prev["_fp"] - item["_fp"])
                item["previous_score"] = prev["score"]
            last_by_target[key] = item
        for item in items:
            del item["_fp"]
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


# --- застосунок --------------------------------------------------------------------


def create_app(
    settings: Settings,
    *,
    token: str | None = None,
    scanner_factory: ScannerFactory | None = None,
) -> FastAPI:
    state = UiState(settings, token or secrets.token_urlsafe(32), scanner_factory)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        yield
        if state.current is not None and not state.current.done:
            state.current.stop.request_stop("інтерфейс закрито")
            if state.current.task is not None:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(state.current.task, timeout=10)

    app = FastAPI(
        title="sec-auditor", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan
    )
    app.state.ui = state

    @app.middleware("http")
    async def guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if not _host_allowed(request.headers.get("host")):
            return JSONResponse({"detail": "Недозволений Host"}, status_code=400)
        if request.method not in ("GET", "HEAD") and not _origin_allowed(
            request.headers.get("origin")
        ):
            return JSONResponse({"detail": "Недозволене джерело запиту"}, status_code=403)
        if request.url.path.startswith("/api/"):
            supplied = request.headers.get(TOKEN_HEADER, "")
            if not secrets.compare_digest(supplied.encode(), state.token.encode()):
                return JSONResponse(
                    {"detail": "Потрібен токен сесії — відкрийте посилання з терміналу"},
                    status_code=401,
                )
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        response.headers.setdefault("Content-Security-Policy", UI_CSP)
        if request.url.path.startswith(("/api/", "/report/")):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html; charset=utf-8")

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    # --- API: розмова ---------------------------------------------------------------

    @app.get("/api/state")
    async def get_state() -> dict[str, Any]:
        conv = state.conversation
        return {
            "version": __version__,
            "scanning": state.scanning,
            "job": state.current.status(since=10**9) if state.current else None,
            "history": [t.model_dump(mode="json") for t in conv.history[-100:]],
            "last_scan_id": conv.last_report.scan_id if conv.last_report else None,
            "settings": _settings_view(state.settings),
        }

    @app.post("/api/chat")
    async def chat(body: ChatIn) -> dict[str, Any]:
        return state.after_reply(state.conversation.handle(body.text))

    @app.post("/api/action")
    async def action(body: ActionIn) -> dict[str, Any]:
        return state.after_reply(state.conversation.handle_action(body.id, body.label))

    # --- API: хід перевірки ---------------------------------------------------------

    @app.get("/api/jobs/{job_id}")
    async def job_status(job_id: str, since: int = 0) -> dict[str, Any]:
        job = state.jobs.get(job_id)
        if job is None:
            raise HTTPException(404, "Скан не знайдено")
        return job.status(since=since)

    @app.post("/api/stop")
    async def stop() -> dict[str, Any]:
        if state.current is None or state.current.done:
            return {"stopped": False}
        state.current.stop.request_stop("натиснуто «Зупинити»")
        return {"stopped": True, "job_id": state.current.id}

    # --- API: звіти та історія ------------------------------------------------------

    @app.get("/api/reports")
    async def reports() -> list[dict[str, Any]]:
        return await asyncio.to_thread(state.history)

    @app.get("/api/reports/{scan_id}")
    async def report(scan_id: str) -> dict[str, Any]:
        return report_payload(state.load_report(scan_id))

    @app.get("/api/reports/{scan_id}/json")
    async def report_json(scan_id: str) -> Response:
        path = state.report_dir(scan_id) / "report.json"
        return Response(
            path.read_bytes(),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="sec-auditor-{scan_id}.json"'},
        )

    @app.post("/api/reports/{scan_id}/ticket")
    async def ticket(scan_id: str) -> dict[str, str]:
        state.report_dir(scan_id)  # 404, якщо такого звіту немає
        return {"url": f"/report/{scan_id}?ticket={state.issue_ticket(scan_id)}"}

    @app.post("/api/reports/{scan_id}/retest")
    async def retest(scan_id: str) -> dict[str, Any]:
        old = state.load_report(scan_id)
        kind = TargetKind.MAIL_DOMAIN if set(old.by_category) == {"mail"} else TargetKind.WEB
        reply = state.conversation.propose(
            ScanRequest(targets=old.targets, kind=kind, intensity=old.intensity)
        )
        return state.after_reply(reply)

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


def serve(settings: Settings, *, port: int = 0, open_browser: bool = True) -> None:
    """Запускає інтерфейс на 127.0.0.1 і відкриває браузер з токеном у фрагменті URL."""
    import uvicorn

    token = secrets.token_urlsafe(32)
    app = create_app(settings, token=token)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", port))  # лише локальний інтерфейс — з мережі недоступно
    actual_port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{actual_port}/#token={token}"
    print(f"sec-auditor {__version__}: інтерфейс працює на {url}", flush=True)
    print("Посилання містить токен сесії — не діліться ним. Зупинити: Ctrl+C.", flush=True)
    if open_browser:
        threading.Timer(0.7, webbrowser.open, args=(url,)).start()
    config = uvicorn.Config(app, log_level="warning", access_log=False)
    uvicorn.Server(config).run(sockets=[sock])


__all__ = ["create_app", "report_payload", "serve"]
