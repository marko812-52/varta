"""Запуск скану: створює мережевий шар з усіма запобіжниками, виконує перевірки й збирає звіт.

Ключова властивість: помилка однієї перевірки не зупиняє скан — вона отримує статус error,
а решта працює далі. Зупинка (кнопка, Ctrl+C, stop-файл, бюджет, circuit breaker)
акуратно завершує всі перевірки на їхньому наступному запиті.
"""

from __future__ import annotations

import asyncio
import logging
import platform
import re
import time
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx

from sec_auditor import __version__
from sec_auditor.checks.base import Check
from sec_auditor.config import Settings
from sec_auditor.core.auditlog import AuditLog
from sec_auditor.core.errors import (
    CheckFailed,
    CheckSkipped,
    GuardError,
    PermissionRequired,
    RequestRefused,
    ScanHalted,
    StopRequested,
)
from sec_auditor.core.guard import CircuitBreaker, HostRateLimiter, RequestBudget, StopToken
from sec_auditor.core.permissions import PermissionBasis, PermissionPolicy
from sec_auditor.engine.context import CheckContext, ScanContext
from sec_auditor.engine.events import EventLog
from sec_auditor.engine.planner import ScanPlan, TargetPlan
from sec_auditor.knowledge.catalog import Catalog, builtin_catalog
from sec_auditor.models import (
    Category,
    CheckResult,
    CheckStatus,
    Finding,
    Mode,
    ScanReport,
    Severity,
    ToolInfo,
)
from sec_auditor.net.axfr import AxfrClient, GuardedAxfr, blocking_axfr
from sec_auditor.net.base import NetworkGuard
from sec_auditor.net.dns import (
    DirectQuerier,
    DnsReferences,
    GuardedDns,
    Resolver,
    SystemDirectQuerier,
    SystemResolver,
)
from sec_auditor.net.http import GuardedHttpClient
from sec_auditor.net.smtp import GuardedSmtp, SmtpProber, blocking_smtp_probe
from sec_auditor.net.tls import GuardedTls, Handshaker, blocking_handshake
from sec_auditor.scoring.grade import compute_grade

log = logging.getLogger(__name__)


@dataclass
class ScanProgress:
    checks_total: int = 0
    checks_done: int = 0
    requests_used: int = 0
    request_budget: int = 0
    current: str = ""


def _slug(text: str) -> str:
    return re.sub(r"[^a-zA-Z0-9.-]+", "_", text)[:60]


class Scanner:
    def __init__(
        self,
        settings: Settings,
        *,
        catalog: Catalog | None = None,
        events: EventLog | None = None,
        permissions: PermissionPolicy | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: Resolver | None = None,
        confirm_resolver: Resolver | None = None,
        handshaker: Handshaker = blocking_handshake,
        direct_dns: DirectQuerier | None = None,
        smtp_prober: SmtpProber | None = None,
        axfr_client: AxfrClient | None = None,
        write_files: bool = True,
    ) -> None:
        self.settings = settings
        self.catalog = catalog or builtin_catalog()
        self.events = events or EventLog()
        # Явна політика (тести) або — типово — та, з якою будувався план (plan.policy).
        self.permissions = permissions
        self._transport = transport
        self._resolver = resolver
        self._confirm_resolver = confirm_resolver
        self._handshaker = handshaker
        # Прямі з'єднання (NS, SMTP, AXFR). Якщо тест підмінив резолвер, а їх — ні,
        # вони вимкнені: тест не повинен випадково піти в справжню мережу.
        injected = resolver is not None
        self._direct: DirectQuerier | None = direct_dns or (
            None if injected else SystemDirectQuerier(settings.connect_timeout)
        )
        self._smtp_prober = smtp_prober or (None if injected else blocking_smtp_probe)
        self._axfr_client = axfr_client or (None if injected else blocking_axfr)
        self._write_files = write_files
        self.progress = ScanProgress()
        self._budget: RequestBudget | None = None

    def _resolvers(self) -> tuple[Resolver, Resolver | None]:
        custom = self.settings.dns_servers or None
        primary = self._resolver or SystemResolver(custom)
        if self._confirm_resolver is not None:
            return primary, self._confirm_resolver
        if self._resolver is not None:
            return primary, None  # у тестах — без «справжнього» другого резолвера
        nameservers = self.settings.confirm_nameservers
        return primary, SystemResolver(nameservers) if nameservers else None

    async def run(self, plan: ScanPlan, stop: StopToken | None = None) -> ScanReport:
        started_at = datetime.now(UTC)
        t0 = time.monotonic()
        scan_id = f"{started_at:%Y%m%d-%H%M%S}-{_slug(plan.targets[0].target.display)}"
        report_dir = self.settings.reports_dir / scan_id
        audit = AuditLog(report_dir / "audit-log.jsonl" if self._write_files else None)
        stop = stop or StopToken(stop_file=self.settings.stop_file)
        stop.deadline = t0 + plan.max_duration_s
        budget = RequestBudget(plan.budget)
        self._budget = budget
        guard = NetworkGuard(
            stop=stop,
            budget=budget,
            breaker=CircuitBreaker(),
            limiter=HostRateLimiter(plan.rate, plan.concurrency),
            audit=audit,
            permissions=self.permissions or plan.policy,
            intensity=plan.intensity,
        )
        audit.record(
            "scan_started",
            scan_id=scan_id,
            targets=[t.target.display for t in plan.targets],
            mode=plan.mode.value,
            intensity=plan.intensity.value,
            budget=plan.budget,
        )
        _record_authorizations(audit, plan)
        self.progress = ScanProgress(checks_total=plan.check_count, request_budget=plan.budget)
        self.events.emit(
            "scan_started",
            f"Починаю перевірку: {', '.join(t.target.display for t in plan.targets)}",
            checks_total=plan.check_count,
            budget=plan.budget,
        )

        results: list[CheckResult] = []
        primary, secondary = self._resolvers()
        for tp in plan.targets:
            results += await self._run_target(tp, plan, guard, primary, secondary)

        audit.record(
            "scan_finished", requests=budget.used, stopped=stop.stopped, reason=stop.reason
        )
        audit.close()
        finished_at = datetime.now(UTC)

        categories = sorted({r.category for r in results}, key=lambda c: list(Category).index(c))
        findings = [f for r in results for f in r.findings]
        counts = Counter(f.severity.value for f in findings)
        report = ScanReport(
            scan_id=scan_id,
            tool=ToolInfo(version=__version__, python=platform.python_version()),
            targets=[tp.target.display for tp in plan.targets],
            mode=plan.mode,
            intensity=plan.intensity,
            scope=sorted({h for tp in plan.targets for h in tp.scope.describe()}),
            started_at=started_at,
            finished_at=finished_at,
            duration_s=round(time.monotonic() - t0, 2),
            stopped_early=stop.stopped,
            stop_reason=stop.reason,
            requests_made=budget.used,
            request_budget=plan.budget,
            overall=compute_grade(results),
            by_category={
                c.value: compute_grade([r for r in results if r.category is c]) for c in categories
            },
            summary={s.value: counts.get(s.value, 0) for s in reversed(Severity)},
            checks=results,
            audit_log_sha256=audit.file_sha256(),
            audit_log_chain_head=audit.chain_head,
            config={
                "rate_per_host": plan.rate,
                "concurrency_per_host": plan.concurrency,
                "connect_timeout_s": self.settings.connect_timeout,
                "read_timeout_s": self.settings.read_timeout,
                "check_timeout_s": self.settings.check_timeout,
                "user_agent": self.settings.user_agent,
                "plan_id": plan.id,
            },
            report_dir=str(report_dir) if self._write_files else None,
            authorizations=plan.authorizations,
        )
        if self._write_files:
            from sec_auditor.report import write_reports

            write_reports(report, report_dir)
        self.events.emit(
            "scan_finished",
            f"Готово: оцінка {report.overall.grade}"
            + (f" ({report.overall.score}/100)" if report.overall.score is not None else ""),
            grade=report.overall.grade,
            score=report.overall.score,
            report_dir=report.report_dir,
        )
        return report

    async def _run_target(
        self,
        tp: TargetPlan,
        plan: ScanPlan,
        guard: NetworkGuard,
        primary: Resolver,
        secondary: Resolver | None,
    ) -> list[CheckResult]:
        http = GuardedHttpClient(
            tp.scope,
            guard,
            user_agent=self.settings.user_agent,
            connect_timeout=self.settings.connect_timeout,
            read_timeout=self.settings.read_timeout,
            max_body=self.settings.max_body_bytes,
            transport=self._transport,
        )
        # Імена й адреси, які назвали записи САМЕ цієї цілі (MX, NS, CNAME): лише з ними
        # можна з'єднуватись напряму (NS-запити, SMTP, AXFR).
        references = DnsReferences()
        ports = self.settings.loopback_ports
        timeout = self.settings.read_timeout
        smtp = (
            GuardedSmtp(
                tp.scope,
                guard,
                references,
                prober=self._smtp_prober,
                timeout=timeout,
                loopback_ports=ports,
            )
            if self._smtp_prober is not None
            else None
        )
        axfr = (
            GuardedAxfr(
                tp.scope,
                guard,
                references,
                client=self._axfr_client,
                timeout=timeout,
                loopback_ports=ports,
            )
            if self._axfr_client is not None
            else None
        )
        ctx = ScanContext(
            tp.target,
            tp.scope,
            http=http,
            dns=GuardedDns(
                tp.scope,
                guard,
                primary,
                secondary,
                direct=self._direct,
                references=references,
                loopback_ports=ports,
            ),
            tls=GuardedTls(tp.scope, guard, timeout=timeout, handshaker=self._handshaker),
            guard=guard,
            catalog=self.catalog,
            intensity=plan.intensity,
            events=self.events,
            smtp=smtp,
            axfr=axfr,
            dkim_selectors=tuple(self.settings.dkim_selectors),
        )
        try:
            results = list(
                await asyncio.gather(*(self._run_check(cls, ctx, tp) for cls in tp.checks))
            )
        finally:
            await http.aclose()
        for check_cls, reason in tp.skipped:
            results.append(
                CheckResult(
                    check_id=check_cls.id,
                    name=check_cls.name,
                    category=check_cls.category,
                    target=tp.target.display,
                    mode=check_cls.mode,
                    status=CheckStatus.SKIPPED,
                    skipped_reason=reason,
                )
            )
        return results

    async def _run_check(
        self, check_cls: type[Check], scan: ScanContext, tp: TargetPlan
    ) -> CheckResult:
        check = check_cls()
        ctx = CheckContext(scan, check)
        started = time.perf_counter()
        self.events.emit(
            "check_started",
            f"{check.name}: починаю",
            check_id=check.id,
            name=check.name,
            why_safe=check.why_safe,
            category=check.category.value,
        )
        status = CheckStatus.PASSED
        error: str | None = None
        skipped_reason: str | None = None
        try:
            await asyncio.wait_for(check.run(ctx), timeout=self.settings.check_timeout)
            # Примітки (Info) — не проблеми: перевірка з самими примітками вважається пройденою.
            problems = [f for f in ctx.findings if f.severity is not Severity.INFO]
            status = CheckStatus.FAILED if problems else CheckStatus.PASSED
        except CheckSkipped as exc:
            status, skipped_reason = CheckStatus.SKIPPED, str(exc)
        except StopRequested as exc:
            status, skipped_reason = CheckStatus.SKIPPED, f"зупинено: {exc}"
        except PermissionRequired as exc:
            # Дозвіл відкликали, він сплив чи запит вийшов за його межі — активні запити
            # припиняються миттєво; пасивні перевірки працюють далі.
            status, skipped_reason = CheckStatus.SKIPPED, f"дозвіл не діє: {exc}"
        except ScanHalted as exc:
            status, error = CheckStatus.ERROR, str(exc)
        except RequestRefused as exc:
            # Перевірка спробувала зробити заборонене — запобіжник спрацював. Це баг перевірки.
            status, error = CheckStatus.ERROR, f"запит заблоковано запобіжником: {exc}"
        except CheckFailed as exc:
            status, error = CheckStatus.ERROR, str(exc)
        except TimeoutError:
            status, error = CheckStatus.ERROR, f"перевищено час ({self.settings.check_timeout:g} с)"
        except GuardError as exc:
            status, error = CheckStatus.ERROR, str(exc)
        except Exception as exc:  # саме тут ізолюємо будь-які збої перевірки
            log.exception("Перевірка %s завершилась помилкою", check.id)
            status, error = CheckStatus.ERROR, f"внутрішня помилка: {type(exc).__name__}: {exc}"
        duration_ms = int((time.perf_counter() - started) * 1000)
        if status in (CheckStatus.ERROR, CheckStatus.SKIPPED) and ctx.findings:
            # Часткові знахідки — це справжні спостереження, їх не губимо.
            ctx.limits.append(f"перевірку не завершено: {error or skipped_reason}")
            status, error, skipped_reason = CheckStatus.FAILED, None, None
        self.progress.checks_done += 1
        self.progress.requests_used = self._budget.used if self._budget else 0
        self.events.emit(
            "check_finished",
            _finish_message(check.name, status, ctx.findings, error or skipped_reason),
            check_id=check.id,
            name=check.name,
            status=status.value,
            findings=len(ctx.findings),
            requests=self.progress.requests_used,
        )
        return CheckResult(
            check_id=check.id,
            name=check.name,
            category=check.category,
            target=tp.target.display,
            mode=check.mode,
            status=status,
            findings=ctx.findings,
            good=ctx.good,
            limits=ctx.limits,
            error=error,
            skipped_reason=skipped_reason,
            duration_ms=duration_ms,
        )

    @property
    def requests_used(self) -> int:
        return self._budget.used if self._budget else 0


def _record_authorizations(audit: AuditLog, plan: ScanPlan) -> None:
    """Підстава активного режиму для кожної цілі — у аудит-лог (розділ 2 ТЗ)."""
    for tp in plan.targets:
        decision = tp.permission
        if tp.mode is not Mode.SAFE_ACTIVE or decision is None:
            continue
        if decision.basis is PermissionBasis.PRIVATE:
            # «Одне коротке підтвердження, записане в аудит-лог».
            audit.record("private_network_confirmed", target=tp.target.host, by="user")
        entry = decision.report_entry
        audit.record(
            "authorization",
            target=tp.target.host,
            basis=decision.basis.value,
            permit=decision.authorization_id,
            valid_to=entry.get("valid_to"),
            max_intensity=entry.get("max_intensity"),
            evidence_sha256=entry.get("evidence_sha256"),
            record_sha256=entry.get("record_sha256"),
        )


def _finish_message(
    name: str, status: CheckStatus, findings: list[Finding], detail: str | None
) -> str:
    notes = sum(1 for f in findings if f.severity is Severity.INFO)
    if status is CheckStatus.PASSED:
        return f"{name}: проблем не знайдено" + (f" (приміток: {notes})" if notes else "")
    if status is CheckStatus.FAILED:
        return f"{name}: знахідок — {len(findings) - notes}" + (
            f", приміток — {notes}" if notes else ""
        )
    if status is CheckStatus.SKIPPED:
        return f"{name}: пропущено ({detail})"
    return f"{name}: не вдалося перевірити ({detail})"
