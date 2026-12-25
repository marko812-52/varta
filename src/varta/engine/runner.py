"""Запуск скану: створює мережевий шар з усіма запобіжниками, виконує перевірки й збирає звіт.

Ключова властивість: помилка однієї перевірки не зупиняє скан — вона отримує статус error,
а решта працює далі. Зупинка (кнопка, Ctrl+C, stop-файл, бюджет, circuit breaker)
акуратно завершує всі перевірки на їхньому наступному запиті.
"""

from __future__ import annotations

import asyncio
import json
import logging
import platform
import re
import secrets
import time
import traceback
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx

from varta import __version__
from varta.checks.base import Check
from varta.code.consent import ConsentStore
from varta.code.env import CodeEnv
from varta.code.freshness import DepsDevClient
from varta.code.osv import VulnSource
from varta.code.redact import KnownSecrets, mask_finding, mask_secrets
from varta.config import Settings
from varta.core.auditlog import AuditLog
from varta.core.errors import (
    CheckFailed,
    CheckSkipped,
    GuardError,
    NetworkError,
    PermissionRequired,
    RequestRefused,
    ScanHalted,
    StopRequested,
)
from varta.core.guard import CircuitBreaker, HostRateLimiter, RequestBudget, StopToken
from varta.core.permissions import PermissionBasis, PermissionPolicy
from varta.engine.context import CheckContext, ScanContext
from varta.engine.events import EventLog
from varta.engine.planner import ScanPlan, TargetPlan
from varta.knowledge.catalog import Catalog, builtin_catalog
from varta.models import (
    Category,
    CheckResult,
    CheckStatus,
    Coverage,
    Finding,
    Mode,
    ScanReport,
    Severity,
    ToolInfo,
)
from varta.net.axfr import AxfrClient, GuardedAxfr, blocking_axfr
from varta.net.base import NetworkGuard
from varta.net.dns import (
    DirectQuerier,
    DnsReferences,
    GuardedDns,
    Resolver,
    SystemDirectQuerier,
    SystemResolver,
)
from varta.net.http import GuardedHttpClient
from varta.net.smtp import GuardedSmtp, SmtpProber, blocking_smtp_probe
from varta.net.tls import GuardedTls, Handshaker, blocking_handshake
from varta.scoring.grade import compute_grade
from varta.targets import TargetKind

log = logging.getLogger(__name__)


def _mask_known(result: CheckResult, known: KnownSecrets) -> CheckResult:
    if result.category is not Category.CODE:
        return result
    return result.model_copy(
        update={
            "findings": [mask_finding(f, known) for f in result.findings],
            "good": [mask_secrets(g, known=known) for g in result.good],
            "limits": [mask_secrets(x, known=known) for x in result.limits],
        }
    )


def masked_traceback(exc: BaseException) -> str:
    """Traceback для журналу — з маскуванням секретів у повідомленнях винятків."""
    return mask_secrets("".join(traceback.format_exception(exc)), max_len=8000)


@dataclass
class ScanProgress:
    checks_total: int = 0
    checks_done: int = 0
    requests_used: int = 0
    request_budget: int = 0
    current: str = ""


def _reserve_id(root: Path, started: datetime, label: str, *, write: bool) -> str:
    """Зберігаємо формат старих адрес і резервуємо теку до відкриття журналу."""
    slug = re.sub(r"[^a-zA-Z0-9.-]+|\.{2,}", "_", label)[:40].strip(".") or "scan"
    for _ in range(16):
        scan_id = f"{started:%Y%m%d-%H%M%S-%f}-{secrets.token_hex(6)}-{slug}"
        if write:
            try:
                (root / scan_id).mkdir(parents=True, exist_ok=False)
            except FileExistsError:
                continue
        return scan_id
    raise FileExistsError("Не вдалося зарезервувати окрему теку звіту")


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
        vuln_source: VulnSource | None = None,
        freshness_client: DepsDevClient | None = None,
        external_transport: httpx.AsyncBaseTransport | None = None,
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
        # Перевірка коду: заглушки баз пакетів (тести) і транспорт до OSV/deps.dev.
        self._vuln_source = vuln_source
        self._freshness_client = freshness_client
        self._external_transport = external_transport
        self._code_envs: list[CodeEnv] = []
        self.sboms: list[dict[str, object]] = []  # SBOM останнього скану (і без запису файлів)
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
        first = plan.targets[0].target
        # Для папки — лише її назва: повний шлях (з іменем користувача) не потрібен у назві теки.
        label = (
            Path(first.path).name if first.kind is TargetKind.CODE and first.path else first.display
        )
        scan_id = _reserve_id(self.settings.reports_dir, started_at, label, write=self._write_files)
        report_dir = self.settings.reports_dir / scan_id
        audit = AuditLog(
            report_dir / "audit-log.jsonl" if self._write_files else None, exclusive=True
        )
        stop = stop or StopToken(
            stop_file=self.settings.stop_file, global_stop_file=self.settings.global_stop_file
        )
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
        self._code_envs = []
        self.sboms = []
        primary, secondary = self._resolvers()
        for tp in plan.targets:
            results += await self._run_target(tp, plan, guard, primary, secondary)

        artifacts, databases = await self._code_artifacts(report_dir)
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
            tool=ToolInfo(
                version=__version__, python=platform.python_version(), databases=databases
            ),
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
            overall=compute_grade(results, stopped=stop.stopped),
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
                "retest": plan.retest_settings(),
                **(
                    {"code": plan.targets[0].code.as_config()}
                    if plan.targets[0].code is not None
                    else {}
                ),
            },
            report_dir=str(report_dir) if self._write_files else None,
            authorizations=plan.authorizations,
            kinds=list(dict.fromkeys(tp.target.kind.value for tp in plan.targets)),
            artifacts=artifacts,
        )
        if self._write_files:
            from varta.report import write_reports

            write_reports(report, report_dir)
        self.events.emit(
            "scan_finished",
            f"Готово: оцінка {report.overall.grade}"
            + (f" ({report.overall.score}/100)" if report.overall.score is not None else "")
            + (" · неповна оцінка" if report.overall.incomplete else ""),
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
            code=self._code_env(tp, guard),
        )
        try:
            results = list(
                await asyncio.gather(*(self._run_check(cls, ctx, tp) for cls in tp.checks))
            )
        finally:
            await http.aclose()
        if ctx.code is not None and ctx.code.known_secrets:
            # Другий прохід: перевірки йдуть паралельно, тож відбитки всіх знайдених секретів
            # відомі лише тепер. Ховаємо саме ці значення в усіх результатах перевірок коду.
            results = [_mask_known(r, ctx.code.known_secrets) for r in results]
        for check_cls, reason in tp.skipped:
            results.append(
                CheckResult(
                    check_id=check_cls.id,
                    name=check_cls.name,
                    category=check_cls.category,
                    target=tp.target.display,
                    mode=check_cls.mode,
                    status=CheckStatus.SKIPPED,
                    coverage=Coverage.NOT_REQUESTED,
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
        coverage = Coverage.UNAVAILABLE
        error: str | None = None
        skipped_reason: str | None = None
        # Довгі локальні перевірки (історія git) мають власний ліміт; решта — загальний.
        timeout = check_cls.timeout_s or self.settings.check_timeout
        try:
            await asyncio.wait_for(check.run(ctx), timeout=timeout)
            # Примітки (Info) — не проблеми: перевірка з самими примітками вважається пройденою.
            problems = [f for f in ctx.findings if f.severity is not Severity.INFO]
            status = CheckStatus.FAILED if problems else CheckStatus.PASSED
            coverage = Coverage.COMPLETE
        except CheckSkipped as exc:
            status, skipped_reason = CheckStatus.SKIPPED, str(exc)
            if not exc.applicable:
                coverage = Coverage.NOT_APPLICABLE
        except StopRequested as exc:
            coverage = Coverage.INTERRUPTED
            status, skipped_reason = CheckStatus.SKIPPED, f"зупинено: {exc}"
        except PermissionRequired as exc:
            coverage = Coverage.INTERRUPTED
            # Дозвіл відкликали, він сплив чи запит вийшов за його межі — активні запити
            # припиняються миттєво; пасивні перевірки працюють далі.
            status, skipped_reason = CheckStatus.SKIPPED, f"дозвіл не діє: {exc}"
        except ScanHalted as exc:
            coverage = Coverage.INTERRUPTED
            status, error = CheckStatus.ERROR, str(exc)
        except RequestRefused as exc:
            # Перевірка спробувала зробити заборонене — запобіжник спрацював. Це баг перевірки.
            status, error = CheckStatus.ERROR, f"запит заблоковано запобіжником: {exc}"
        except CheckFailed as exc:
            status, error = CheckStatus.ERROR, str(exc)
        except TimeoutError:
            coverage = Coverage.INTERRUPTED
            status, error = CheckStatus.ERROR, f"перевищено час ({timeout:g} с)"
        except GuardError as exc:
            status, error = CheckStatus.ERROR, str(exc)
        except NetworkError as exc:
            status, error = CheckStatus.ERROR, f"мережева помилка: {exc}"
        except Exception as exc:  # саме тут ізолюємо будь-які збої перевірки
            # Повідомлення винятку може процитувати рядок файлу (а там — секрет): і в журнал,
            # і у звіт воно йде лише після маскування.
            log.error("Перевірка %s завершилась помилкою:\n%s", check.id, masked_traceback(exc))
            detail = mask_secrets(str(exc), max_len=300)
            status, error = CheckStatus.ERROR, f"внутрішня помилка: {type(exc).__name__}: {detail}"
        duration_ms = int((time.perf_counter() - started) * 1000)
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
            coverage=coverage,
            verified_absent=ctx.verified_absent if coverage is Coverage.COMPLETE else {},
            # Остання лінія захисту для перевірок коду: навіть якщо секрет приніс шлях, назва
            # пакета чи параметр, у звіт він не потрапить.
            findings=[mask_finding(f) for f in ctx.findings]
            if check.category is Category.CODE
            else ctx.findings,
            good=[mask_secrets(g) for g in ctx.good]
            if check.category is Category.CODE
            else ctx.good,
            limits=[mask_secrets(x) for x in ctx.limits],
            error=mask_secrets(error) if error else None,
            skipped_reason=mask_secrets(skipped_reason) if skipped_reason else None,
            duration_ms=duration_ms,
        )

    def _code_env(self, tp: TargetPlan, guard: NetworkGuard) -> CodeEnv | None:
        if tp.target.kind is not TargetKind.CODE or tp.target.path is None or tp.code is None:
            return None
        env = CodeEnv(
            Path(tp.target.path),
            tp.code,
            guard=guard,
            consent=ConsentStore(self.settings.data_dir),
            data_dir=self.settings.data_dir,
            osv_db=self.settings.osv_db,
            key_dir=self.settings.key_dir,
            transport=self._external_transport,
            vuln_source=self._vuln_source if tp.code.vulns != "off" else None,
            freshness_client=self._freshness_client,
        )
        self._code_envs.append(env)
        return env

    async def _code_artifacts(self, report_dir: Path) -> tuple[dict[str, str], dict[str, str]]:
        """SBOM і версії баз для перевірок коду. SBOM — з того, що вже відомо, без мережі."""
        artifacts: dict[str, str] = {}
        databases: dict[str, str] = {}
        for index, env in enumerate(self._code_envs):
            databases.update(env.database_info())
            try:
                sbom = await env.sbom()
            except (GuardError, OSError) as exc:  # зупинка чи нечитабельна папка — без SBOM
                log.warning("SBOM не створено: %s", exc)
                continue
            self.sboms.append(sbom)
            if not self._write_files:
                continue
            name = "sbom.cdx.json" if index == 0 else f"sbom-{index + 1}.cdx.json"
            report_dir.mkdir(parents=True, exist_ok=True)
            (report_dir / name).write_text(
                json.dumps(sbom, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            artifacts["sbom" if index == 0 else f"sbom-{index + 1}"] = name
        return artifacts, databases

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
