"""Етап 6: статичний аналіз коду (code.sast) та інфраструктури як коду (code.iac).

Обидві перевірки лише читають файли папки (через той самий `ProjectTree`, що й етап 5) і нічого
не виконують. Знахідка = правило з `sast/rules/*.yaml` + місце + замаскований рядок коду.
Рівень доказу: «Підтверджено» — лише коли видно і джерело даних, і небезпечне місце (два
спостереження); інакше «Виявлено». Помилки розбору окремих файлів — у «Що не вдалося
перевірити», на оцінку вони не впливають.
"""

from __future__ import annotations

import asyncio
import threading
from pathlib import Path

from sec_auditor.checks.base import Check, register
from sec_auditor.checks.code import file_evidence
from sec_auditor.core.errors import CheckFailed, CheckSkipped, StopRequested
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Evidence, Severity
from sec_auditor.sast import baseline as baseline_mod
from sec_auditor.sast.common import FileStats, Hit
from sec_auditor.sast.rules import BASIC_LANGUAGES, Rule, builtin_rules, rule_codes
from sec_auditor.sast.scan import ScanResult, scan_infrastructure, scan_sources
from sec_auditor.targets import TargetKind

LANGUAGE_LABELS = {
    "python": "Python", "javascript": "JS/TS", "php": "PHP (базово)", "java": "Java (базово)",
    "go": "Go (базово)", "csharp": "C# (базово)", "dockerfile": "Dockerfile", "compose": "docker-compose",
    "kubernetes": "Kubernetes", "terraform": "Terraform", "github-actions": "GitHub Actions",
    "nginx": "nginx", "apache": "Apache",
}  # fmt: skip


class _SastBase(Check):
    category = Category.CODE
    target_kinds = frozenset({TargetKind.CODE})
    timeout_s = 600.0
    engines: tuple[str, ...] = ()
    what = ""

    def rules(self) -> list[Rule]:
        return [r for r in builtin_rules() if r.spec.engine in self.engines]

    def scan(self, ctx: CheckContext, stop: object, found: frozenset[str]) -> ScanResult:
        raise NotImplementedError

    async def run(self, ctx: CheckContext) -> None:
        env = ctx.code
        cancel = threading.Event()

        def stop() -> None:
            env.guard.stop.check()
            if cancel.is_set():
                raise StopRequested("перевірку перервано")

        known: frozenset[str] = frozenset()
        try:
            explicit = Path(env.settings.baseline) if env.settings.baseline else None
            known, origin = await asyncio.to_thread(baseline_mod.load, env.tree, explicit)
        except (OSError, baseline_mod.BaselineError) as exc:
            ctx.limit(f"Файл baseline не прочитано ({exc}) — показую всі знахідки")
            origin = None
        ctx.step(f"Перевіряю {self.what} (лише читання, без запуску коду)")
        try:
            result = await asyncio.to_thread(self.scan, ctx, stop, known)
        except asyncio.CancelledError:
            cancel.set()
            raise
        rules = {r.id: r for r in self.rules()}
        for hit in result.hits:
            self._report(ctx, hit, rules[hit.rule_id])
        self._notes(ctx, result.stats, origin)

    def _report(self, ctx: CheckContext, hit: Hit, rule: Rule) -> None:
        evidence = [file_evidence(hit.rel, f"рядок {hit.line}: {hit.code}")]
        if hit.tainted and hit.source:
            evidence.append(
                Evidence(
                    source=f"dataflow:{hit.rel}",
                    summary=f"дані з «{hit.source}» (рядок {hit.source_line or hit.line}) доходять до цього місця",
                )
            )
        ctx.add(
            rule.id,
            location=f"{hit.rel}:{hit.line}",
            evidence=evidence,
            params={
                "file": hit.rel,
                "line": hit.line,
                "code": hit.code,
                "message": rule.spec.message,
                "detail": hit.detail,
                "detail_note": f" ({hit.detail})" if hit.detail else "",
                "source": hit.source,
                "flow_note": (
                    f" Дані з «{hit.source}» (рядок {hit.source_line or hit.line}) доходять сюди без перевірки."
                    if hit.tainted
                    else ""
                ),
                "basic_note": " Правило базове (лексичне, без повного розбору мови)."
                if rule.language in BASIC_LANGUAGES
                else "",
                "stable_id": hit.stable_id,
            },
            confidence=rule.spec.confidence,
            key=hit.stable_id,
        )

    def _notes(self, ctx: CheckContext, stats: FileStats, origin: str | None) -> None:
        langs = ", ".join(
            f"{LANGUAGE_LABELS.get(k, k)}: {v}" for k, v in sorted(stats.languages.items())
        )
        if stats.skipped_tests or stats.skipped_generated:
            ctx.limit(
                f"Не перевіряв тестові ({stats.skipped_tests}) і згенеровані чи мініфіковані "
                f"({stats.skipped_generated}) файли — там навмисні «погані» приклади й чужий код"
            )
        for problem in stats.errors[:20]:
            ctx.limit(f"Помилка розбору: {problem}")
        if len(stats.errors) > 20:
            ctx.limit(f"…і ще {len(stats.errors) - 20} файлів з помилками розбору")
        if stats.suppressed:
            ctx.limit(
                f"Пропущено за позначкою «sec-auditor: ignore[…] причина»: {stats.suppressed} — перевірте їх самі"
            )
        if stats.ignore_without_reason:
            places = ", ".join(stats.ignore_without_reason[:5])
            ctx.limit(
                f"Позначки ignore без причини не діють (потрібна причина після «]»): {places}"
            )
        if stats.baseline_hidden:
            ctx.limit(f"Приховано знахідок з baseline ({origin}): {stats.baseline_hidden}")
        if not stats.files:
            if stats.errors:
                raise CheckFailed(f"жоден файл ({self.what}) не вдалося розібрати")
            raise CheckSkipped(f"у папці немає файлів для цієї перевірки ({self.what})")
        if not ctx.findings:
            ctx.ok(f"Небезпечних шаблонів не знайдено ({langs})")
        else:
            ctx.ok(f"Перевірено файлів — {langs}")


@register
class SastCheck(_SastBase):
    id = "code.sast"
    name = "Аналіз коду (SAST)"
    severity = Severity.HIGH
    description = (
        "небезпечні шаблони в коді: ін'єкції SQL/команд/шаблонів, eval, небезпечна десеріалізація, "
        "XSS у DOM, SSRF, слабка криптографія, вимкнена перевірка TLS, налаштування фреймворків"
    )
    why_safe = (
        "Лише читаю файли: Python — синтаксичним деревом ast, JS/TS та інші — лексично. Код не "
        "імпортується й не виконується, фрагменти у звіті — з маскуванням секретів."
    )
    codes = rule_codes("python-ast") + rule_codes("lexical")
    engines = ("python-ast", "lexical")
    what = "код Python, JS/TS, PHP, Java, Go, C#"

    def scan(self, ctx: CheckContext, stop: object, found: frozenset[str]) -> ScanResult:
        return scan_sources(ctx.code.tree, self.rules(), stop=stop, baseline=found)  # type: ignore[arg-type]


@register
class IacCheck(_SastBase):
    id = "code.iac"
    name = "Інфраструктура як код (IaC)"
    severity = Severity.HIGH
    description = (
        "Dockerfile, docker-compose, Kubernetes, Terraform, GitHub Actions і конфіги nginx/Apache: "
        "root, privileged, відкриті порти, публічні сховища, ін'єкції в workflow"
    )
    why_safe = (
        "Лише читаю файли: YAML — безпечним завантажувачем без якорів, HCL — без обчислення виразів. "
        "Нічого не збираю, не запускаю й не застосовую."
    )
    codes = rule_codes("iac")
    engines = ("iac",)
    what = "Dockerfile, compose, Kubernetes, Terraform, Actions, nginx/Apache"

    def scan(self, ctx: CheckContext, stop: object, found: frozenset[str]) -> ScanResult:
        return scan_infrastructure(ctx.code.tree, self.rules(), stop=stop, baseline=found)  # type: ignore[arg-type]
