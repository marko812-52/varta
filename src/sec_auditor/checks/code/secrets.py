"""Секрети в коді та в історії git.

Значень секретів НЕ зберігаємо ніде: ні у звіті, ні в аудит-лозі, ні в пам'яті довше, ніж
триває перевірка одного рядка. У знахідці — тип, файл, рядок, довжина й відбиток (HMAC з
локальною сіллю), за яким видно дублікати. Знайдені ключі НЕ перевіряємо на справжніх сервісах:
це був би вхід чужим ключем. Там, де формат має контрольну суму (токени GitHub), її рахуємо
офлайн: збіглася — «Підтверджено» (формат справжній; чи діє токен, не перевірялося), не
збіглася — «Виявлено» з низькою впевненістю й приміткою. Усі збіги, які фільтри відкинули як
приклади, заглушки чи хеші, перелічено у звіті окремим рядком (причина й місце, без значення).
"""

from __future__ import annotations

import asyncio
import threading

from sec_auditor.checks.base import Check, register
from sec_auditor.code import git
from sec_auditor.code.secret_scan import SecretGroup, group_hits, scan_files, scan_history
from sec_auditor.code.secrets import DETECTORS, GENERIC, SKIP_REASONS, Hit, ScanStats
from sec_auditor.core.errors import StopRequested
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Confidence, Evidence, EvidenceLevel, Severity
from sec_auditor.targets import TargetKind


def _place(hit: Hit) -> str:
    if hit.commit:
        return f"{hit.rel}:{hit.line} (коміт {hit.commit[:10]})"
    return hit.location


def _places(group: SecretGroup, limit: int = 6) -> str:
    # Те саме «файл:рядок» у кількох комітах — одне місце; показуємо перший (найновіший) коміт.
    places = [h.location for h in group.hits]
    seen = set(places)
    for hit in group.history:
        if hit.location not in seen:
            seen.add(hit.location)
            places.append(_place(hit))
    shown = "; ".join(places[:limit])
    return shown + (f"; і ще {len(places) - limit}" if len(places) > limit else "")


# Що саме відомо про токен — щоб «Підтверджено» не читали як «токен діє».
CONFIRMED_NOTE = " Формат справжній, чи діє токен, не перевірялося."
CHECKSUM_FAILED_NOTE = (
    " Контрольна сума не збігається: формат як у токена GitHub, але, найімовірніше, це не виданий"
    " токен (обрізаний, змінений чи вигаданий). Перевірте самі."
)
UNVERIFIED_NOTE = (
    " Чи діє токен, не перевірялося; офлайн-перевірки контрольної суми для цього формату немає."
)


def _check_note(group: SecretGroup) -> str:
    if group.validated:
        return CONFIRMED_NOTE
    if group.checksum_failed:
        return CHECKSUM_FAILED_NOTE
    return UNVERIFIED_NOTE if group.first.detector.code == "SEC-GITHUB-TOKEN" else ""


def _history_note(group: SecretGroup) -> str:
    commits = group.commits
    if not group.hits:
        return (
            f"Зараз у файлах його немає, але він лишився в історії git (комітів: {len(commits)}, "
            f"останній — {commits[0][:10]}). Будь-хто з копією репозиторію може його дістати."
        )
    if commits:
        return f"Він також є в історії git (комітів: {len(commits)}) — видалення з файлу не досить."
    return "В історії git його поки не видно (або історію не перевіряли)."


@register
class SecretsCheck(Check):
    id = "code.secrets"
    name = "Секрети в коді та історії git"
    category = Category.CODE
    severity = Severity.CRITICAL
    target_kinds = frozenset({TargetKind.CODE})
    description = "чи немає в файлах і в історії git ключів, токенів, паролів і приватних ключів"
    why_safe = (
        "Лише читаю файли й `git log` локально. Значення секретів не зберігаю і НЕ перевіряю на "
        "справжніх сервісах — у звіті лише тип, файл, рядок і відбиток."
    )
    codes = tuple(sorted({d.code for d in DETECTORS} | {GENERIC.code}))
    timeout_s = 900.0

    async def run(self, ctx: CheckContext) -> None:
        env = ctx.code
        cancel = threading.Event()

        def stop() -> None:
            # Потік з git не можна «вбити» ззовні, тож він сам перевіряє: чи не натиснули
            # «Зупинити» і чи не скасовано перевірку за часом.
            env.guard.stop.check()
            if cancel.is_set():
                raise StopRequested("перевірку перервано")

        stats = ScanStats()
        history = git.HistoryStats()
        ctx.step("Шукаю секрети у файлах проєкту")
        try:
            file_hits = await asyncio.to_thread(scan_files, env.tree, env.fingerprint, stats)
            history_hits: list[Hit] = []
            if not env.settings.history:
                ctx.limit("Історію git не перевіряли (вимкнено в налаштуваннях запуску)")
            elif not await asyncio.to_thread(git.is_repo, env.root):
                ctx.limit(
                    "Папка не є git-репозиторієм (або git не встановлено) — історію не перевірено"
                )
            else:
                ctx.step("Переглядаю історію git (git log -p, лише читання)")
                try:
                    history_hits = await asyncio.to_thread(
                        scan_history,
                        env.root,
                        env.fingerprint,
                        stats,
                        history,
                        max_commits=env.settings.max_commits,
                        stop=stop,
                    )
                except git.GitUnavailable as exc:
                    ctx.limit(f"Історію git не перевірено: {exc}")
        except asyncio.CancelledError:
            cancel.set()
            raise
        if history.truncated:
            ctx.limit(f"Історія git: {history.truncated}")
        if history.unparsed:
            ctx.limit(
                f"Історія git: {history.unparsed} змін у незвичному форматі не розібрано — історію переглянуто не повністю"
            )
        if history.large_files:
            ctx.limit(
                f"Історія git: файлів, більших за 2 МБ у коміті, переглянуто частково: {history.large_files}"
            )
        # Відбитки знайденого — для останньої лінії маскування: якщо значення трапиться в назві
        # теки чи в рядку коду іншої перевірки, звіт сховає саме його (значень не тримаємо).
        for hit in (*file_hits, *history_hits):
            env.known_secrets.add(hit.fingerprint, hit.length)
        groups = group_hits(file_hits, history_hits)
        for group in groups:
            self._report(ctx, group)
        files = env.tree.stats.files
        if not groups:
            where = f"файлів: {files}" + (
                f", комітів: {history.commits}" if history.commits else ""
            )
            ctx.ok(f"Секретів відомих форматів і схожих на них рядків не знайдено ({where})")
        # Нічого не зникає без сліду: що відкинули фільтри — причина, кількість і місця.
        for reason, count in stats.skipped.items():
            shown = stats.skipped_places.get(reason, [])
            places = "; ".join(shown) + (
                f"; і ще {count - len(shown)}" if count > len(shown) else ""
            )
            text = f"Не показано як секрет — {SKIP_REASONS[reason]}: {count} ({places})"
            if reason == "suppressed":
                ctx.limit(text + " — перевірте їх самі")
            else:
                ctx.ok(text)

    def _report(self, ctx: CheckContext, group: SecretGroup) -> None:
        hit = group.first
        detector = hit.detector
        location = _place(hit)
        evidence = [
            Evidence(
                source=f"file:{hit.rel}" if not hit.commit else f"git:{hit.commit[:12]}",
                summary=(
                    f"{detector.label}, довжина {hit.length}, відбиток {group.fingerprint}"
                    + (f", ентропія {hit.entropy:.1f} біт/символ" if hit.generic else "")
                ),
                # Лише метадані: тип, місця, довжина, відбиток. Значення тут немає і бути не може.
                data={
                    "type": detector.id,
                    "fingerprint": group.fingerprint,
                    "length": hit.length,
                    "places": group.place_count,
                    "commits": [c[:12] for c in group.commits[:20]],
                },
            )
        ]
        if group.validated:
            evidence.append(
                Evidence(
                    source="checksum",
                    summary=(
                        "контрольна сума формату збігається (перевірено офлайн, без звернення до "
                        "сервісу): формат справжній, чи діє токен, не перевірялося"
                    ),
                )
            )
        elif group.checksum_failed:
            evidence[0].summary += "; контрольна сума не збігається"
        severity: Severity | None = None
        confidence = (
            Confidence.MEDIUM
            if hit.generic or detector.id.startswith("github_legacy")
            else Confidence.HIGH
        )
        tests_note = ""
        if group.checksum_failed:
            # Виданий токен завжди має правильну суму: це, найпевніше, не робочий ключ. Не мовчимо,
            # але й оцінку проєкту через нього не валимо.
            severity = Severity.LOW
            confidence = Confidence.LOW
        elif group.only_in_tests and not group.validated:
            # Тестові фікстури часто містять несправжні ключі. Не мовчимо, але й не панікуємо.
            severity = Severity.LOW
            tests_note = " Знайдено лише в тестових файлах — можливо, це несправжній ключ."
        ctx.add(
            detector.code,
            location=location,
            evidence=evidence,
            params={
                "kind": detector.label,
                "Kind": detector.label[:1].upper() + detector.label[1:],
                "file": hit.rel,
                "line": hit.line,
                "fingerprint": group.fingerprint,
                "length": hit.length,
                "places": _places(group),
                "count": group.place_count,
                "history_note": _history_note(group),
                "tests_note": tests_note,
                "check_note": _check_note(group),
                "entropy": f"{hit.entropy:.1f}",
                "name": hit.rel.rsplit("/", 1)[-1],
            },
            key=group.fingerprint,
            severity=severity,
            confidence=confidence,
            level=EvidenceLevel.CONFIRMED if group.validated else EvidenceLevel.DETECTED,
        )
