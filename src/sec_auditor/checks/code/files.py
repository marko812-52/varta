"""Файли, яким не місце в git (.env, ключі, облікові дані), і чи захищає їх .gitignore."""

from __future__ import annotations

import asyncio
from pathlib import PurePosixPath

from sec_auditor.checks.base import Check, register
from sec_auditor.checks.code import file_evidence
from sec_auditor.code import git
from sec_auditor.code.secret_scan import sensitive_files, sensitive_label
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Evidence, Severity
from sec_auditor.targets import TargetKind


@register
class SecretFilesCheck(Check):
    id = "code.gitignore"
    name = "Файли з секретами і .gitignore"
    category = Category.CODE
    severity = Severity.HIGH
    target_kinds = frozenset({TargetKind.CODE})
    description = (
        "чи не потрапили в git файли .env, ключі й облікові дані і чи ігнорує їх .gitignore"
    )
    why_safe = "Лише читаю список файлів і `git ls-files` / `git check-ignore` / `git log` — нічого не змінюю."
    codes = ("CODE-SECRET-FILE-TRACKED", "CODE-SECRET-FILE-HISTORY", "CODE-GITIGNORE-MISSING")
    timeout_s = 180.0

    async def run(self, ctx: CheckContext) -> None:
        env = ctx.code
        root = env.root
        ctx.step("Шукаю файли .env, ключі й облікові дані")
        found = await asyncio.to_thread(sensitive_files, env.tree)
        if not await asyncio.to_thread(git.is_repo, root):
            if found:
                names = ", ".join(rel for rel, _ in found[:6])
                ctx.limit(
                    f"Папка не є git-репозиторієм — не перевіряю, чи потрапляють у git: {names}"
                )
            else:
                ctx.ok("Файлів .env, ключів чи облікових даних у папці немає")
            return
        try:
            tracked, ignored, added = await asyncio.gather(
                asyncio.to_thread(git.tracked_files, root),
                asyncio.to_thread(git.ignored, root, [rel for rel, _ in found]),
                asyncio.to_thread(git.added_paths, root, max_commits=env.settings.max_commits)
                if env.settings.history
                else asyncio.sleep(0, {}),
            )
        except git.GitUnavailable as exc:
            ctx.limit(f"git не відповів — перевірку .gitignore пропущено: {exc}")
            return
        has_gitignore = env.tree.has(".gitignore")
        for rel, label in found:
            if rel in tracked:
                ctx.add(
                    "CODE-SECRET-FILE-TRACKED",
                    location=rel,
                    evidence=[
                        file_evidence(rel, f"{label}: файл є в папці"),
                        Evidence(source="git:ls-files", summary=f"git відстежує {rel}"),
                    ],
                    params={"file": rel, "label": label, "name": PurePosixPath(rel).name},
                    key=rel,
                )
            elif rel not in ignored:
                ctx.add(
                    "CODE-GITIGNORE-MISSING",
                    location=rel,
                    evidence=[
                        file_evidence(rel, f"{label}: файл є, git його не ігнорує"),
                        Evidence(
                            source="git:check-ignore",
                            summary=f"жодне правило .gitignore не покриває {rel}",
                        ),
                    ],
                    params={
                        "file": rel,
                        "label": label,
                        "name": PurePosixPath(rel).name,
                        "gitignore": ""
                        if has_gitignore
                        else " У корені проєкту немає файлу .gitignore.",
                    },
                    key=rel,
                )
        present = {rel for rel, _ in found}
        for rel, commit in sorted(added.items()):
            if rel in present or rel in tracked:
                continue
            name = PurePosixPath(rel).name
            history_label = sensitive_label(name)
            # Розширення .pem/.key буває і в сертифікатів; приватні ключі в історії знайде
            # пошук секретів за вмістом, тож тут — лише однозначні назви.
            if history_label is None or name.lower().endswith((".pem", ".key", ".crt")):
                continue
            ctx.add(
                "CODE-SECRET-FILE-HISTORY",
                location=f"{rel} (коміт {commit[:10]})",
                evidence=[
                    Evidence(
                        source=f"git:{commit[:12]}",
                        summary=f"{history_label} {rel} додано в коміті {commit[:10]}",
                    )
                ],
                params={"file": rel, "label": history_label, "name": name, "commit": commit[:10]},
                key=rel,
            )
        if not found:
            ctx.ok("Файлів .env, ключів чи облікових даних у папці немає")
        elif all(rel in ignored for rel, _ in found):
            ctx.ok(
                "Усі файли з секретами (.env тощо) ігноруються .gitignore і не відстежуються git"
            )
