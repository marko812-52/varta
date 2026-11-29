"""«Гігієна» залежностей: не вразливості в конкретних версіях, а звички, через які вони з'являються.

* немає lock-файлу → щоразу встановлюються різні версії, зокрема щойно зламані;
* версії не закріплено → те саме для requirements.txt і pom.xml;
* немає хешів цілісності → підмінений пакет встановиться без помилки;
* залежності з git чи за адресою → обходять реєстр і його перевірки, гілка може змінитися;
* HTTP-реєстр, `--trusted-host`, `strict-ssl=false` → пакети можна підмінити в мережі;
* `--extra-index-url` → «dependency confusion»: pip бере найвищу версію з УСІХ індексів;
* npm-скрипти встановлення → чужий код виконується на вашому комп'ютері під час `npm install`;
* застарілі пакети (`deprecated` у lock-файлі).

Кожна функція повертає `Issue` — дані для знахідки; текст знахідки — у каталозі шаблонів.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

from sec_auditor.code.deps import missing_locks
from sec_auditor.code.files import ProjectTree
from sec_auditor.code.inventory import Dependency, Ecosystem, Inventory

LOCK_HINTS = {
    "pyproject.toml": "uv lock (uv.lock) або poetry lock (poetry.lock)",
    "pipfile": "pipenv lock (Pipfile.lock)",
    "package.json": "npm install (package-lock.json), yarn чи pnpm install",
    "cargo.toml": "cargo generate-lockfile (Cargo.lock)",
    "gemfile": "bundle lock (Gemfile.lock)",
    "composer.json": "composer update --lock (composer.lock)",
    "go.mod": "go mod tidy (go.sum)",
}


@dataclass
class Issue:
    code: str
    location: str
    params: dict[str, Any]
    summary: str  # доказ людською мовою: що саме знайдено і де
    key: str = ""  # розрізняє однакові знахідки в одному файлі
    extra: dict[str, Any] = field(default_factory=dict)


def _names(items: list[str], limit: int = 8) -> str:
    shown = ", ".join(items[:limit])
    return shown + (f" і ще {len(items) - limit}" if len(items) > limit else "")


def analyze(inventory: Inventory, tree: ProjectTree) -> list[Issue]:
    issues: list[Issue] = []
    no_lock = _no_lock(inventory, tree)
    issues += no_lock
    issues += _unpinned(inventory)
    # go.mod без go.sum — одна причина, одна знахідка (NO-LOCK), без окремого «немає хешів».
    issues += _integrity(inventory, skip={i.location for i in no_lock})
    issues += _vcs(inventory)
    issues += _registries(inventory)
    issues += _install_scripts(inventory)
    issues += _deprecated(inventory)
    return issues


def _no_lock(inventory: Inventory, tree: ProjectTree) -> list[Issue]:
    result = []
    for manifest in missing_locks(inventory, tree):
        name = PurePosixPath(manifest.path).name
        lock = "go.sum" if name.lower() == "go.mod" else "lock-файлу"
        result.append(
            Issue(
                code="CODE-DEP-NO-LOCK",
                location=manifest.path,
                params={
                    "manifest": manifest.path,
                    "lock": lock,
                    "hint": LOCK_HINTS.get(name.lower(), "менеджер пакетів"),
                },
                summary=f"{manifest.path}: поруч немає {lock}",
            )
        )
    return result


def _unpinned(inventory: Inventory) -> list[Issue]:
    result = []
    python_locks = {
        str(PurePosixPath(m.path).parent)
        for m in inventory.manifests
        if m.is_lock and m.ecosystem is Ecosystem.PYPI
    }
    for manifest in inventory.manifests:
        if manifest.kind not in ("requirements.txt", "pom.xml") or not manifest.unpinned:
            continue
        if (
            manifest.kind == "requirements.txt"
            and str(PurePosixPath(manifest.path).parent) in python_locks
        ):
            continue  # точні версії вже є в lock-файлі поруч
        result.append(
            Issue(
                code="CODE-DEP-UNPINNED",
                location=manifest.path,
                params={
                    "manifest": manifest.path,
                    "count": len(manifest.unpinned),
                    "packages": _names(manifest.unpinned),
                },
                summary=f"{manifest.path}: без точної версії — {_names(manifest.unpinned)}",
            )
        )
    return result


def _integrity(inventory: Inventory, *, skip: Collection[str] = ()) -> list[Issue]:
    result = []
    for manifest in inventory.manifests:
        if manifest.path in skip:
            continue
        deps = [d for d in inventory.dependencies if d.manifest == manifest.path]
        if manifest.kind == "requirements.txt":
            pinned = [d for d in deps if d.source == "registry" and d.version]
            if pinned and not manifest.has_hash_mode:
                result.append(
                    Issue(
                        code="CODE-DEP-NO-HASHES",
                        location=manifest.path,
                        params={"manifest": manifest.path, "count": len(pinned)},
                        summary=f"{manifest.path}: закріплено пакетів — {len(pinned)}, жодного --hash",
                    )
                )
                continue
        if manifest.unhashed and (
            manifest.is_lock or manifest.has_hash_mode or manifest.kind == "go.mod"
        ):
            total = sum(1 for d in deps if d.source == "registry" and d.version)
            result.append(
                Issue(
                    code="CODE-DEP-INTEGRITY-MISSING",
                    location=manifest.path,
                    params={"manifest": manifest.path, "count": manifest.unhashed, "total": total},
                    summary=f"{manifest.path}: без хешу цілісності — {manifest.unhashed} з {total}",
                )
            )
    return result


def _vcs(inventory: Inventory) -> list[Issue]:
    lock_paths = {m.path for m in inventory.manifests if m.is_lock}
    by_package: dict[tuple[str, str], list[Dependency]] = {}
    for dep in inventory.dependencies:
        if dep.source in ("git", "url"):
            by_package.setdefault((dep.ecosystem.value, dep.name), []).append(dep)
    result = []
    for (_, name), deps in sorted(by_package.items()):
        # Lock-файл закріплює коміт, навіть якщо в маніфесті — гілка: оцінюємо за ним.
        locked = [d for d in deps if d.manifest in lock_paths]
        chosen = locked or deps
        # Архів за адресою не «рухається» сам; git-залежність безпечна лише з комітом.
        git_pinned = any(d.pinned_ref for d in chosen if d.source == "git")
        pinned = git_pinned or all(d.source == "url" for d in chosen)
        dep = chosen[0]
        code = "CODE-DEP-VCS" if pinned else "CODE-DEP-VCS-UNPINNED"
        where = dep.source_url or dep.spec or dep.source
        result.append(
            Issue(
                code=code,
                location=f"{dep.manifest}{f':{dep.line}' if dep.line else ''}",
                params={
                    "package": name,
                    "manifest": dep.manifest,
                    "source": "git" if dep.source == "git" else "адресою",
                    "url": where,
                },
                summary=f"{name}: встановлюється з {where} ({dep.manifest})",
                key=name,
            )
        )
    return result


def _registries(inventory: Inventory) -> list[Issue]:
    result = []
    seen: set[tuple[str, str]] = set()
    for manifest in inventory.manifests:
        for ref in manifest.registries:
            location = f"{ref.manifest}{f':{ref.line}' if ref.line else ''}"
            candidates = []
            if ref.url.lower().startswith("http://"):
                candidates.append("CODE-DEP-HTTP-REGISTRY")
            if ref.option == "extra-index-url":
                candidates.append("CODE-DEP-EXTRA-INDEX")
            if ref.insecure_tls:
                candidates.append("CODE-DEP-TLS-OFF")
            for code in candidates:
                if (code, ref.url) in seen:
                    continue
                seen.add((code, ref.url))
                result.append(
                    Issue(
                        code=code,
                        location=location,
                        params={
                            "url": ref.url.removeprefix("//"),
                            "manifest": ref.manifest,
                            "option": ref.option,
                        },
                        summary=f"{location}: {ref.option} {ref.url.removeprefix('//')}",
                        key=ref.url,
                    )
                )
    return result


def _install_scripts(inventory: Inventory) -> list[Issue]:
    result = []
    names = sorted({d.name for d in inventory.dependencies if d.install_script})
    if names:
        manifests = sorted({d.manifest for d in inventory.dependencies if d.install_script})
        result.append(
            Issue(
                code="CODE-DEP-INSTALL-SCRIPTS",
                location=manifests[0],
                params={
                    "count": len(names),
                    "packages": _names(names),
                    "manifest": ", ".join(manifests),
                },
                summary=f"Пакети зі скриптами встановлення ({len(names)}): {_names(names)}",
            )
        )
    for manifest in inventory.manifests:
        if manifest.install_scripts:
            scripts = ", ".join(sorted(manifest.install_scripts))
            result.append(
                Issue(
                    code="CODE-DEP-OWN-SCRIPTS",
                    location=manifest.path,
                    params={"manifest": manifest.path, "scripts": scripts},
                    summary=f"{manifest.path}: власні скрипти встановлення ({scripts})",
                )
            )
    return result


def _deprecated(inventory: Inventory) -> list[Issue]:
    result = []
    seen: set[str] = set()
    for dep in inventory.dependencies:
        if not dep.deprecated or dep.name in seen:
            continue
        seen.add(dep.name)
        message = dep.deprecated.replace("\n", " ")[:200]
        result.append(
            Issue(
                code="CODE-DEP-DEPRECATED",
                location=dep.manifest,
                params={"package": dep.name, "version": dep.version or "", "message": message},
                summary=f"{dep.display}: реєстр позначив пакет застарілим",
                key=dep.name,
            )
        )
    return result
