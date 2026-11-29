"""Збирає склад залежностей проєкту з усіх знайдених маніфестів і lock-файлів.

Файл, який не вдалося розібрати, не зупиняє перевірку: він потрапляє в `Inventory.problems`, а у
звіті — у розділ «Що не вдалося перевірити».
"""

from __future__ import annotations

import tomllib
from collections.abc import Callable
from pathlib import PurePosixPath

import yaml

from sec_auditor.code import parsers_js, parsers_other, parsers_python
from sec_auditor.code.files import ProjectFile, ProjectTree
from sec_auditor.code.inventory import Dependency, Ecosystem, Inventory, Manifest

Parser = Callable[[str, str], tuple[Manifest, list[Dependency]]]

# Точні назви файлів → розбирач.
BY_NAME: dict[str, Parser] = {
    "pipfile.lock": parsers_python.parse_pipfile_lock,
    "pipfile": parsers_python.parse_pipfile,
    "poetry.lock": parsers_python.parse_poetry_lock,
    "uv.lock": parsers_python.parse_uv_lock,
    "pyproject.toml": parsers_python.parse_pyproject,
    "package.json": parsers_js.parse_package_json,
    "package-lock.json": parsers_js.parse_package_lock,
    "npm-shrinkwrap.json": parsers_js.parse_package_lock,
    "yarn.lock": parsers_js.parse_yarn_lock,
    "pnpm-lock.yaml": parsers_js.parse_pnpm_lock,
    "go.mod": parsers_other.parse_go_mod,
    "cargo.lock": parsers_other.parse_cargo_lock,
    "cargo.toml": parsers_other.parse_cargo_toml,
    "pom.xml": parsers_other.parse_pom,
    "gemfile.lock": parsers_other.parse_gemfile_lock,
    "gemfile": parsers_other.parse_gemfile,
    "composer.lock": parsers_other.parse_composer_lock,
    "composer.json": parsers_other.parse_composer_json,
}
# Які lock-файли «закривають» маніфест у тій самій теці (для перевірки «немає lock-файлу»).
LOCKS_FOR: dict[str, tuple[str, ...]] = {
    "pyproject.toml": ("poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock", "requirements.txt"),
    "pipfile": ("pipfile.lock",),
    "package.json": (
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lockb",
        "bun.lock",
    ),
    "cargo.toml": ("cargo.lock",),
    "gemfile": ("gemfile.lock",),
    "composer.json": ("composer.lock",),
    "go.mod": ("go.sum",),
}


def is_requirements(file: ProjectFile) -> bool:
    """requirements.txt, requirements-dev.txt, dev-requirements.txt, requirements/base.txt."""
    name = file.name.lower()
    if not name.endswith(".txt"):
        return False
    parent = PurePosixPath(file.rel).parent.name.lower()
    return (
        name.startswith("requirements")
        or name.endswith(("-requirements.txt", "_requirements.txt"))
        or parent == "requirements"
    )


def build_inventory(tree: ProjectTree) -> Inventory:
    inventory = Inventory(root=str(tree.root))
    go_sums: dict[str, set[tuple[str, str]]] = {}
    for file in tree.files():
        tree.check_stop()
        name = file.name.lower()
        parser = BY_NAME.get(name)
        if parser is None and is_requirements(file):
            parser = parsers_python.parse_requirements
        special = name in (".npmrc", ".yarnrc.yml", "go.sum")
        if parser is None and not special:
            continue
        text = tree.read_text(file)
        if text is None:
            inventory.problems.append(f"{file.rel}: файл завеликий або не текстовий — пропущено")
            continue
        try:
            if name == "go.sum":
                go_sums[str(PurePosixPath(file.rel).parent)] = parsers_other.parse_go_sum(text)
                continue
            if name == ".npmrc":
                inventory.manifests.append(parsers_js.parse_npmrc(text, file.rel))
                continue
            if name == ".yarnrc.yml":
                inventory.manifests.append(parsers_js.parse_yarnrc(text, file.rel))
                continue
            if parser is None:  # special-файли оброблено вище; для типізації
                continue
            manifest, deps = parser(text, file.rel)
        except (RecursionError, MemoryError):
            # Бомба вкладеності чи пам'яті: цей файл — «помилка», решта перевірки йде далі.
            inventory.problems.append(
                f"{file.rel}: надто глибока вкладеність або завеликий — не розібрано"
            )
            continue
        except (ValueError, tomllib.TOMLDecodeError, yaml.YAMLError) as exc:
            inventory.problems.append(f"{file.rel}: не вдалося розібрати ({_short(exc)})")
            continue
        except Exception as exc:  # зламаний файл не повинен зупинити розбір решти
            inventory.problems.append(f"{file.rel}: не вдалося розібрати ({type(exc).__name__})")
            continue
        inventory.manifests.append(manifest)
        inventory.dependencies.extend(deps)
    _apply_go_sums(inventory, go_sums)
    return inventory


def _apply_go_sums(inventory: Inventory, go_sums: dict[str, set[tuple[str, str]]]) -> None:
    for manifest in inventory.manifests:
        if manifest.kind != "go.mod":
            continue
        folder = str(PurePosixPath(manifest.path).parent)
        sums = go_sums.get(folder)
        deps = [
            d
            for d in inventory.dependencies
            if d.manifest == manifest.path and d.source == "registry"
        ]
        for dep in deps:
            if sums is not None and (dep.name, dep.version or "") in sums:
                dep.hashes = [("h1", "go.sum")]  # сам хеш не потрібен: важливо, що він є
        manifest.unhashed = sum(1 for d in deps if not d.hashes)


def missing_locks(inventory: Inventory, tree: ProjectTree) -> list[Manifest]:
    """Маніфести без lock-файлу поруч (і без інших lock-файлів тієї ж екосистеми в теці)."""
    present = {f.rel.lower() for f in tree.files()}
    result: list[Manifest] = []
    for manifest in inventory.manifests:
        name = PurePosixPath(manifest.path).name.lower()
        locks = LOCKS_FOR.get(name)
        if not locks:
            continue
        folder = PurePosixPath(manifest.path.lower()).parent
        if any(str(folder / lock).removeprefix("./") in present for lock in locks):
            continue
        deps = [d for d in inventory.dependencies if d.manifest == manifest.path]
        if name == "pyproject.toml" and not deps:
            continue  # проєкт без залежностей (або лише інструменти) — lock-файл не потрібен
        if name == "go.mod" and not deps:
            continue
        if name in ("package.json",) and not deps:
            continue
        result.append(manifest)
    return result


def summary(inventory: Inventory) -> dict[str, int]:
    """Кількість пакетів з точними версіями за екосистемами — для «Що вже добре»."""
    counts: dict[str, int] = {}
    for dep in inventory.resolved():
        counts[dep.ecosystem.value] = counts.get(dep.ecosystem.value, 0) + 1
    return counts


def _short(exc: Exception) -> str:
    """Опис помилки розбору БЕЗ тексту винятку: він може процитувати рядок файлу (а там —
    пароль; маскування коротких паролів не гарантує). Лише тип і, якщо відомо, рядок."""
    line = getattr(exc, "lineno", None)
    mark = getattr(exc, "problem_mark", None)
    if line is None and mark is not None:
        line = getattr(mark, "line", -1) + 1
    where = f", рядок {line}" if isinstance(line, int) and line > 0 else ""
    if type(exc).__module__.startswith("sec_auditor."):
        return str(exc)[:200]  # наші власні пояснення (UnsafeXml, UnsafeYaml) — без вмісту файлу
    return f"{type(exc).__name__}{where}"


__all__ = ["Ecosystem", "build_inventory", "missing_locks", "summary"]
