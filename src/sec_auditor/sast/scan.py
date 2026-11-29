"""Обхід файлів проєкту для SAST та IaC: що перевіряти, чим, і що пропустити (з приміткою)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from sec_auditor.code.files import ProjectTree
from sec_auditor.code.safe_yaml import UnsafeYaml
from sec_auditor.sast import iac, lexical
from sec_auditor.sast.common import FileStats, Hit, Ignores, looks_generated, skip_reason
from sec_auditor.sast.hcl import HclError
from sec_auditor.sast.python_engine import PythonParseError, scan_python
from sec_auditor.sast.rules import Rule

MAX_CODE_FILES = 20_000


@dataclass
class ScanResult:
    hits: list[Hit] = field(default_factory=list)
    stats: FileStats = field(default_factory=FileStats)


def _apply_ignores(hits: list[Hit], text: str, rel: str, stats: FileStats) -> list[Hit]:
    if "sec-auditor" not in text:
        return hits
    ignores = Ignores.parse(text.splitlines())
    for line in ignores.without_reason:
        stats.ignore_without_reason.append(f"{rel}:{line}")
    kept = []
    for hit in hits:
        if ignores.covers(hit):
            stats.suppressed += 1
        else:
            kept.append(hit)
    return kept


def scan_sources(
    tree: ProjectTree,
    rules: Sequence[Rule],
    *,
    stop: Callable[[], None],
    baseline: frozenset[str] = frozenset(),
) -> ScanResult:
    """SAST: Python (ast) і лексичні мови."""
    result = ScanResult()
    stats = result.stats
    py_rules = [r for r in rules if r.spec.engine == "python-ast"]
    lex_rules = [r for r in rules if r.spec.engine == "lexical"]
    for file in tree.files():
        stop()
        language = (
            "python"
            if file.rel.lower().endswith((".py", ".pyw"))
            else lexical.language_of(file.rel)
        )
        if language is None:
            continue
        reason = skip_reason(file.rel)
        if reason:
            if reason == "tests":
                stats.skipped_tests += 1
            else:
                stats.skipped_generated += 1
            continue
        if stats.files >= MAX_CODE_FILES:
            stats.errors.append(f"перевірено перші {MAX_CODE_FILES} файлів коду — решту пропущено")
            break
        text = tree.read_text(file)
        if text is None:
            stats.unreadable += 1
            continue
        if looks_generated(text):
            stats.skipped_generated += 1
            continue
        try:
            if language == "python":
                hits = scan_python(text, file.rel, py_rules)
            else:
                if len(text) > lexical.MAX_SOURCE:
                    stats.errors.append(
                        f"{file.rel}: завеликий для лексичного розбору — не перевірено"
                    )
                    continue
                hits = lexical.scan_lexical(text, file.rel, language, lex_rules)
        except PythonParseError as exc:
            stats.errors.append(f"{file.rel}: {exc}")
            continue
        except (RecursionError, MemoryError) as exc:
            stats.errors.append(f"{file.rel}: {type(exc).__name__} — не перевірено")
            continue
        stats.files += 1
        stats.languages[language] = stats.languages.get(language, 0) + 1
        result.hits.extend(_finish(_apply_ignores(hits, text, file.rel, stats), baseline, stats))
    return result


def scan_infrastructure(
    tree: ProjectTree,
    rules: Sequence[Rule],
    *,
    stop: Callable[[], None],
    baseline: frozenset[str] = frozenset(),
) -> ScanResult:
    """IaC: Dockerfile, compose, Kubernetes, Terraform, GitHub Actions, nginx/Apache."""
    result = ScanResult()
    stats = result.stats
    ids_by_kind: dict[str, set[str]] = {}
    for rule in rules:
        if rule.spec.engine == "iac":
            ids_by_kind.setdefault(rule.language, set()).add(rule.id)
    # nginx і Apache мають спільні правила (IAC-WEBSRV-*): мова в YAML — «nginx», діють для обох.
    ids_by_kind["apache"] = ids_by_kind.get("apache", set()) | ids_by_kind.get("nginx", set())
    for file in tree.files():
        stop()
        reason = skip_reason(file.rel)
        quick = iac.kind_of(file.rel)
        maybe_k8s = file.rel.lower().endswith((".yml", ".yaml")) and quick is None
        maybe_conf = file.rel.lower().endswith(".conf") and quick is None
        if quick is None and not maybe_k8s and not maybe_conf:
            continue
        if reason == "tests":
            stats.skipped_tests += 1
            continue
        text = tree.read_text(file)
        if text is None:
            stats.unreadable += 1
            continue
        kind = quick or iac.kind_of(file.rel, text[:20_000])
        if kind is None or kind not in ids_by_kind:
            continue
        try:
            hits = iac.scan_iac(text, file.rel, kind, ids_by_kind[kind])
        except (UnsafeYaml, HclError) as exc:
            stats.errors.append(f"{file.rel}: {exc}")
            continue
        except Exception as exc:  # зламаний YAML/HCL — помилка файлу, решта перевіряється далі
            stats.errors.append(f"{file.rel}: {type(exc).__name__} під час розбору — не перевірено")
            continue
        stats.files += 1
        stats.languages[kind] = stats.languages.get(kind, 0) + 1
        result.hits.extend(_finish(_apply_ignores(hits, text, file.rel, stats), baseline, stats))
    return result


def _finish(hits: list[Hit], baseline: frozenset[str], stats: FileStats) -> list[Hit]:
    if not baseline:
        return hits
    kept = [h for h in hits if h.stable_id not in baseline]
    stats.baseline_hidden += len(hits) - len(kept)
    return kept
