"""Відомі вразливості у версіях пакетів — за базою OSV (онлайн зі згоди або локальний знімок).

Одна знахідка — один пакет: у старого `lodash` може бути вісім записів, але виправлення одне —
оновити пакет до версії, у якій виправлено ВСІ. Рівень і CVSS знахідки — від найсерйознішої.
"""

from __future__ import annotations

from sec_auditor.checks.base import Check, register
from sec_auditor.checks.code import file_evidence
from sec_auditor.code.inventory import Dependency, Ecosystem
from sec_auditor.code.osv import Advisory
from sec_auditor.code.versions import VersionError, compare
from sec_auditor.core.errors import CheckSkipped
from sec_auditor.engine.context import CheckContext
from sec_auditor.models import Category, Evidence, EvidenceLevel, Severity
from sec_auditor.scoring.cvss import base_score
from sec_auditor.targets import TargetKind


def _rank(advisory: Advisory) -> tuple[int, float]:
    score = base_score(advisory.cvss_vector) if advisory.cvss_vector else 0.0
    return advisory.severity.rank, score


def _pick(ecosystem: Ecosystem, versions: list[str], *, highest: bool) -> str:
    """Найменша (або найбільша) версія зі списку; некоректні порівняння пропускаються."""
    best = versions[0]
    for version in versions[1:]:
        try:
            order = compare(ecosystem, version, best)
        except VersionError:
            continue
        if (order > 0) if highest else (order < 0):
            best = version
    return best


def fix_version(dep: Dependency, advisories: list[Advisory]) -> tuple[str | None, int]:
    """Найменша версія, у якій виправлено ВСІ записи, і скільки записів виправлення не мають."""
    current = dep.version or ""
    needed: list[str] = []
    unfixed = 0
    for advisory in advisories:
        candidates = []
        for version in advisory.fixed:
            try:
                if compare(dep.ecosystem, version, current) > 0:
                    candidates.append(version)
            except VersionError:
                continue
        if candidates:
            # Для цього запису досить найменшої з новіших версій (гілки 1.x і 2.x мають свої).
            needed.append(_pick(dep.ecosystem, candidates, highest=False))
        else:
            unfixed += 1
    if not needed:
        return None, unfixed
    return _pick(dep.ecosystem, needed, highest=True), unfixed


def upgrade_command(dep: Dependency, version: str | None, lock_kinds: set[str]) -> str:
    """Команда оновлення для екосистеми — підказка людині; сама програма нічого не виконує."""
    name, v = dep.name, version
    eco = dep.ecosystem
    if eco is Ecosystem.PYPI:
        if "uv.lock" in lock_kinds:
            return f"uv lock --upgrade-package {name}" + (f"=={v}" if v else "")
        if "poetry.lock" in lock_kinds:
            return f'poetry add "{name}>={v}"' if v else f"poetry update {name}"
        if "Pipfile.lock" in lock_kinds:
            return f"pipenv update {name}"
        if v:
            return f'pip install --upgrade "{name}>={v}"  # і змініть версію в requirements.txt'
        return f"pip install --upgrade {name}"
    if eco is Ecosystem.NPM:
        if "yarn.lock" in lock_kinds:
            return f"yarn up {name}@{v}" if v else f"yarn up {name}"
        if "pnpm-lock.yaml" in lock_kinds:
            return f"pnpm update {name}@{v}" if v else f"pnpm update {name}"
        return f"npm install {name}@{v}" if v else f"npm update {name}"
    if eco is Ecosystem.GO:
        return f"go get {name}@v{v.lstrip('v')} && go mod tidy" if v else f"go get -u {name}"
    if eco is Ecosystem.CARGO:
        return f"cargo update -p {name} --precise {v}" if v else f"cargo update -p {name}"
    if eco is Ecosystem.RUBYGEMS:
        return f"bundle update {name}"
    if eco is Ecosystem.PACKAGIST:
        return f"composer require {name}:^{v}" if v else f"composer update {name}"
    return f"змініть <version> для {name} у pom.xml на {v}" if v else f"оновіть {name} у pom.xml"


def _ids(advisories: list[Advisory], limit: int = 8) -> str:
    labels = [a.label for a in advisories]
    shown = ", ".join(labels[:limit])
    return shown + (f" і ще {len(labels) - limit}" if len(labels) > limit else "")


@register
class KnownVulnerabilitiesCheck(Check):
    id = "code.vulns"
    name = "Відомі вразливості пакетів (база OSV)"
    category = Category.CODE
    severity = Severity.CRITICAL
    target_kinds = frozenset({TargetKind.CODE})
    description = "чи є у ваших версіях пакетів відомі вразливості (CVE, GHSA) або шкідливий код"
    why_safe = (
        "Код не запускаю. Онлайн — лише зі згоди, і в OSV.dev ідуть тільки назви й версії пакетів; "
        "офлайн — шукаю в локальному знімку бази, без мережі."
    )
    codes = ("CODE-VULN", "CODE-VULN-MALICIOUS", "CODE-DEP-UNMAINTAINED")
    timeout_s = 300.0

    async def run(self, ctx: CheckContext) -> None:
        env = ctx.code
        source = env.vuln_source
        if source is None:
            raise CheckSkipped(env.settings.vulns_reason)
        inventory = await env.inventory()
        deps = [d for d in inventory.resolved() if d.source == "registry"]
        loose = sorted(
            {d.name for d in inventory.dependencies if not d.version and d.source == "registry"}
            - {d.name for d in deps}
        )
        if loose:
            ctx.limit(
                f"Не звірено з базою пакети без точної версії (немає lock-файлу), {len(loose)}: "
                + ", ".join(loose[:8])
            )
        if not deps:
            ctx.ok("Пакетів з точними версіями немає — звіряти з базою вразливостей нічого")
            return
        ctx.step(f"Звіряю пакети з базою ({len(deps)}): {source.label}")
        result = await env.vulns()
        if result is None:  # неможливо: джерело перевірено вище; для типізації
            raise CheckSkipped(env.settings.vulns_reason)
        for note in result.limits:
            ctx.limit(note)
        if result.approximate:
            ctx.limit(
                "Для " + ", ".join(sorted(result.approximate)) + " офлайн-порівняння версій "
                "спрощене — сумнівні випадки перевірте онлайн-режимом"
            )
        lock_kinds = {m.kind for m in inventory.manifests if m.is_lock}
        lock_paths = {m.path for m in inventory.manifests if m.is_lock}
        vulnerable = 0
        for dep in deps:
            advisories = result.advisories.get(dep.key) or []
            if advisories:
                vulnerable += 1
                pinned = dep.manifest in lock_paths or dep.spec.startswith(("==", "="))
                exact = pinned and dep.ecosystem.value not in result.approximate
                self._report(ctx, dep, advisories, lock_kinds, source.label, exact=exact)
        if vulnerable == 0:
            ctx.ok(
                f"У {result.checked} перевірених пакетах відомих вразливостей не знайдено ({source.label})"
            )

    def _report(
        self,
        ctx: CheckContext,
        dep: Dependency,
        advisories: list[Advisory],
        lock_kinds: set[str],
        label: str,
        *,
        exact: bool,
    ) -> None:
        location = f"{dep.manifest}:{dep.line}" if dep.line else dep.manifest
        base = {
            "package": dep.name,
            "version": dep.version or "",
            "ecosystem": dep.ecosystem.value,
            "manifest": dep.manifest,
            "dev": " (лише для розробки)" if dep.dev else "",
        }
        from_file = file_evidence(
            location,
            f"{dep.display} ({dep.ecosystem.value}) — "
            + ("точна версія" if exact else "версія з маніфесту, порівняння спрощене"),
        )
        malicious = [a for a in advisories if a.malicious]
        unmaintained = [a for a in advisories if a.unmaintained and not a.malicious]
        real = [a for a in advisories if not a.malicious and not a.unmaintained]
        if malicious:
            ctx.add(
                "CODE-VULN-MALICIOUS",
                location=location,
                evidence=[from_file, Evidence(source="osv", summary=f"{label}: {_ids(malicious)}")],
                params={**base, "ids": _ids(malicious), "url": malicious[0].url},
                key=f"{dep.ecosystem.value}:{dep.name}:malicious",
            )
        if unmaintained:
            ctx.add(
                "CODE-DEP-UNMAINTAINED",
                location=location,
                evidence=[
                    from_file,
                    Evidence(source="osv", summary=f"{label}: {_ids(unmaintained)}"),
                ],
                params={
                    **base,
                    "ids": _ids(unmaintained),
                    "summary": unmaintained[0].summary or "—",
                },
                key=f"{dep.ecosystem.value}:{dep.name}:unmaintained",
            )
        if not real:
            return
        real.sort(key=_rank, reverse=True)
        worst = real[0]
        version, unfixed = fix_version(dep, real)
        if version is not None:
            fix_text = f"Оновіть {dep.name} до версії {version} або новішої"
            if unfixed:
                fix_text += f" (для {unfixed} із {len(real)} записів виправленої версії поки немає)"
            fix_text += "."
        else:
            fix_text = (
                f"Виправленої версії {dep.name} поки немає. Перевірте за посиланням, чи "
                "використовуєте вразливу функцію; якщо так — обмежте її або замініть пакет."
            )
        ctx.add(
            "CODE-VULN",
            location=location,
            evidence=[
                from_file,
                Evidence(
                    source="osv",
                    summary=f"{label}: {_ids(real)}; найсерйозніша — {worst.label} ({worst.severity_source})",
                    data={"ids": [a.id for a in real][:50]},
                ),
            ],
            params={
                **base,
                "count": len(real),
                "ids": _ids(real),
                "worst": worst.label,
                "worst_summary": worst.summary or "опис — за посиланням",
                "severity_source": worst.severity_source,
                "fix_version": version or "немає",
                "fix_text": fix_text,
                "command": upgrade_command(dep, version, lock_kinds),
                "url": worst.url,
            },
            key=f"{dep.ecosystem.value}:{dep.name}:{dep.version}",
            cvss_vector=worst.cvss_vector,
            severity=None if worst.cvss_vector else worst.severity,
            # Точна версія (lock-файл або «==») + збіг у базі = два незалежні джерела. Інакше
            # (спрощене офлайн-порівняння для Maven, RubyGems, Packagist) — «Виявлено».
            level=EvidenceLevel.CONFIRMED if exact else EvidenceLevel.DETECTED,
        )
