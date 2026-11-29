"""SBOM (Software Bill of Materials) у форматі CycloneDX 1.6, JSON.

SBOM — це «склад» програми: усі сторонні пакети з точними версіями, звідки вони і з якими
хешами. Фахівці завантажують його в Dependency-Track, Grype, Trivy тощо. Специфікація:
https://cyclonedx.org/docs/1.6/json/

Що НЕ потрапляє в SBOM: абсолютні шляхи на диску (лише назва папки проєкту), облікові дані з
адрес реєстрів (див. `safe_url`), знайдені секрети.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sec_auditor import __version__
from sec_auditor.code.inventory import Dependency, Inventory
from sec_auditor.code.osv import Advisory

SPEC_VERSION = "1.6"
_HASH_ALGS = {"sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}


def _component(dep: Dependency) -> dict[str, Any]:
    component: dict[str, Any] = {
        "type": "library",
        "bom-ref": dep.purl,
        "name": dep.name,
        "purl": dep.purl,
        "scope": "optional" if dep.dev else "required",
    }
    if dep.version:
        component["version"] = dep.version  # у CycloneDX 1.6 версія необов'язкова
    hashes = [
        {"alg": _HASH_ALGS[alg.lower()], "content": value}
        for alg, value in dep.hashes
        if alg.lower() in _HASH_ALGS and all(c in "0123456789abcdefABCDEF" for c in value)
    ]
    if hashes:
        # У CycloneDX кожен алгоритм — один раз; для пакетів з кількома wheel лишаємо перший.
        unique: dict[str, dict[str, str]] = {}
        for item in hashes:
            unique.setdefault(item["alg"], item)
        component["hashes"] = list(unique.values())
    if dep.source in ("git", "url") and dep.source_url:
        component["externalReferences"] = [
            {"type": "vcs" if dep.source == "git" else "distribution", "url": dep.source_url}
        ]
    properties = [{"name": "sec-auditor:manifest", "value": dep.manifest}]
    if not dep.version:
        # Точної версії немає: показуємо, як її записано (">=2.10", "git main"), — щоб було видно,
        # чому компонент без версії.
        spec = dep.spec or (
            f"{dep.source} (без закріпленої версії)" if dep.source != "registry" else ""
        )
        if spec:
            properties.append({"name": "sec-auditor:version-spec", "value": spec})
    if dep.direct is not None:
        properties.append({"name": "sec-auditor:direct", "value": str(dep.direct).lower()})
    if dep.install_script:
        properties.append({"name": "sec-auditor:install-script", "value": "true"})
    component["properties"] = properties
    return component


def build_sbom(
    inventory: Inventory,
    advisories: dict[tuple[str, str, str], list[Advisory]] | None = None,
    *,
    project_name: str | None = None,
) -> dict[str, Any]:
    deps = inventory.resolved()
    name = project_name or Path(inventory.root).name or "project"
    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "tools": {
                "components": [
                    {"type": "application", "name": "sec-auditor", "version": __version__}
                ]
            },
            "component": {"type": "application", "bom-ref": "project", "name": name},
        },
        "components": [_component(d) for d in [*deps, *inventory.unresolved()]],
    }
    vulns: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}
    for dep in deps:
        for advisory in (advisories or {}).get(dep.key, []):
            entry = by_id.get(advisory.id)
            if entry is None:
                entry = {
                    "bom-ref": f"vuln-{advisory.id}",
                    "id": advisory.id,
                    "source": {"name": "OSV", "url": advisory.url},
                    "description": advisory.summary,
                    "affects": [],
                }
                if advisory.aliases:
                    entry["references"] = [
                        {"id": alias, "source": {"name": "OSV"}} for alias in advisory.aliases
                    ]
                rating: dict[str, Any] = {"severity": advisory.severity.value}
                if advisory.cvss_vector:
                    from sec_auditor.scoring.cvss import base_score

                    rating.update(
                        method="CVSSv31"
                        if advisory.cvss_vector.startswith("CVSS:3.1")
                        else "CVSSv3",
                        vector=advisory.cvss_vector,
                        score=base_score(advisory.cvss_vector),
                    )
                entry["ratings"] = [rating]
                if advisory.fixed:
                    entry["recommendation"] = "Оновіть до версії з виправленням: " + ", ".join(
                        advisory.fixed[:5]
                    )
                by_id[advisory.id] = entry
                vulns.append(entry)
            entry["affects"].append({"ref": dep.purl})
    if vulns:
        bom["vulnerabilities"] = vulns
    return bom
