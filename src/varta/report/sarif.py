"""SARIF 2.1.0 для вручну обраного звіту. Без сирих доказів, коду й текстів зі звіту."""

from __future__ import annotations

import re
import unicodedata
from typing import Any
from urllib.parse import quote

from varta import __version__
from varta.knowledge.catalog import builtin_catalog
from varta.models import Category, Finding, ScanReport, Severity

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _source_location(location: str) -> dict[str, Any] | None:
    """Дозволено лише відносний шлях і необов'язковий номер рядка."""
    if not location or len(location) > 1024 or location != location.strip():
        return None
    path, _, line = location.rpartition(":")
    if ":" not in location:
        path, line = location, ""
    elif not re.fullmatch(r"[1-9][0-9]{0,7}", line):
        return None
    path = path.replace("\\", "/")
    if (
        any(c in path for c in ':?#%<>|*"')
        or any(unicodedata.category(c).startswith("C") for c in path)
        or any(part in ("", ".", "..") or part.endswith((" ", ".")) for part in path.split("/"))
        or " (" in path
    ):
        return None
    physical: dict[str, Any] = {"artifactLocation": {"uri": quote(path, safe="/")}}
    if line:
        physical["region"] = {"startLine": int(line)}
    return {"physicalLocation": physical}


def _rule(finding: Finding) -> tuple[str, str]:
    template = builtin_catalog().templates.get(finding.code)
    if not template:
        return "VARTA-" + finding.category.name, finding.category.label
    # Підстановка імені проєкту, хоста, бібліотеки та інших значень заборонена.
    title = template.title if "{" not in template.title else finding.category.label
    return finding.code, title


def sarif(report: ScanReport, *, include_paths: bool = False) -> dict[str, Any]:
    rules: dict[str, int] = {}
    descriptors: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    paths = 0
    for index, finding in enumerate(report.all_findings(), 1):
        code, title = _rule(finding)
        if code not in rules:
            rules[code] = len(descriptors)
            descriptors.append({"id": code, "shortDescription": {"text": title}})
        row: dict[str, Any] = {
            "ruleId": code,
            "ruleIndex": rules[code],
            "level": _LEVEL[finding.severity],
            "message": {"text": f"{title} · {code} · #{index}"},
            "properties": {
                "reportIndex": index,
                "severity": finding.severity.value,
                "confidence": finding.confidence.value,
                "evidenceLevel": finding.evidence_level.value,
                "category": finding.category.value,
            },
        }
        if include_paths and report.is_code and finding.category is Category.CODE:
            location = _source_location(finding.location)
            if location:
                row["locations"] = [location]
                paths += 1
        results.append(row)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Varta", "version": __version__, "rules": descriptors}},
                "language": "uk",
                "results": results,
                "properties": {
                    "incomplete": report.overall.incomplete or report.stopped_early,
                    "locationsIncluded": paths,
                },
            }
        ],
    }
