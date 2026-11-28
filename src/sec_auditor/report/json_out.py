"""JSON-звіт для машинної обробки. Схема — `audit schema` (JSON Schema з моделі pydantic)."""

from __future__ import annotations

import json
from typing import Any

from sec_auditor.models import ScanReport


def render_json(report: ScanReport) -> str:
    return report.model_dump_json(indent=2)


def json_schema() -> dict[str, Any]:
    schema = ScanReport.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["title"] = "sec-auditor scan report"
    return schema


def schema_text() -> str:
    return json.dumps(json_schema(), ensure_ascii=False, indent=2)
