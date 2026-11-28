"""Звіти: HTML (один файл, без CDN), JSON (зі схемою й версією), термінал (rich)."""

from __future__ import annotations

from pathlib import Path

from sec_auditor.models import ScanReport
from sec_auditor.report.html import render_html
from sec_auditor.report.json_out import render_json

FORMATS = ("html", "json")


def write_reports(
    report: ScanReport, out_dir: Path, formats: tuple[str, ...] = FORMATS
) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    if "json" in formats:
        path = out_dir / "report.json"
        path.write_text(render_json(report), encoding="utf-8")
        written["json"] = path
    if "html" in formats:
        path = out_dir / "report.html"
        path.write_text(render_html(report), encoding="utf-8")
        written["html"] = path
    return written


__all__ = ["FORMATS", "render_html", "render_json", "write_reports"]
