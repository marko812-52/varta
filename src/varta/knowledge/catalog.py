"""Каталог шаблонів знахідок.

Формат одного запису (див. `findings/*.yaml`):

    WEB-HDR-HSTS-MISSING:
      title: ...
      category: web
      cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"   # або severity: low, якщо CVSS не застосовний
      summary / simple / technical / impact: ...             # тексти з плейсхолдерами {{param}}
      fix: {generic: ..., nginx: ..., apache: ...}

Плейсхолдери — `{{name}}`, а не `{name}`: у прикладах конфігів nginx/Apache повно фігурних дужок
і змінних на кшталт `$host`, які не можна випадково підставити.
"""

from __future__ import annotations

import hashlib
import re
from functools import lru_cache
from importlib import resources
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, model_validator

from varta.models import (
    Category,
    Classification,
    Confidence,
    Cvss,
    Evidence,
    EvidenceLevel,
    Finding,
    Severity,
)
from varta.scoring.cvss import base_score, severity_from_score

_PLACEHOLDER = re.compile(r"\{\{\s*(\w+)\s*\}\}")


def condition_id(code: str, location: str, key: str = "") -> str:
    return hashlib.sha256(f"{code}|{location}|{key}".encode()).hexdigest()[:16]


def render(template: str, params: dict[str, Any]) -> str:
    """Підставляє `{{name}}`. Невідомі плейсхолдери лишаються як є — так помилку видно."""

    def replace(match: re.Match[str]) -> str:
        key = match.group(1)
        return str(params[key]) if key in params else match.group(0)

    return _PLACEHOLDER.sub(replace, template).strip()


class FindingTemplate(BaseModel):
    code: str
    title: str
    category: Category
    cvss: str | None = None
    severity: Severity | None = None  # лише якщо CVSS не застосовний (гігієна, Info)
    grade_cap: Literal["B", "C", "D", "E", "F"] | None = None
    effort: Literal["low", "medium", "high"] = "low"
    cwe: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    asvs: list[str] = Field(default_factory=list)
    attack: list[str] = Field(default_factory=list)
    summary: str
    simple: str
    technical: str
    impact: str
    fix: dict[str, str]
    references: list[str] = Field(default_factory=list)
    # Узяти поради з іншого шаблону (напр., nginx/apache з перевірки сайту); власні ключі fix — головніші.
    fix_from: str | None = None

    @model_validator(mode="after")
    def _check(self) -> FindingTemplate:
        if self.cvss is None and self.severity is None:
            raise ValueError(f"{self.code}: потрібен cvss або severity")
        if self.cvss is not None and self.severity is not None:
            raise ValueError(f"{self.code}: вкажи або cvss, або severity — не обидва")
        if self.cvss is not None:
            base_score(self.cvss)  # кине CvssError, якщо вектор некоректний
        if "generic" not in self.fix:
            raise ValueError(f"{self.code}: у fix обов'язковий ключ generic")
        return self

    @property
    def resolved_severity(self) -> Severity:
        if self.cvss is not None:
            return severity_from_score(base_score(self.cvss))
        if self.severity is None:  # неможливо: валідатор вимагає cvss або severity
            raise ValueError(f"{self.code}: немає ні cvss, ні severity")
        return self.severity


class Catalog:
    def __init__(self, templates: dict[str, FindingTemplate]) -> None:
        self.templates = templates

    @classmethod
    def from_yaml_texts(cls, texts: list[str]) -> Catalog:
        templates: dict[str, FindingTemplate] = {}
        for text in texts:
            data = yaml.safe_load(text) or {}
            for code, body in data.items():
                if code in templates:
                    raise ValueError(f"Код {code} визначено двічі")
                templates[code] = FindingTemplate(code=code, **body)
        for code, t in list(templates.items()):
            if t.fix_from is None:
                continue
            source = templates.get(t.fix_from)
            if source is None or source.fix_from is not None:
                raise ValueError(
                    f"{code}: fix_from вказує на {t.fix_from!r}, якого немає (чи це теж посилання)"
                )
            templates[code] = t.model_copy(update={"fix": {**source.fix, **t.fix}})
        return cls(templates)

    def get(self, code: str) -> FindingTemplate:
        try:
            return self.templates[code]
        except KeyError:
            raise KeyError(
                f"Невідомий код знахідки {code!r} — додай його в knowledge/findings/"
            ) from None

    def build(
        self,
        code: str,
        *,
        check_id: str,
        location: str,
        evidence: list[Evidence],
        params: dict[str, Any] | None = None,
        confidence: Confidence = Confidence.HIGH,
        level: EvidenceLevel = EvidenceLevel.DETECTED,
        key: str = "",
        cvss_vector: str | None = None,
        severity: Severity | None = None,
    ) -> Finding:
        """`key` розрізняє однакові знахідки в одному місці (напр., дві cookies на одній сторінці).

        `cvss_vector` / `severity` — для знахідок, чия серйозність приходить із зовнішньої бази
        (вразливості пакетів з OSV): тоді вектор чи рівень шаблону замінюються цими значеннями.
        """
        t = self.get(code)
        params = dict(params or {})
        vector = cvss_vector or (t.cvss if severity is None else None)
        cvss = Cvss(vector=vector, score=base_score(vector)) if vector else None
        if cvss is not None:
            resolved = severity_from_score(cvss.score)
        else:
            resolved = severity or t.resolved_severity
        fingerprint = condition_id(code, location, key)
        return Finding(
            code=code,
            check_id=check_id,
            category=t.category,
            title=render(t.title, params),
            severity=resolved,
            cvss=cvss,
            confidence=confidence,
            evidence_level=level,
            location=location,
            evidence=evidence,
            summary=render(t.summary, params),
            simple=render(t.simple, params),
            technical=render(t.technical, params),
            impact=render(t.impact, params),
            remediation={k: render(v, params) for k, v in t.fix.items()},
            references=t.references,
            classification=Classification(cwe=t.cwe, owasp=t.owasp, asvs=t.asvs, attack=t.attack),
            grade_cap=t.grade_cap,
            effort=t.effort,
            params=params,
            fingerprint=fingerprint,
        )


@lru_cache(maxsize=1)
def builtin_catalog() -> Catalog:
    """Вбудований каталог з пакета (`knowledge/findings/*.yaml` і `sast/rules/*.yaml`)."""
    # Шаблони знахідок + правила SAST/IaC (у них ті самі поля шаблону, плюс `rule:`).
    folders = [
        resources.files("varta.knowledge") / "findings",
        resources.files("varta.sast") / "rules",
    ]
    texts = [
        entry.read_text(encoding="utf-8")
        for folder in folders
        for entry in sorted(folder.iterdir(), key=lambda e: e.name)
        if entry.name.endswith(".yaml")
    ]
    return Catalog.from_yaml_texts(texts)
