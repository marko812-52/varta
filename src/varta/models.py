"""Моделі даних: рівні ризику, знахідки, результати перевірок і звіт.

Використовуємо pydantic — ту саму бібліотеку, що й FastAPI. Вона перевіряє типи,
серіалізує все в JSON і генерує JSON Schema звіту (`audit schema`).
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

# Версія формату JSON-звіту. Мажорна частина змінюється, лише коли ламається сумісність;
# 1.1 (етап 5) додала необов'язкові поля `kinds` і `artifacts` — звіти 1.0 читаються як раніше.
SCHEMA_VERSION = "1.1"


class Severity(StrEnum):
    """Рівень ризику. Порядок оголошення важливий: від найменшого до найбільшого."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)

    @property
    def label(self) -> str:
        return self.value.capitalize()


class Mode(StrEnum):
    """Режим роботи (розділ 1 ТЗ)."""

    PASSIVE = "passive"  # як звичайний відвідувач — дозвіл не потрібен
    SAFE_ACTIVE = "safe_active"  # неруйнівні запити, лише за записаним дозволом

    @property
    def label(self) -> str:
        return {"passive": "пасивний", "safe_active": "безпечний активний"}[self.value]


class EvidenceLevel(StrEnum):
    """Наскільки знахідка доведена. Далі «Доведено» інструмент не йде ніколи."""

    DETECTED = "detected"  # Виявлено: є ознака
    CONFIRMED = "confirmed"  # Підтверджено: два незалежні спостереження
    PROVEN = "proven"  # Доведено: мінімальний безпечний PoC (лише SAFE-ACTIVE)

    @property
    def label(self) -> str:
        return {"detected": "Виявлено", "confirmed": "Підтверджено", "proven": "Доведено"}[
            self.value
        ]

    @property
    def rank(self) -> int:
        return list(EvidenceLevel).index(self)


class Confidence(StrEnum):
    """Наскільки ми впевнені, що це не хибне спрацьовування."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def label(self) -> str:
        return {"low": "низька", "medium": "середня", "high": "висока"}[self.value]


class Category(StrEnum):
    """Група перевірок — для оцінок «за категоріями» і фільтрів."""

    WEB = "web"
    TLS = "tls"
    MAIL = "mail"
    CODE = "code"
    INFRA = "infra"
    HOST = "host"

    @property
    def label(self) -> str:
        return {
            "web": "Вебсайт",
            "tls": "TLS і сертифікат",
            "mail": "Пошта і DNS",
            "code": "Код",
            "infra": "Інфраструктура",
            "host": "Система",
        }[self.value]


class CheckStatus(StrEnum):
    PASSED = "passed"  # перевірено, проблем немає
    FAILED = "failed"  # перевірено, є знахідки
    ERROR = "error"  # перевірка зламалась — на бал не впливає, але «перевірено не все»
    SKIPPED = "skipped"  # не запускалась (немає дозволу, не застосовна, зупинено)


class Coverage(StrEnum):
    """Чи завершено перевірку, незалежно від зібраних знахідок."""

    COMPLETE = "complete"
    NOT_REQUESTED = "not_requested"
    NOT_APPLICABLE = "not_applicable"
    INTERRUPTED = "interrupted"
    UNAVAILABLE = "unavailable"

    @property
    def label(self) -> str:
        return {
            "complete": "завершено",
            "not_requested": "не замовлено",
            "not_applicable": "не застосовується",
            "interrupted": "перервано",
            "unavailable": "не вдалося",
        }[self.value]


class Intensity(StrEnum):
    """Інтенсивність одним словом (розділ 5 ТЗ)."""

    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"
    MAX = "max"

    @property
    def rank(self) -> int:
        return list(Intensity).index(self)

    @property
    def label(self) -> str:
        return {
            "quick": "швидко",
            "standard": "стандартно",
            "deep": "глибоко",
            "max": "максимально",
        }[self.value]


class Evidence(BaseModel):
    """Одне спостереження, на якому тримається знахідка.

    `source` — ідентифікатор незалежного спостереження: `http#3` (запит №3 з аудит-логу),
    `dns:primary`, `tls:system` тощо. Дві різні `source` = два незалежні підтвердження.
    Секрети й персональні дані сюди потрапляють ЛИШЕ замаскованими (тип, місце, довжина).
    """

    source: str
    summary: str
    data: dict[str, Any] = Field(default_factory=dict)
    request_ids: list[int] = Field(default_factory=list)
    is_poc: bool = False


class Cvss(BaseModel):
    vector: str
    score: float


class Classification(BaseModel):
    """Відповідність стандартам — для фахівців і звітності."""

    cwe: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    asvs: list[str] = Field(default_factory=list)
    attack: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    """Одна знахідка. Тексти беруться з каталогу шаблонів (`knowledge/findings/*.yaml`)."""

    code: str  # стабільний код, напр. "WEB-HDR-HSTS-MISSING"
    check_id: str
    category: Category
    title: str
    severity: Severity
    cvss: Cvss | None = None
    confidence: Confidence
    evidence_level: EvidenceLevel
    location: str  # URL, домен, файл:рядок
    evidence: list[Evidence]
    summary: str  # коротко
    simple: str  # просто, для новачка
    technical: str  # технічно, для фахівця
    impact: str  # чим загрожує
    remediation: dict[str, str]  # "generic", "nginx", "apache", ...
    references: list[str] = Field(default_factory=list)
    classification: Classification = Field(default_factory=Classification)

    @field_validator("references")
    @classmethod
    def _http_only(cls, value: list[str]) -> list[str]:
        # Посилання з чужих баз (OSV) у звіті стають <a href>: лише http(s), без пробілів і лапок.
        return [r for r in value if re.fullmatch(r"https?://[^\s\"'<>`]{1,2000}", r)]

    grade_cap: str | None = None  # жорстке обмеження оцінки, напр. "F"
    effort: str = "low"  # наскільки складно виправити: low / medium / high
    params: dict[str, Any] = Field(default_factory=dict)
    fingerprint: str = ""  # стабільний відбиток для baseline/diff

    @model_validator(mode="after")
    def _enforce_evidence_rules(self) -> Finding:
        # Правило ТЗ: «Жодної знахідки без доказу».
        if not self.evidence:
            raise ValueError(f"{self.code}: знахідка без доказу заборонена")
        sources = {e.source for e in self.evidence}
        # «Підтверджено» потребує двох НЕЗАЛЕЖНИХ підтверджень.
        if self.evidence_level is EvidenceLevel.CONFIRMED and len(sources) < 2:
            raise ValueError(f"{self.code}: «Підтверджено» потребує двох незалежних спостережень")
        # «Доведено» можливе лише з безпечним PoC.
        if self.evidence_level is EvidenceLevel.PROVEN and not any(e.is_poc for e in self.evidence):
            raise ValueError(f"{self.code}: «Доведено» потребує безпечного PoC")
        if not self.fingerprint:
            raw = f"{self.code}|{self.location}".encode()
            self.fingerprint = hashlib.sha256(raw).hexdigest()[:16]
        return self


class CheckResult(BaseModel):
    check_id: str
    name: str
    category: Category
    target: str
    mode: Mode
    status: CheckStatus
    coverage: Coverage | None = None  # немає у старих звітах
    # Відбиток умови → кількість незалежних спостережень без проблеми.
    verified_absent: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    good: list[str] = Field(default_factory=list)  # «Що вже добре»
    limits: list[str] = Field(default_factory=list)  # що саме не вдалося перевірити і чому
    error: str | None = None
    skipped_reason: str | None = None
    duration_ms: int = 0

    @property
    def incomplete(self) -> bool:
        return (
            self.status is CheckStatus.ERROR
            or self.coverage in (Coverage.UNAVAILABLE, Coverage.INTERRUPTED)
            or (
                self.status is CheckStatus.SKIPPED
                and self.coverage not in (Coverage.NOT_REQUESTED, Coverage.NOT_APPLICABLE)
            )
            or any(limit.startswith("перевірку не завершено:") for limit in self.limits)
        )

    @property
    def skip_detail(self) -> str:
        label = self.coverage.label if self.coverage else "не перевірено"
        return f"{label} — {self.error or self.skipped_reason or 'причина невідома'}"


class GradeInfo(BaseModel):
    score: int | None  # 0–100; None, якщо нічого не вдалося перевірити
    grade: str  # "A".."F" або "—"
    caps: list[str] = Field(default_factory=list)  # які жорсткі обмеження спрацювали
    incomplete: bool = False  # частина запланованих перевірок не завершилась


class ToolInfo(BaseModel):
    name: str = "varta"
    version: str
    python: str
    databases: dict[str, str] = Field(default_factory=dict)  # версії баз (OSV, NVD...)


class ScanReport(BaseModel):
    schema_version: str = SCHEMA_VERSION
    scan_id: str
    tool: ToolInfo
    targets: list[str]
    mode: Mode
    intensity: Intensity
    scope: list[str]
    started_at: datetime
    finished_at: datetime
    duration_s: float
    stopped_early: bool = False
    stop_reason: str | None = None
    requests_made: int
    request_budget: int
    overall: GradeInfo
    by_category: dict[str, GradeInfo]
    summary: dict[str, int]
    checks: list[CheckResult]
    audit_log_sha256: str  # хеш файлу аудит-логу — для відтворюваності
    audit_log_chain_head: str  # хеш останнього запису ланцюжка
    config: dict[str, Any] = Field(default_factory=dict)
    authorizations: list[dict[str, Any]] = Field(default_factory=list)
    report_dir: str | None = None
    # Типи цілей скану ("web", "mail_domain", "code"...) — щоб звіт пояснив, як саме перевіряли.
    kinds: list[str] = Field(default_factory=list)
    # Додаткові файли в теці звіту: {"sbom": "sbom.cdx.json"}.
    artifacts: dict[str, str] = Field(default_factory=dict)

    @property
    def is_code(self) -> bool:
        return "code" in self.kinds

    def all_findings(self) -> list[Finding]:
        """Усі знахідки, від найсерйозніших до найменш серйозних."""
        items = [f for c in self.checks for f in c.findings]
        return sorted(
            items,
            key=lambda f: (-f.severity.rank, -(f.cvss.score if f.cvss else 0.0), f.code),
        )
