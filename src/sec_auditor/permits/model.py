"""Модель письмового дозволу (`Authorization`) — розділ 2 ТЗ.

Дозвіл — це не «прапорець», а запис із чіткими межами:
* які саме хости (без масок `*.example.com` — дозвіл не переноситься на інші цілі);
* з якої по яку дату (включно);
* максимальна інтенсивність;
* виключення (хости й шляхи, яких не можна чіпати взагалі);
* контакт для екстреної зупинки;
* копія доказу (лист, скріншот) і її SHA-256.

`check()` повертає рішення з людським поясненням — його бачить користувач, якщо
активну перевірку не дозволено.

Чесно про обмеження: програма НЕ може перевірити, що лист справді від власника.
Хеш запису захищає від випадкового чи наївного редагування файлу дозволу
(наприклад, «продовжити дату руками»), але не від навмисної підробки — відповідальність
за правдивість дозволу лежить на користувачі (див. ETHICS.md).
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from sec_auditor.core.permissions import PermissionBasis, PermissionDecision
from sec_auditor.models import Intensity
from sec_auditor.targets import normalize_host, parse_web_target

DEFAULT_DAYS = 30
MAX_DAYS = 366  # дозвіл «назавжди» не буває — максимум рік
MAX_TARGETS = 20
PERMIT_ID_RE = re.compile(r"^p-\d{8}-[0-9a-f]{6}$")
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,63}$")


class PermitStatus(StrEnum):
    ACTIVE = "active"
    NOT_YET = "not_yet"
    EXPIRED = "expired"
    REVOKED = "revoked"
    TAMPERED = "tampered"  # файл дозволу або доказу змінили після створення

    @property
    def label(self) -> str:
        return {
            "active": "діє",
            "not_yet": "ще не почав діяти",
            "expired": "строк минув",
            "revoked": "відкликано",
            "tampered": "пошкоджено — не діє",
        }[self.value]


class Grantor(BaseModel):
    """Хто дав дозвіл."""

    name: str = Field(min_length=1, max_length=200)
    role: str = Field(default="", max_length=200)
    email: str = Field(default="", max_length=254)

    @field_validator("name", "role", "email")
    @classmethod
    def _strip(cls, value: str) -> str:
        return value.strip()

    @field_validator("email")
    @classmethod
    def _email(cls, value: str) -> str:
        if value and not _EMAIL_RE.match(value):
            raise ValueError("Некоректна адреса електронної пошти")
        return value.lower()

    def display(self) -> str:
        details = ", ".join(p for p in (self.role, self.email) if p)
        return f"{self.name} ({details})" if details else self.name


class EvidenceAssessment(BaseModel):
    """Підказки щодо правдоподібності доказу. Це НЕ гарантія справжності."""

    strength: Literal["strong", "weak"]
    sender: str | None = None
    sender_domain: str | None = None
    consent_words: list[str] = Field(default_factory=list)
    hints: list[str] = Field(default_factory=list)  # що свідчить «за»
    warnings: list[str] = Field(default_factory=list)  # на що звернути увагу

    @property
    def strength_label(self) -> str:
        return "сильний доказ" if self.strength == "strong" else "слабкий доказ"


class EvidenceRecord(BaseModel):
    kind: Literal["text", "eml", "pdf", "image"]
    file: str  # ім'я файлу копії всередині теки дозволу
    original_name: str | None = None
    sha256: str
    size: int
    assessment: EvidenceAssessment

    @field_validator("file")
    @classmethod
    def _file(cls, value: str) -> str:
        # Ім'я файлу береться з JSON на диску — не дозволяємо шляхів на кшталт `../../x`.
        if not re.fullmatch(r"evidence\.[a-z]{3,4}", value):
            raise ValueError("Некоректне ім'я файлу доказу")
        return value


def parse_targets(raw: list[str]) -> list[str]:
    """`https://Example.com/path`, `example.com:443` → `example.com`. Без масок і дублікатів."""
    hosts: list[str] = []
    for item in raw:
        text = item.strip()
        if not text:
            continue
        if "*" in text:
            raise ValueError(
                f"«{text}»: маски не дозволені — перелічіть кожен хост окремо "
                "(дозвіл не переноситься на інші цілі)"
            )
        target = parse_web_target(text)
        if target.host is None:
            raise ValueError(f"«{text}»: не вдалося визначити хост")
        if target.host not in hosts:
            hosts.append(target.host)
    if not hosts:
        raise ValueError("Не вказано жодної цілі")
    if len(hosts) > MAX_TARGETS:
        raise ValueError(f"Забагато цілей в одному дозволі (максимум {MAX_TARGETS})")
    return hosts


def parse_exclusions(raw: list[str]) -> tuple[list[str], list[str]]:
    """Рядки виключень → (хости, шляхи).

    `/admin` — шлях на всіх хостах дозволу; `shop.example.com` — цілий хост;
    `example.com/admin` — шлях (хост відкидається, бо шлях виключаємо скрізь — так обережніше).
    """
    hosts: list[str] = []
    paths: list[str] = []
    for item in raw:
        text = item.strip()
        if not text:
            continue
        if "://" in text:
            text = text.split("://", 1)[1]
        if text.startswith("/"):
            path = text
        elif "/" in text:
            host_part, rest = text.split("/", 1)
            path = "/" + rest
            if not rest.strip("/"):  # `example.com/` — це весь хост
                hosts.append(normalize_host(host_part))
                continue
        else:
            hosts.append(normalize_host(text.split(":")[0]))
            continue
        path = path.split("?")[0].split("#")[0] or "/"
        if path not in paths:
            paths.append(path)
    return list(dict.fromkeys(hosts)), paths


class PermitDraft(BaseModel):
    """Те, що користувач заповнює у формі «Додати дозвіл» (крок 3 майстра)."""

    requested_by: str = Field(min_length=1, max_length=200)  # хто проводить перевірку
    grantor: Grantor
    organization: str = Field(default="", max_length=200)
    targets: list[str]
    valid_from: date = Field(default_factory=date.today)
    valid_to: date | None = None  # типово — +30 днів
    max_intensity: Intensity = Intensity.DEEP
    exclusions: list[str] = Field(default_factory=list)
    emergency_contact: str = Field(min_length=3, max_length=300)
    # «Я підтверджую, що отримав цей дозвіл від власника» — відповідальність користувача.
    user_attested: bool = False

    @field_validator("targets")
    @classmethod
    def _targets(cls, value: list[str]) -> list[str]:
        return parse_targets(value)

    @field_validator("max_intensity")
    @classmethod
    def _intensity(cls, value: Intensity) -> Intensity:
        if value.rank < Intensity.DEEP.rank:
            raise ValueError(
                "Активні перевірки бувають лише на інтенсивності «глибоко» або «максимально»"
            )
        return value

    @model_validator(mode="after")
    def _dates(self) -> PermitDraft:
        if self.valid_to is None:
            self.valid_to = self.valid_from + timedelta(days=DEFAULT_DAYS)
        if self.valid_to < self.valid_from:
            raise ValueError("Дата закінчення раніша за дату початку")
        if (self.valid_to - self.valid_from).days > MAX_DAYS:
            raise ValueError(f"Дозвіл не може діяти довше {MAX_DAYS} днів")
        if not self.user_attested:
            raise ValueError(
                "Потрібно підтвердити, що дозвіл справді отримано від власника "
                "(відповідальність за це лежить на вас)"
            )
        return self


class Authorization(BaseModel):
    version: int = 1
    id: str
    created_at: datetime
    requested_by: str
    grantor: Grantor
    organization: str = ""
    targets: list[str]
    valid_from: date
    valid_to: date
    max_intensity: Intensity
    excluded_hosts: list[str] = Field(default_factory=list)
    excluded_paths: list[str] = Field(default_factory=list)
    emergency_contact: str
    evidence: EvidenceRecord
    user_attested: bool = True
    record_sha256: str = ""
    # Поля відкликання НЕ входять у хеш: відкликати можна завжди, «розвідкликати» — ні.
    revoked_at: datetime | None = None
    revoke_reason: str | None = None

    # --- цілісність -------------------------------------------------------------

    def compute_hash(self) -> str:
        data = self.model_dump(
            mode="json", exclude={"record_sha256", "revoked_at", "revoke_reason"}
        )
        canonical = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def seal(self) -> Authorization:
        self.record_sha256 = self.compute_hash()
        return self

    @property
    def intact(self) -> bool:
        return bool(self.record_sha256) and self.record_sha256 == self.compute_hash()

    # --- стан -------------------------------------------------------------------

    def covers(self, host: str) -> bool:
        try:
            normalized = normalize_host(host)
        except ValueError:
            return False
        return normalized in self.targets

    def status(self, today: date, *, evidence_ok: bool = True) -> PermitStatus:
        if not self.intact or not evidence_ok:
            return PermitStatus.TAMPERED
        if self.revoked_at is not None:
            return PermitStatus.REVOKED
        if today < self.valid_from:
            return PermitStatus.NOT_YET
        if today > self.valid_to:
            return PermitStatus.EXPIRED
        return PermitStatus.ACTIVE

    def path_excluded(self, path: str | None) -> str | None:
        if not path:
            return None
        for excluded in self.excluded_paths:
            prefix = excluded.rstrip("/")
            if not prefix or path in (excluded, prefix) or path.startswith(f"{prefix}/"):
                return excluded
        return None

    def check(
        self,
        host: str,
        *,
        intensity: Intensity,
        path: str | None,
        today: date,
        evidence_ok: bool = True,
    ) -> PermissionDecision:
        """Чи дозволяє ЦЕЙ дозвіл активний запит. Причина відмови — людською мовою."""
        deny = _deny_factory(self.id)
        if not self.covers(host):
            return deny(f"дозвіл {self.id} не стосується {host}")
        status = self.status(today, evidence_ok=evidence_ok)
        if status is PermitStatus.TAMPERED:
            return deny(
                f"дозвіл {self.id} не діє: файл дозволу або копію доказу змінено після створення"
            )
        if status is PermitStatus.REVOKED:
            when = self.revoked_at.date().isoformat() if self.revoked_at else ""
            return deny(f"дозвіл {self.id} відкликано {when}".strip())
        if status is PermitStatus.NOT_YET:
            return deny(f"дозвіл {self.id} почне діяти лише {self.valid_from.isoformat()}")
        if status is PermitStatus.EXPIRED:
            return deny(f"строк дозволу {self.id} минув {self.valid_to.isoformat()}")
        if normalize_host(host) in self.excluded_hosts:
            return deny(f"власник виключив {host} з перевірки (дозвіл {self.id})")
        if intensity.rank > self.max_intensity.rank:
            return deny(
                f"дозвіл {self.id} обмежує інтенсивність до «{self.max_intensity.label}», "
                f"а запитано «{intensity.label}»"
            )
        excluded = self.path_excluded(path)
        if excluded is not None:
            return deny(f"шлях {excluded} власник виключив з перевірки (дозвіл {self.id})")
        return PermissionDecision(
            allowed=True,
            reason=(
                f"письмовий дозвіл {self.id} від {self.grantor.display()}, "
                f"діє до {self.valid_to.isoformat()}"
            ),
            authorization_id=self.id,
            basis=PermissionBasis.PERMIT,
            report_entry=self.report_entry(),
        )

    def report_entry(self) -> dict[str, Any]:
        """Що потрапляє у звіт: хто дозволив, коли, межі й хеш доказу."""
        return {
            "basis": PermissionBasis.PERMIT.value,
            "id": self.id,
            "granted_by": self.grantor.display(),
            "organization": self.organization,
            "targets": self.targets,
            "valid_from": self.valid_from.isoformat(),
            "valid_to": self.valid_to.isoformat(),
            "max_intensity": self.max_intensity.value,
            "excluded_hosts": self.excluded_hosts,
            "excluded_paths": self.excluded_paths,
            "emergency_contact": self.emergency_contact,
            "evidence_sha256": self.evidence.sha256,
            "evidence_kind": self.evidence.kind,
            "evidence_strength": self.evidence.assessment.strength,
            "record_sha256": self.record_sha256,
        }


def _deny_factory(permit_id: str) -> Callable[[str], PermissionDecision]:
    def deny(reason: str) -> PermissionDecision:
        return PermissionDecision(allowed=False, reason=reason, authorization_id=permit_id)

    return deny


def new_permit_id(now: datetime | None = None, token: str | None = None) -> str:
    now = now or datetime.now(UTC)
    return f"p-{now:%Y%m%d}-{token or secrets.token_hex(3)}"
