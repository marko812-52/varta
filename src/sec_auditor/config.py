"""Налаштування програми.

Ліміти «захисту цілі» мають жорсткі верхні межі прямо в моделі (`le=...`): конфіг чи UI
можуть зробити скан ще обережнішим, але не агресивнішим.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, Field

from sec_auditor import USER_AGENT
from sec_auditor.paths import default_dir

# Верхні межі з розділу 7 ТЗ. Змінюються лише в коді, а не в конфігу.
MAX_RATE_PER_HOST = 5.0
MAX_CONCURRENCY_PER_HOST = 4


class Settings(BaseModel):
    reports_dir: Path = Field(default_factory=lambda: default_dir("reports"))
    # Письмові дозволи власників (у .gitignore: там персональні дані).
    permits_dir: Path = Field(default_factory=lambda: default_dir("permits"))
    rate: float = Field(default=MAX_RATE_PER_HOST, gt=0, le=MAX_RATE_PER_HOST)
    concurrency: int = Field(default=MAX_CONCURRENCY_PER_HOST, ge=1, le=MAX_CONCURRENCY_PER_HOST)
    connect_timeout: float = Field(default=5.0, gt=0, le=30)
    read_timeout: float = Field(default=10.0, gt=0, le=60)
    check_timeout: float = Field(default=60.0, gt=0, le=600)
    max_body_bytes: int = Field(default=1_048_576, gt=0, le=10_485_760)
    user_agent: str = USER_AGENT
    # Резервні DNS-резолвери для незалежного другого спостереження («Підтверджено»).
    confirm_nameservers: list[str] = Field(default_factory=lambda: ["1.1.1.1", "9.9.9.9"])

    @property
    def stop_file(self) -> Path:
        """Якщо створити цей файл, усі скани зупиняться на наступному запиті."""
        return self.reports_dir / "STOP"
