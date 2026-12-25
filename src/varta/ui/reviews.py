"""Локальний облік робіт. До звіту та оцінок зміни не вносимо."""

from __future__ import annotations

import hashlib
import json
import secrets
import tempfile
import threading
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from varta.models import ScanReport

_MAX_BYTES = 128 * 1024


class Task(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    index: int = Field(ge=1)
    status: Literal["open", "progress", "recheck", "accepted"]
    owner: Literal["unassigned", "developer", "operations", "owner"]


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    version: str = Field(pattern="^[0-9a-f]{64}$")
    revision: str = Field(pattern="^(?:[0-9a-f]{32})?$")
    items: list[Task] = Field(max_length=1000)


def report_key(report: ScanReport) -> str:
    # Порядковий номер належить конкретній версії звіту. Навіть однакові
    # відбитки для різних умов не об'єднуємо в одне завдання.
    key = hashlib.sha256()
    key.update(json.dumps([report.scan_id, report.started_at.isoformat(), report.targets]).encode())
    for item in report.all_findings():
        key.update(item.model_dump_json().encode())
    return key.hexdigest()


async def read_review(request: Request) -> Review:
    data = bytearray()
    async for part in request.stream():
        if len(data) + len(part) > _MAX_BYTES:
            raise HTTPException(413, "Перевищено розмір реєстру")
        data.extend(part)
    try:
        return Review.model_validate_json(data)
    except ValidationError:
        raise HTTPException(422, "Перевірте формат статусів та ролей") from None


class ReviewStore:
    def __init__(self, folder: Path) -> None:
        self.folder = folder / "reviews"
        self.lock = threading.Lock()

    def _file(self, key: str) -> Path:
        return self.folder / f"{key}.json"

    def counts(self, report: ScanReport) -> dict[str, int]:
        saved = self.load(report)
        counts: Counter[str] = Counter(task.status for task in saved.items)
        counts["open"] += len(report.all_findings()) - len(saved.items)
        return dict(counts)

    def load(self, report: ScanReport) -> Review:
        key = report_key(report)
        path = self._file(key)
        try:
            with path.open("rb") as source:
                data = source.read(_MAX_BYTES + 1)
            if len(data) > _MAX_BYTES:
                raise ValueError
            saved = Review.model_validate_json(data)
            if saved.version != key or not saved.revision:
                raise ValueError
            self._validate_indices(saved, report)
            return saved
        except FileNotFoundError:
            return Review(version=key, revision="", items=[])
        except (OSError, ValueError):
            raise HTTPException(409, "Збережений реєстр недоступний або пошкоджений") from None

    @staticmethod
    def _validate_indices(review: Review, report: ScanReport) -> None:
        indices = {task.index for task in review.items}
        if len(indices) != len(review.items) or max(indices, default=0) > len(
            report.all_findings()
        ):
            raise ValueError

    def save(self, report: ScanReport, update: Review) -> Review:
        with self.lock:
            current = self.load(report)
            if update.version != current.version or update.revision != current.revision:
                raise HTTPException(409, "Реєстр або звіт змінився. Відкрийте звіт повторно.")
            try:
                self._validate_indices(update, report)
            except ValueError:
                raise HTTPException(422, "Некоректні номери знахідок") from None
            path = self._file(current.version)
            temp = None
            try:
                if not update.items:
                    path.unlink(missing_ok=True)
                    return Review(version=current.version, revision="", items=[])
                saved = update.model_copy(update={"revision": secrets.token_hex(16)})
                self.folder.mkdir(parents=True, exist_ok=True)
                with tempfile.NamedTemporaryFile(dir=self.folder, delete=False) as file:
                    temp = Path(file.name)
                    file.write(saved.model_dump_json().encode())
                temp.replace(path)
                return saved
            except OSError:
                raise HTTPException(409, "Не вдалося зберегти реєстр") from None
            finally:
                if temp is not None:
                    temp.unlink(missing_ok=True)

    def router(self, load_report: Callable[[str], ScanReport]) -> APIRouter:
        routes = APIRouter(prefix="/api/personal/reviews")

        @routes.post("/{scan_id}")
        def update(scan_id: str, data: Annotated[Review, Depends(read_review)]) -> Review:
            return self.save(load_report(scan_id), data)

        return routes
