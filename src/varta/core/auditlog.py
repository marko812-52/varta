"""Аудит-лог (JSONL): кожен мережевий запит — окремий рядок.

Кожен запис містить хеш попереднього запису (поле `prev`). Це «ланцюжок»: якщо хтось
змінить або видалить рядок у середині, `AuditLog.verify()` це помітить. Хеш усього файлу
потрапляє у звіт — так звіт можна перевірити й відтворити.

У лог НЕ пишемо тіла відповідей, значення cookies чи інші дані цілі — лише факт запиту.
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

GENESIS = "0" * 64


def _line_hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: Path | None, *, exclusive: bool = False) -> None:
        """`path=None` — журнал лише в пам'яті (тести, dry-run)."""
        self.path = path
        self._prev = GENESIS
        self._count = 0
        self._lock = threading.Lock()
        self._file: TextIO | None = None
        self.entries: list[dict[str, Any]] = []
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._file = path.open("x" if exclusive else "a", encoding="utf-8")

    def record(self, kind: str, **fields: Any) -> int:
        """Записує подію й повертає її номер (на нього посилаються докази в знахідках)."""
        with self._lock:
            self._count += 1
            entry = {
                "id": self._count,
                "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
                "kind": kind,
                **fields,
                "prev": self._prev,
            }
            line = json.dumps(entry, ensure_ascii=False, sort_keys=True)
            self._prev = _line_hash(line)
            self.entries.append(entry)
            if self._file is not None:
                self._file.write(line + "\n")
                self._file.flush()
            return self._count

    @property
    def count(self) -> int:
        return self._count

    @property
    def chain_head(self) -> str:
        return self._prev

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None

    def file_sha256(self) -> str:
        if self.path is None or not self.path.exists():
            # Журнал у пам'яті: хешуємо його вміст так само, як хешували б файл.
            data = "".join(
                json.dumps(e, ensure_ascii=False, sort_keys=True) + "\n" for e in self.entries
            )
            return hashlib.sha256(data.encode("utf-8")).hexdigest()
        return hashlib.sha256(self.path.read_bytes()).hexdigest()

    @staticmethod
    def verify(path: Path) -> bool:
        """Перевіряє ланцюжок: кожен `prev` має дорівнювати хешу попереднього рядка."""
        prev = GENESIS
        for raw in path.read_text(encoding="utf-8").splitlines():
            if not raw.strip():
                continue
            entry = json.loads(raw)
            if entry.get("prev") != prev:
                return False
            prev = _line_hash(raw)
        return True
