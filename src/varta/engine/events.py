"""Події прогресу скану — для екрана «Хід перевірки» і терміналу."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, Field


class ScanEvent(BaseModel):
    seq: int
    ts: float
    kind: str  # scan_started | check_started | step | check_finished | warning | scan_finished
    message: str  # людською мовою
    check_id: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)


Listener = Callable[[ScanEvent], None]


class EventLog:
    def __init__(self) -> None:
        self.events: list[ScanEvent] = []
        self._listeners: list[Listener] = []
        self._lock = threading.Lock()

    def subscribe(self, listener: Listener) -> None:
        self._listeners.append(listener)

    def emit(self, kind: str, message: str, check_id: str | None = None, **data: Any) -> None:
        with self._lock:
            event = ScanEvent(
                seq=len(self.events) + 1,
                ts=time.time(),
                kind=kind,
                message=message,
                check_id=check_id,
                data=data,
            )
            self.events.append(event)
        for listener in self._listeners:
            listener(event)

    def since(self, seq: int) -> list[ScanEvent]:
        return [e for e in self.events if e.seq > seq]
