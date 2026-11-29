"""«Захист цілі» (розділ 1 ТЗ): стоп, бюджет запитів, ліміт швидкості, circuit breaker.

Мережевий клієнт викликає ці запобіжники ПЕРЕД кожним запитом. Тому навіть перевірка
з помилкою в логіці не зможе завалити ціль запитами.
"""

from __future__ import annotations

import asyncio
import statistics
import threading
import time
from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

from sec_auditor.core.errors import (
    BudgetExceeded,
    CircuitOpen,
    StopRequested,
    TimeWindowClosed,
)


class StopToken:
    """Миттєва зупинка: Ctrl+C, кнопка «Зупинити» в UI або stop-файл на диску."""

    def __init__(
        self,
        stop_file: Path | None = None,
        deadline: float | None = None,
        *,
        global_stop_file: Path | None = None,
    ) -> None:
        self.stop_file = stop_file
        # Спільний для всіх сканів stop-файл у профілі користувача: `audit stop` зупиняє й ті
        # скани, що пишуть звіти в іншу теку (-o). Знайдено ручною перевіркою: раніше не зупиняв.
        self.global_stop_file = global_stop_file
        self.deadline = deadline  # time.monotonic(), після якого скан зупиняється
        self._reason: str | None = None
        # Старий stop-файл від попереднього скану не повинен зупиняти новий: реагуємо лише
        # на файл, створений або оновлений ПІСЛЯ старту (`audit stop` оновлює його час).
        self._baseline = {p: self._mtime_of(p) for p in self._files()}

    def _files(self) -> list[Path]:
        return [p for p in (self.stop_file, self.global_stop_file) if p is not None]

    @staticmethod
    def _mtime_of(path: Path) -> float | None:
        try:
            return path.stat().st_mtime
        except (FileNotFoundError, NotADirectoryError):
            return None

    def request_stop(self, reason: str) -> None:
        if self._reason is None:
            self._reason = reason

    @property
    def stopped(self) -> bool:
        return self._reason is not None

    @property
    def reason(self) -> str | None:
        return self._reason

    def check(self) -> None:
        """Кидає виняток, якщо скан треба зупинити. Викликається перед КОЖНИМ запитом."""
        if self._reason is not None:
            raise StopRequested(self._reason)
        for path, baseline in self._baseline.items():
            mtime = self._mtime_of(path)
            if mtime is not None and (baseline is None or mtime > baseline):
                self._reason = f"знайдено stop-файл {path}"
                raise StopRequested(self._reason)
        if self.deadline is not None and time.monotonic() > self.deadline:
            self._reason = "вичерпано відведений на скан час"
            raise TimeWindowClosed(self._reason)


class RequestBudget:
    """Скільки мережевих запитів (HTTP, DNS, TLS) дозволено за весь скан."""

    def __init__(self, limit: int) -> None:
        if limit <= 0:
            raise ValueError("Бюджет запитів має бути додатним")
        self.limit = limit
        self.used = 0
        # TLS-рукостискання виконуються в окремих потоках, тому лічильник захищаємо замком.
        self._lock = threading.Lock()

    def consume(self) -> int:
        with self._lock:
            if self.used >= self.limit:
                raise BudgetExceeded(
                    f"вичерпано бюджет запитів ({self.limit}) — зупиняюсь, щоб не навантажувати ціль"
                )
            self.used += 1
            return self.used


@dataclass
class _HostHealth:
    consecutive_failures: int = 0
    consecutive_slow: int = 0
    samples: deque[bool] = field(default_factory=lambda: deque(maxlen=20))
    baseline: list[float] = field(default_factory=list)
    open_reason: str | None = None


class CircuitBreaker:
    """Зупиняє запити до хоста, якщо він почав сповільнюватись або сипати помилками.

    Логіка як в електриці: «запобіжник вибиває», і далі до цього хоста — жодного запиту.
    """

    FAIL_STREAK = 5  # 5 збоїв поспіль
    FAIL_RATIO = 0.5  # або половина з останніх запитів — збої
    MIN_SAMPLES = 8
    SLOW_FACTOR = 4.0  # відповідь у 4 рази повільніша за звичну...
    SLOW_MIN_S = 3.0  # ...і не швидша за 3 с
    SLOW_STREAK = 3  # три такі поспіль

    def __init__(self) -> None:
        self._hosts: dict[str, _HostHealth] = {}
        self._lock = threading.Lock()

    def check(self, host: str) -> None:
        health = self._hosts.get(host)
        if health is not None and health.open_reason is not None:
            raise CircuitOpen(health.open_reason)

    def record(self, host: str, ok: bool, latency_s: float) -> None:
        with self._lock:
            h = self._hosts.setdefault(host, _HostHealth())
            h.samples.append(ok)
            if ok:
                h.consecutive_failures = 0
                if len(h.baseline) < 3:
                    h.baseline.append(latency_s)
                else:
                    usual = statistics.median(h.baseline)
                    slow = latency_s > max(self.SLOW_FACTOR * usual, self.SLOW_MIN_S)
                    h.consecutive_slow = h.consecutive_slow + 1 if slow else 0
            else:
                h.consecutive_failures += 1

            failures = h.samples.count(False)
            if h.consecutive_failures >= self.FAIL_STREAK:
                h.open_reason = f"{host}: {self.FAIL_STREAK} збоїв поспіль — зупиняю запити"
            elif (
                len(h.samples) >= self.MIN_SAMPLES and failures / len(h.samples) >= self.FAIL_RATIO
            ):
                h.open_reason = f"{host}: забагато помилок у відповідях — зупиняю запити"
            elif h.consecutive_slow >= self.SLOW_STREAK:
                h.open_reason = (
                    f"{host}: ціль помітно сповільнилась — зупиняю запити, щоб не шкодити"
                )

    def open_hosts(self) -> dict[str, str]:
        return {h: s.open_reason for h, s in self._hosts.items() if s.open_reason}


class HostRateLimiter:
    """Не більше `rate` запитів за секунду і `concurrency` одночасних з'єднань на хост."""

    def __init__(self, rate_per_s: float, concurrency: int) -> None:
        self._interval = 1.0 / rate_per_s
        self._concurrency = concurrency
        self._semaphores: dict[str, asyncio.Semaphore] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._next_slot: dict[str, float] = {}
        self._pause_until: dict[str, float] = {}

    def pause(self, host: str, seconds: float) -> None:
        """Пауза після 429/503 (сервер попросив «почекай»)."""
        until = time.monotonic() + seconds
        self._pause_until[host] = max(self._pause_until.get(host, 0.0), until)

    @asynccontextmanager
    async def slot(self, host: str) -> AsyncIterator[None]:
        semaphore = self._semaphores.setdefault(host, asyncio.Semaphore(self._concurrency))
        lock = self._locks.setdefault(host, asyncio.Lock())
        async with semaphore:
            async with lock:
                ready_at = max(self._next_slot.get(host, 0.0), self._pause_until.get(host, 0.0))
                wait = ready_at - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                self._next_slot[host] = time.monotonic() + self._interval
            yield
