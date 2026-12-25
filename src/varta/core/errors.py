"""Винятки етичного ядра.

Дві родини:
* `RequestRefused` — конкретний запит заборонено (поза scope, заборонений метод, немає дозволу).
  Перевірка, яка це спровокувала, завершується зі статусом error — це баг перевірки.
* `ScanHalted` — скан треба зупинити повністю (стоп, бюджет, circuit breaker, вийшов час).
"""

from __future__ import annotations


class GuardError(Exception):
    """Базовий клас. `str(exc)` — пояснення людською мовою."""


class RequestRefused(GuardError):
    pass


class OutOfScope(RequestRefused):
    pass


class ForbiddenAction(RequestRefused):
    pass


class PermissionRequired(RequestRefused):
    pass


class ScanHalted(GuardError):
    pass


class StopRequested(ScanHalted):
    pass


class BudgetExceeded(ScanHalted):
    pass


class CircuitOpen(ScanHalted):
    pass


class TimeWindowClosed(ScanHalted):
    pass


class NetworkError(Exception):
    """Мережевий збій (не етичне обмеження): таймаут, з'єднання, TLS.

    `kind`: "timeout" | "connect" | "tls" | "protocol" | "other".
    """

    def __init__(self, kind: str, message: str, request_id: int | None = None) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.request_id = request_id


class CheckSkipped(Exception):  # це сигнал, а не помилка — тому без суфікса Error
    """Перевірку неможливо або не потрібно виконувати (з людським поясненням)."""

    def __init__(self, message: str = "", *, applicable: bool = True) -> None:
        super().__init__(message)
        self.applicable = applicable


class CheckFailed(Exception):
    """Перевірка не змогла отримати потрібні дані (статус error, на бал не впливає)."""
