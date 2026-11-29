"""Мережевий шар. Кожен запит проходить через `NetworkGuard` — без винятків."""

from varta.net.base import NetworkGuard, RequestReason

__all__ = ["NetworkGuard", "RequestReason"]
