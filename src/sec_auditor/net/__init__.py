"""Мережевий шар. Кожен запит проходить через `NetworkGuard` — без винятків."""

from sec_auditor.net.base import NetworkGuard, RequestReason

__all__ = ["NetworkGuard", "RequestReason"]
