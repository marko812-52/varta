"""Калькулятор CVSS 3.1 (базова оцінка) — власна реалізація формули зі специфікації FIRST.

Специфікація: https://www.first.org/cvss/v3.1/specification-document (розділ 7).

Ідея формули:
* Exploitability (наскільки легко експлуатувати) = 8.22 × AV × AC × PR × UI
* Impact (наскільки боляче) залежить від C/I/A (конфіденційність, цілісність, доступність)
  і від Scope (S): чи виходить шкода за межі вразливого компонента.
* Базова оцінка = округлення ВГОРУ до 0.1 від суми (з множником 1.08, якщо S:C), максимум 10.
"""

from __future__ import annotations

import math

from sec_auditor.models import Severity

# Ваги метрик з таблиці 16 специфікації.
AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}  # Attack Vector
AC = {"L": 0.77, "H": 0.44}  # Attack Complexity
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}  # Privileges Required, якщо S:U
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}  # ...якщо S:C (вплив виходить за межі)
UI = {"N": 0.85, "R": 0.62}  # User Interaction
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}  # Confidentiality / Integrity / Availability

_ALLOWED = {
    "AV": set(AV),
    "AC": set(AC),
    "PR": set(PR_UNCHANGED),
    "UI": set(UI),
    "S": {"U", "C"},
    "C": set(CIA),
    "I": set(CIA),
    "A": set(CIA),
}


class CvssError(ValueError):
    pass


def parse_vector(vector: str) -> dict[str, str]:
    """`CVSS:3.1/AV:N/AC:L/...` → {"AV": "N", "AC": "L", ...} з перевіркою коректності."""
    parts = vector.strip().split("/")
    if not parts or parts[0] not in ("CVSS:3.1", "CVSS:3.0"):
        raise CvssError(f"Вектор має починатися з CVSS:3.1/: {vector!r}")
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        key, sep, value = part.partition(":")
        if not sep:
            raise CvssError(f"Некоректна частина вектора: {part!r}")
        if key in metrics:
            raise CvssError(f"Метрика {key} повторюється")
        metrics[key] = value
    for key, allowed in _ALLOWED.items():
        if key not in metrics:
            raise CvssError(f"Бракує базової метрики {key} у {vector!r}")
        if metrics[key] not in allowed:
            raise CvssError(f"Недопустиме значення {key}:{metrics[key]}")
    return metrics


def roundup(value: float) -> float:
    """Округлення вгору до 0.1 саме так, як у специфікації 3.1 (Appendix A).

    Через цілі числа, щоб уникнути похибок float: наприклад, 4.000000001 → 4.0, а не 4.1.
    """
    as_int = round(value * 100_000)
    if as_int % 10_000 == 0:
        return as_int / 100_000.0
    return (math.floor(as_int / 10_000) + 1) / 10.0


def base_score(vector: str) -> float:
    m = parse_vector(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    pr = (PR_CHANGED if changed else PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]
    if impact <= 0:
        return 0.0
    if changed:
        return roundup(min(1.08 * (impact + exploitability), 10.0))
    return roundup(min(impact + exploitability, 10.0))


def severity_from_score(score: float) -> Severity:
    """Якісна шкала зі специфікації (0.0 у CVSS — «None», у нас — Info)."""
    if score == 0.0:
        return Severity.INFO
    if score < 4.0:
        return Severity.LOW
    if score < 7.0:
        return Severity.MEDIUM
    if score < 9.0:
        return Severity.HIGH
    return Severity.CRITICAL
