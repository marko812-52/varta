"""Безпечний для виводу текст: імена файлів і назви пакетів — це ДАНІ з чужого проєкту.

Назва файлу чи пакета може містити:
* керівні символи терміналу (`ESC [2J` очищує екран, `ESC ]8;;…` підставляє посилання);
* «невидимі» символи напрямку тексту (Trojan Source: U+202E перевертає рядок, U+2066…U+2069);
* одиночні сурогати UTF-16 (у Windows так можна назвати файл) — JSON-кодувальник на них падає.

`printable()` замінює все це на «�». Табуляцію й перенос рядка лишає.
"""

from __future__ import annotations

import re

REPLACEMENT = "�"
_UNSAFE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f"  # C0 (крім \t \n) і C1, зокрема ESC
    "​-‏  ‪-‮⁠-⁤⁦-⁩﻿"  # невидимі й bidi
    "\ud800-\udfff]"  # одиночні сурогати
)


def printable(text: str) -> str:
    if not text:
        return text
    return _UNSAFE.sub(REPLACEMENT, text)


def has_unsafe(text: str) -> bool:
    return _UNSAFE.search(text) is not None
