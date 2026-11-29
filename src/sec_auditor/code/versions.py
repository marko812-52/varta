"""Порівняння версій пакетів — для офлайн-перевірки діапазонів OSV («вразливі з 1.0 до 1.5»).

Онлайн цього не потрібно: OSV.dev порівнює версії сам. Офлайн ми мусимо зробити це локально:
* PyPI — точно за PEP 440 (бібліотека `packaging`, та сама, що в pip);
* npm, Go, crates.io — за SemVer 2.0 (передрелізи `-beta.1` менші за реліз);
* Maven, RubyGems, Packagist — **спрощено**: числові частини порівнюються як числа, а слова
  alpha < beta < rc < реліз. Для них упевненість офлайн-знахідок — середня, і це видно у звіті.
"""

from __future__ import annotations

import re
from functools import cmp_to_key

from packaging.version import InvalidVersion, Version

from sec_auditor.code.inventory import Ecosystem

EXACT_ECOSYSTEMS = frozenset({Ecosystem.PYPI, Ecosystem.NPM, Ecosystem.GO, Ecosystem.CARGO})


class VersionError(ValueError):
    pass


def _cmp(a: object, b: object) -> int:
    return (a > b) - (a < b)  # type: ignore[operator]


# --- SemVer ----------------------------------------------------------------------------------

_SEMVER = re.compile(
    r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)


def _semver_key(text: str) -> tuple[tuple[int, int, int], list[str] | None]:
    match = _SEMVER.match(text.strip())
    if not match:
        raise VersionError(f"не SemVer: {text!r}")
    core = (int(match.group(1)), int(match.group(2) or 0), int(match.group(3) or 0))
    pre = match.group(4).split(".") if match.group(4) else None
    return core, pre


def _cmp_pre(a: list[str] | None, b: list[str] | None) -> int:
    if a is None or b is None:
        # Реліз (без передрелізу) більший за будь-який передреліз тієї ж версії.
        return (a is None) - (b is None)
    for x, y in zip(a, b, strict=False):
        if x == y:
            continue
        if x.isdigit() and y.isdigit():
            return _cmp(int(x), int(y))
        if x.isdigit() != y.isdigit():
            return -1 if x.isdigit() else 1  # числові ідентифікатори менші за текстові
        return _cmp(x, y)
    return _cmp(len(a), len(b))


def compare_semver(a: str, b: str) -> int:
    ka, kb = _semver_key(a), _semver_key(b)
    return _cmp(ka[0], kb[0]) or _cmp_pre(ka[1], kb[1])


# --- Спрощене порівняння (Maven, RubyGems, Packagist) ----------------------------------------

_QUALIFIERS = {
    "dev": -5,
    "snapshot": -5,
    "alpha": -4,
    "a": -4,
    "beta": -3,
    "b": -3,
    "milestone": -2,
    "m": -2,
    "rc": -1,
    "cr": -1,
    "pre": -1,
    "preview": -1,
    "": 0,
    "final": 0,
    "ga": 0,
    "release": 0,
    "sp": 1,
    "patch": 1,
    "p": 1,
    "pl": 1,
}


def _generic_key(text: str) -> list[tuple[int, int | str]]:
    """«1.2.0-RC1» → [(0,1),(0,2),(0,0),(1,-1),(0,1)]; кінцеві нулі не важать (1.0 == 1.0.0)."""
    tokens = re.findall(r"\d+|[A-Za-z]+", text.lower().lstrip("v"))
    if not tokens:
        raise VersionError(f"не схоже на версію: {text!r}")
    key: list[tuple[int, int | str]] = []
    for token in tokens:
        if token.isdigit():
            key.append((0, int(token)))
        else:
            key.append((1, _QUALIFIERS.get(token, 0)))
    while key and key[-1] == (0, 0):
        key.pop()
    return key


def compare_generic(a: str, b: str) -> int:
    ka, kb = _generic_key(a), _generic_key(b)
    for x, y in zip(ka, kb, strict=False):
        if x == y:
            continue
        if x[0] != y[0]:
            # Число проти слова: «1.0.1» > «1.0-rc» (слово-кваліфікатор < 0 — передреліз).
            word = x if x[0] == 1 else y
            sign = 1 if x[0] == 0 else -1
            return sign if int(word[1]) <= 0 else -sign
        return _cmp(x[1], y[1])
    rest = ka[len(kb) :] if len(ka) > len(kb) else kb[len(ka) :]
    while rest and rest[0] == (0, 0):  # «1.0-SNAPSHOT» проти «1.0»: нулі посередині не важать
        rest = rest[1:]
    if not rest:
        return 0
    first = rest[0]
    longer_is_bigger = first[0] == 0 or int(first[1]) > 0
    sign = 1 if len(ka) > len(kb) else -1
    return sign if longer_is_bigger else -sign


# --- Загальний вхід ---------------------------------------------------------------------------


MAX_VERSION_LEN = 200  # довші «версії» — сміття або атака (int() з тисяч цифр — теж)


def compare(ecosystem: Ecosystem, a: str, b: str) -> int:
    """-1, 0 або 1. VersionError — якщо версію не вдалося розібрати."""
    if len(a) > MAX_VERSION_LEN or len(b) > MAX_VERSION_LEN:
        raise VersionError("завелика версія")
    if ecosystem is Ecosystem.PYPI:
        try:
            return _cmp(Version(a), Version(b))
        except InvalidVersion as exc:
            raise VersionError(str(exc)) from None
    if ecosystem in (Ecosystem.NPM, Ecosystem.GO, Ecosystem.CARGO):
        return compare_semver(a, b)
    return compare_generic(a, b)


def sort_versions(ecosystem: Ecosystem, versions: list[str]) -> list[str]:
    valid = []
    for v in versions:
        try:
            compare(ecosystem, v, v)
            valid.append(v)
        except VersionError:
            continue

    def by_version(a: str, b: str) -> int:
        return compare(ecosystem, a, b)

    return sorted(valid, key=cmp_to_key(by_version))


def is_exact(ecosystem: Ecosystem) -> bool:
    return ecosystem in EXACT_ECOSYSTEMS
