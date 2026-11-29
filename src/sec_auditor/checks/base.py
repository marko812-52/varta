"""Спільний інтерфейс перевірок і реєстр.

Як додати нову перевірку:
1. Створіть клас-нащадок `Check`, заповніть атрибути класу (id, name, mode, target_kinds...).
2. Реалізуйте `async def run(self, ctx)`: робіть запити через `ctx.http_get/ctx.dns/ctx.tls`
   і повідомляйте знахідки через `ctx.add(...)`, а позитивні факти — через `ctx.ok(...)`.
3. Додайте шаблони кодів знахідок у `knowledge/findings/*.yaml`.
4. Позначте клас `@register` і імпортуйте модуль у `checks/builtin.py`
   (або оголосіть entry point `sec_auditor.checks` у своєму пакеті — це плагін).

Фреймворк сам примушує етичні правила: режим перевірки (`mode`) автоматично
підставляється в кожен її запит, тож пасивна перевірка фізично не може зробити
активний запит, а активна — працює лише з дозволом.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from importlib.metadata import entry_points
from typing import TYPE_CHECKING, ClassVar

from sec_auditor.models import Category, Intensity, Mode, Severity
from sec_auditor.targets import Target, TargetKind

if TYPE_CHECKING:
    from sec_auditor.engine.context import CheckContext


@dataclass(frozen=True)
class PlannedRequest:
    """Запит, який перевірка ЗБИРАЄТЬСЯ зробити — для dry-run і переказу плану."""

    kind: str  # "http" | "dns" | "tls"
    what: str
    why: str


class Check(ABC):
    id: ClassVar[str]  # стабільний ідентифікатор, напр. "web.headers"
    name: ClassVar[str]  # назва у звіті
    category: ClassVar[Category]
    severity: ClassVar[Severity]  # НАЙВИЩИЙ рівень, який перевірка може дати
    mode: ClassVar[Mode] = Mode.PASSIVE
    target_kinds: ClassVar[frozenset[TargetKind]]
    min_intensity: ClassVar[Intensity] = Intensity.QUICK
    description: ClassVar[str]  # що робить, людською мовою
    why_safe: ClassVar[str]  # чому це безпечно для цілі (показується під час скану)
    # Для SAFE-ACTIVE обов'язково: що саме є безпечним доказом і чому він нешкідливий.
    safe_proof: ClassVar[str] = ""
    codes: ClassVar[tuple[str, ...]] = ()  # коди знахідок, які може видати перевірка
    # Власний ліміт часу (с) для довгих локальних перевірок (секрети в історії git тощо).
    # None — загальний `Settings.check_timeout`.
    timeout_s: ClassVar[float | None] = None

    def planned_requests(self, target: Target, intensity: Intensity) -> list[PlannedRequest]:
        return []

    @abstractmethod
    async def run(self, ctx: CheckContext) -> None:
        """Виконує перевірку. Знахідки — через ctx.add(), позитив — через ctx.ok()."""


REGISTRY: dict[str, type[Check]] = {}

_REQUIRED = ("id", "name", "category", "severity", "target_kinds", "description", "why_safe")


def register(cls: type[Check]) -> type[Check]:
    """Декоратор: перевіряє, що клас повністю описаний, і додає його в реєстр."""
    missing = [attr for attr in _REQUIRED if not getattr(cls, attr, None)]
    if missing:
        raise TypeError(f"{cls.__name__}: не заповнено {', '.join(missing)}")
    if cls.mode is Mode.SAFE_ACTIVE and not cls.safe_proof.strip():
        raise TypeError(
            f"{cls.__name__}: активна перевірка мусить описати safe_proof — "
            "що є безпечним доказом і чому він нешкідливий"
        )
    existing = REGISTRY.get(cls.id)
    if existing is not None and existing is not cls:
        raise TypeError(f"Перевірка з id {cls.id!r} вже зареєстрована ({existing.__name__})")
    REGISTRY[cls.id] = cls
    return cls


_loaded = False


def load_checks() -> dict[str, type[Check]]:
    """Вбудовані перевірки + плагіни з entry points `sec_auditor.checks`."""
    global _loaded
    if not _loaded:
        import sec_auditor.checks.builtin  # noqa: F401 — імпорт реєструє вбудовані перевірки

        for ep in entry_points(group="sec_auditor.checks"):
            plugin = ep.load()
            if isinstance(plugin, type) and issubclass(plugin, Check):
                register(plugin)
        _loaded = True
    return dict(REGISTRY)
