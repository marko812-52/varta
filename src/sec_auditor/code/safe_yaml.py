"""Безпечне читання YAML з чужих файлів (lock-файли, а з етапу 6 — Kubernetes, compose, Actions).

`yaml.safe_load` уже не створює довільних Python-об'єктів, але ще лишаються дві атаки:
* «мільярд сміхів» через якорі й посилання (`&a [*b, *b, …]`): у пам'яті спільні об'єкти, а
  наш обхід дерева розгортав би їх експоненційно;
* надглибока вкладеність `[[[[…]]]]` — рекурсія без кінця.

Тому `load()`: SafeLoader (без тегів Python), без посилань `*alias` (lock-файлам і маніфестам
вони не потрібні; Kubernetes-маніфести з якорями — рідкість, і для перевірки безпечніше
відмовити, ніж розгорнути бомбу), глибина не більша за `MAX_DEPTH`, документів — не більше
`MAX_DOCUMENTS` (для файлів із кількома `---`).
"""

from __future__ import annotations

from typing import Any

import yaml
from yaml.nodes import Node

MAX_DEPTH = 64
MAX_DOCUMENTS = 200


class UnsafeYaml(yaml.YAMLError):
    """Файл YAML не розбираємо: посилання-якорі, завелика глибина чи забагато документів."""


class _StrictLoader(yaml.SafeLoader):
    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._depth = 0

    def compose_node(self, parent: Node | None, index: Any) -> Node | None:
        if self.check_event(yaml.AliasEvent):
            raise UnsafeYaml("посилання YAML (*якір) не підтримуються — файл не розбираю")
        self._depth += 1
        try:
            if self._depth > MAX_DEPTH:
                raise UnsafeYaml(f"вкладеність YAML глибша за {MAX_DEPTH} рівнів — файл не розбираю")
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1


def load(text: str) -> Any:
    """Один документ YAML (як `yaml.safe_load`), але з обмеженнями вище."""
    loader = _StrictLoader(text)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def load_all(text: str) -> list[Any]:
    """Усі документи файлу (`---`), не більше MAX_DOCUMENTS."""
    loader = _StrictLoader(text)
    documents: list[Any] = []
    try:
        while loader.check_data():
            if len(documents) >= MAX_DOCUMENTS:
                raise UnsafeYaml(f"у файлі понад {MAX_DOCUMENTS} документів YAML — решту пропущено")
            documents.append(loader.get_data())
    finally:
        loader.dispose()
    return documents
