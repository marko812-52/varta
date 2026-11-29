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
                raise UnsafeYaml(
                    f"вкладеність YAML глибша за {MAX_DEPTH} рівнів — файл не розбираю"
                )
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


# --- з номерами рядків (етап 6: Kubernetes, compose, GitHub Actions) ----------------------------


class LineMap(dict[Any, Any]):
    """Словник YAML, що пам'ятає, на якому рядку почався він сам і кожен його ключ."""

    line: int = 0
    key_lines: dict[Any, int]

    def line_of(self, key: Any) -> int:
        return getattr(self, "key_lines", {}).get(key, self.line)


class _LineLoader(_StrictLoader):
    def construct_line_map(self, node: yaml.MappingNode) -> Any:
        data = LineMap()
        data.line = node.start_mark.line + 1
        data.key_lines = {}
        yield data
        data.update(self.construct_mapping(node))
        for key_node, _value in node.value:
            try:
                key = self.construct_object(key_node)
                data.key_lines[key] = key_node.start_mark.line + 1
            except TypeError:  # нехешований ключ — без номера рядка
                continue


_LineLoader.add_constructor("tag:yaml.org,2002:map", _LineLoader.construct_line_map)


def load_all_lines(text: str) -> list[Any]:
    """Як `load_all`, але словники — `LineMap` з номерами рядків (ті самі обмеження)."""
    loader = _LineLoader(text)
    documents: list[Any] = []
    try:
        while loader.check_data():
            if len(documents) >= MAX_DOCUMENTS:
                raise UnsafeYaml(f"у файлі понад {MAX_DOCUMENTS} документів YAML — решту пропущено")
            documents.append(loader.get_data())
    finally:
        loader.dispose()
    return documents
