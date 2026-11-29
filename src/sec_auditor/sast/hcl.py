"""Мінімальний розбір HCL (Terraform) — лише структура, без обчислення.

Бібліотеки HCL для Python або потребують компіляції, або нового завантаження, тож тут власний
розбір: лексер (рядки з `${…}`, heredoc `<<EOF`, коментарі `#`, `//`, `/* */`) і дерево блоків
`тип "мітка" "мітка" { атрибут = вираз … }`. Вирази НЕ обчислюються: зберігаємо сирий текст і,
якщо це проста константа (рядок, число, true/false чи список рядків), — її значення. Змінні,
функції, `count`, модулі не розкриваються — це чесне обмеження: `cidr_blocks = var.cidrs`
лишається невідомим і знахідкою не стає.

Межі: глибина блоків ≤ 64, токенів ≤ 500 000; інакше `HclError` (файл — «помилка розбору»).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

MAX_DEPTH = 64
MAX_TOKENS = 500_000
_HEREDOC = re.compile(r"<<(-?)([A-Za-z_][A-Za-z0-9_]*)\n")


class HclError(ValueError):
    """HCL не розібрано (синтаксис, глибина, розмір)."""


@dataclass
class Attr:
    name: str
    raw: str
    line: int
    value: Any = None  # константа, якщо вираз простий; інакше None

    @property
    def strings(self) -> list[str]:
        """Усі рядкові константи у виразі (для списків і `jsonencode({...})`)."""
        return re.findall(r'"((?:[^"\\]|\\.){0,500})"', self.raw)


@dataclass
class Block:
    type: str
    labels: list[str]
    line: int
    attrs: dict[str, Attr] = field(default_factory=dict)
    blocks: list[Block] = field(default_factory=list)

    def children(self, kind: str) -> list[Block]:
        return [b for b in self.blocks if b.type == kind]

    def get(self, name: str) -> Any:
        attr = self.attrs.get(name)
        return attr.value if attr else None


@dataclass
class _Tok:
    kind: str  # ident | string | number | heredoc | punct | newline
    text: str
    line: int


def _tokens(text: str) -> list[_Tok]:
    tokens: list[_Tok] = []
    i, n, line = 0, len(text), 1
    while i < n:
        if len(tokens) > MAX_TOKENS:
            raise HclError("файл HCL завеликий")
        c = text[i]
        if c == "\n":
            tokens.append(_Tok("newline", "\n", line))
            line += 1
            i += 1
        elif c in " \t\r":
            i += 1
        elif c == "#" or text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            line += text.count("\n", i, end)
            i = end
        elif c == '"':
            j, depth = i + 1, 0
            while j < n:
                ch = text[j]
                if ch == "\\":
                    j += 2
                    continue
                if text.startswith("${", j):
                    depth += 1
                    j += 2
                    continue
                if ch == "}" and depth:
                    depth -= 1
                elif (ch == '"' and not depth) or (ch == "\n" and not depth):
                    break
                j += 1
            tokens.append(_Tok("string", text[i : j + 1], line))
            line += text.count("\n", i, j)
            i = j + 1
        elif text.startswith("<<", i) and (m := _HEREDOC.match(text, i)):
            marker = m.group(2)
            end_re = re.compile(r"^\s*" + re.escape(marker) + r"\s*$", re.M)
            body_start = m.end()
            close = end_re.search(text, body_start)
            stop = close.start() if close else n
            after = close.end() if close else n
            tokens.append(_Tok("heredoc", text[body_start:stop], line))
            line += text.count("\n", i, after)
            i = after
        elif c.isalpha() or c == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_-.*[]"):
                j += 1
            tokens.append(_Tok("ident", text[i:j], line))
            i = j
        elif c.isdigit():
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "."):
                j += 1
            tokens.append(_Tok("number", text[i:j], line))
            i = j
        else:
            tokens.append(_Tok("punct", c, line))
            i += 1
    return tokens


def _unquote(tok: _Tok) -> str:
    return tok.text[1:-1].replace('\\"', '"').replace("\\\\", "\\")


def _constant(toks: list[_Tok]) -> Any:
    sig = [t for t in toks if t.kind != "newline"]
    if len(sig) == 1:
        t = sig[0]
        if t.kind == "string" and "${" not in t.text:
            return _unquote(t)
        if t.kind == "heredoc":
            return t.text
        if t.kind == "number":
            try:
                return int(t.text)
            except ValueError:
                return t.text
        if t.kind == "ident" and t.text in ("true", "false"):
            return t.text == "true"
        return None
    if sig and sig[0].text == "[" and sig[-1].text == "]":
        inner = [t for t in sig[1:-1] if t.text != ","]
        if all(t.kind == "string" and "${" not in t.text for t in inner):
            return [_unquote(t) for t in inner]
    return None


class _Parser:
    def __init__(self, tokens: list[_Tok]) -> None:
        self.toks = tokens
        self.pos = 0

    def peek(self) -> _Tok | None:
        return self.toks[self.pos] if self.pos < len(self.toks) else None

    def body(self, block: Block, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise HclError(f"вкладеність блоків HCL глибша за {MAX_DEPTH}")
        while (tok := self.peek()) is not None:
            if tok.kind == "newline" or tok.text == ",":
                self.pos += 1
                continue
            if tok.text == "}":
                self.pos += 1
                return
            if tok.kind not in ("ident", "string"):
                self.pos += 1  # незнайомий токен — пропускаємо, а не падаємо
                continue
            name = _unquote(tok) if tok.kind == "string" else tok.text
            self.pos += 1
            nxt = self.peek()
            if nxt is not None and nxt.text in ("=", ":"):
                self.pos += 1
                block.attrs[name] = self.expression(name, tok.line)
                continue
            labels: list[str] = []
            while (
                (nxt := self.peek()) is not None
                and nxt.kind in ("string", "ident")
                and nxt.text != "{"
            ):
                labels.append(_unquote(nxt) if nxt.kind == "string" else nxt.text)
                self.pos += 1
            if nxt is not None and nxt.text == "{":
                self.pos += 1
                child = Block(name, labels, tok.line)
                self.body(child, depth + 1)
                block.blocks.append(child)

    def expression(self, name: str, line: int) -> Attr:
        start = self.pos
        depth = 0
        while (tok := self.peek()) is not None:
            if tok.text in "([{" and tok.kind == "punct":
                depth += 1
            elif tok.text in ")]}" and tok.kind == "punct":
                if depth == 0:
                    break  # кінець блоку, у якому стоїть атрибут
                depth -= 1
            elif tok.kind == "newline" and depth == 0:
                break
            self.pos += 1
        toks = self.toks[start : self.pos]
        raw = " ".join(t.text for t in toks if t.kind != "newline")
        return Attr(name, raw[:20_000], line, _constant(toks))


def parse(text: str) -> Block:
    """Корінь файлу: `Block("file")` з блоками верхнього рівня (resource, data, variable…)."""
    root = Block("file", [], 1)
    _Parser(_tokens(text)).body(root, 0)
    return root
