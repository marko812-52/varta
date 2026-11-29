"""Правила для Python за синтаксичним деревом (`ast`) — код НЕ імпортується й не виконується.

Що вміє рушій:
* повні імена викликів з урахуванням імпортів (`import subprocess as sp` → `sp.run` = `subprocess.run`,
  `from flask import request` → `request.args` = `flask.request.args`);
* простий потік даних source → sink у межах однієї функції: змінна, якій присвоєно щось із
  `request.args`/`input()`/параметра маршруту (або вираз із такою змінною), вважається «брудною»;
  якщо вона доходить до небезпечного виклику — знахідка «Підтверджено» (два спостереження: джерело
  і місце використання). Між функціями й файлами потік не відстежується — це чесне обмеження;
* «динамічні» рядки: конкатенація, `%`, f-рядок, `.format()`, `.join()` — і змінні з ними.

Типи умов `match` (будь-яка з переліку спрацьовує):
* `kind: call` — виклик; `names` (шаблони fnmatch повного імені), далі необов'язково:
  `arg` + `arg_is` (dynamic | nonliteral | literal | tainted | dynamic_or_tainted),
  `arg_regex` (рядкова константа аргументу), `arg_mentions` (імена в аргументі, напр. password),
  `sql: true` (у виразі є SQL-слово), `kwargs` (ключ → константа), `kwarg_unsafe`
  (ключ → безпечні значення; спрацьовує, якщо ключа немає або значення не з переліку; `pos` —
  позиційний номер того ж аргументу), `kwargs_missing` (список прапорців, яких бракує чи вони False),
  `kwarg_dict` (ключ → {поле: значення} у словнику-константі), `kwarg_contains` (ключ → рядок у
  списку), `any_arg` (шаблони імен серед аргументів, напр. `*.MODE_ECB`), `context` (регулярний
  вираз імені змінної, якій присвоюється результат, чи імені функції).
* `kind: assign` — присвоєння; `names` (ціль: `DEBUG`, `app.debug`, `app.config.SECRET_KEY`),
  `value`: `{equals: …}` | `{literal_string: true}` | `{contains: "*"}` | `{names: [...]}`.
* `kind: decorator` — декоратор функції з `names`.
* `kind: assert` — `assert`, у виразі якого є імена за `mentions`.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any

from sec_auditor.sast.common import Hit, snippet
from sec_auditor.sast.rules import Rule

MAX_SOURCE = 2_000_000
SQL_WORDS = re.compile(
    r"\b(select|insert|update|delete|replace|create|drop|alter|where|from|values|union|exec)\b",
    re.I,
)
SOURCE_RE = re.compile(
    r"^(?:flask\.|bottle\.|quart\.|sanic\.|werkzeug\.|starlette\.requests\.|django\.http\.)?request\."
    r"(?:args|form|values|json|data|files|cookies|headers|get_json|get_data|stream|view_args|"
    r"GET|POST|COOKIES|META|FILES|body|query_params|path_params|query|params|match_info|"
    r"query_string|path|full_path|url|environ)\b"
    r"|^(?:builtins\.)?input$|^sys\.argv\b|^(?:flask\.)?request$|^self\.request\.(?:GET|POST|body|query_params|data)\b"
)
ROUTE_DECORATORS = (
    "*.route",
    "*.get",
    "*.post",
    "*.put",
    "*.patch",
    "*.delete",
    "*.api_route",
    "*.websocket",
)
NOT_TAINTED_PARAMS = frozenset({"self", "cls", "request", "req", "db", "session", "app"})


class PythonParseError(Exception):
    """Файл не вдалося розібрати (синтаксис, глибина, пам'ять) — це `error`, а не «чисто»."""


@dataclass
class _Scope:
    node: ast.AST
    name: str
    tainted: dict[str, tuple[int, str]] = field(default_factory=dict)  # змінна → (рядок, джерело)
    dynamic: dict[str, tuple[int, bool]] = field(default_factory=dict)  # змінна → (рядок, є SQL)


# Виклики, результат яких уже не «сирі» дані користувача для БУДЬ-ЯКОГО приймача: число, булеве,
# UUID. Специфічні очисники (basename — лише для шляхів, shlex.quote — лише для команд,
# html.escape — лише для HTML) тут свідомо не враховано: глобально вони б ховали інші ін'єкції.
SANITIZERS = frozenset(
    {"int", "float", "bool", "uuid.UUID", "len"}
)  # fmt: skip


class PythonFile:
    def __init__(self, text: str, rel: str) -> None:
        if len(text) > MAX_SOURCE:
            raise PythonParseError("файл завеликий для розбору")
        try:
            self.tree = ast.parse(text, filename=rel, type_comments=False)
        except SyntaxError as exc:
            raise PythonParseError(f"SyntaxError, рядок {exc.lineno or '?'}") from None
        except (RecursionError, MemoryError) as exc:
            raise PythonParseError(f"{type(exc).__name__}: надто глибока вкладеність") from None
        except ValueError as exc:  # напр., нульовий байт у вихідному коді
            raise PythonParseError(f"ValueError: {str(exc)[:80]}") from None
        self.rel = rel
        self.lines = text.splitlines()
        self.parent: dict[ast.AST, ast.AST] = {}
        stack: list[ast.AST] = [self.tree]
        while stack:  # без рекурсії: вкладеність дерева не впирається в стек Python
            node = stack.pop()
            for child in ast.iter_child_nodes(node):
                self.parent[child] = node
                stack.append(child)
        self.aliases = self._aliases()
        self._scopes: dict[ast.AST, _Scope] = {}

    # --- імена ---------------------------------------------------------------------------------

    def _aliases(self) -> dict[str, str]:
        aliases: dict[str, str] = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    aliases[a.asname or a.name.split(".")[0]] = (
                        a.name if a.asname else a.name.split(".")[0]
                    )
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for a in node.names:
                    if a.name != "*":
                        aliases[a.asname or a.name] = f"{node.module}.{a.name}"
        return aliases

    def qualname(self, node: ast.AST | None) -> str | None:
        parts: list[str] = []
        depth = 0
        while node is not None and depth < 50:
            depth += 1
            if isinstance(node, ast.Attribute):
                parts.append(node.attr)
                node = node.value
            elif isinstance(node, ast.Subscript):
                key = node.slice
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    parts.append(key.value)
                node = node.value
            elif isinstance(node, ast.Call):
                inner = self.qualname(node.func) if depth < 10 else None
                if inner is None:
                    return None
                parts.append(inner + "()")
                break
            elif isinstance(node, ast.Name):
                parts.append(self.aliases.get(node.id, node.id))
                break
            else:
                return None
        else:
            return None
        return ".".join(reversed(parts))

    def line(self, number: int) -> str:
        return self.lines[number - 1] if 0 < number <= len(self.lines) else ""

    # --- області видимості й потік даних ----------------------------------------------------------

    def scope_of(self, node: ast.AST) -> _Scope:
        current: ast.AST | None = node
        while current is not None and not isinstance(
            current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)
        ):
            current = self.parent.get(current)
        owner = current or self.tree
        scope = self._scopes.get(owner)
        if scope is None:
            scope = self._analyse(owner)
            self._scopes[owner] = scope
        return scope

    def _route_params(self, func: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
        for deco in func.decorator_list:
            target = deco.func if isinstance(deco, ast.Call) else deco
            name = self.qualname(target) or ""
            if any(fnmatchcase(name, p) for p in ROUTE_DECORATORS):
                args = [*func.args.posonlyargs, *func.args.args, *func.args.kwonlyargs]
                return [a.arg for a in args if a.arg not in NOT_TAINTED_PARAMS]
        return []

    def _analyse(self, owner: ast.AST) -> _Scope:
        name = getattr(owner, "name", "<модуль>")
        scope = _Scope(owner, name)
        if isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for param in self._route_params(owner):
                scope.tainted[param] = (owner.lineno, f"параметр маршруту «{param}»")
        steps: list[tuple[int, list[ast.AST], ast.AST]] = []
        for node in ast.walk(owner):
            if isinstance(node, ast.Assign):
                steps.append((node.lineno, list(node.targets), node.value))
            elif (
                isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr))
                and node.value is not None
            ):
                steps.append((node.lineno, [node.target], node.value))
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                steps.append((node.lineno, [node.target], node.iter))
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        steps.append((node.lineno, [item.optional_vars], item.context_expr))
        steps.sort(key=lambda s: s[0])
        for _ in range(2):  # другий прохід — для присвоєнь у циклах «назад»
            for line, targets, value in steps:
                taint = self._tainted(value, scope, line)
                dyn = self._dynamic(value, scope, line)
                for target in targets:
                    for leaf in ast.walk(target):
                        if isinstance(leaf, ast.Name):
                            if taint:
                                scope.tainted.setdefault(leaf.id, (line, taint))
                            if dyn is not None:
                                scope.dynamic.setdefault(leaf.id, (line, dyn))
        return scope

    def _unsanitized(self, node: ast.AST) -> list[ast.AST]:
        """Вузли виразу без вмісту викликів-«очисників» (int(), basename, secure_filename…)."""
        found: list[ast.AST] = []
        stack = [node]
        while stack:
            current = stack.pop()
            if isinstance(current, ast.Call) and (self.qualname(current.func) or "") in SANITIZERS:
                continue
            found.append(current)
            stack.extend(ast.iter_child_nodes(current))
        return found

    def _tainted(self, node: ast.AST, scope: _Scope, line: int) -> str:
        """Опис джерела, якщо вираз тягне дані користувача (інакше порожній рядок)."""
        for leaf in self._unsanitized(node):
            if isinstance(leaf, ast.Name):
                known = scope.tainted.get(leaf.id)
                if known and known[0] <= line:
                    return known[1]
                full = self.aliases.get(leaf.id, leaf.id)
                if SOURCE_RE.match(full) and full not in ("request", "flask.request"):
                    return full
            if isinstance(leaf, (ast.Attribute, ast.Subscript, ast.Call)):
                name = self.qualname(leaf.func if isinstance(leaf, ast.Call) else leaf)
                if name and SOURCE_RE.match(name) and name not in ("request", "flask.request"):
                    return name.removesuffix("()")
        return ""

    def _has_sql(self, node: ast.AST) -> bool:
        return any(
            isinstance(leaf, ast.Constant)
            and isinstance(leaf.value, str)
            and SQL_WORDS.search(leaf.value) is not None
            for leaf in ast.walk(node)
        )

    def _psycopg_composable(self, node: ast.AST) -> bool:
        """`sql.SQL("…")` з psycopg / psycopg2 (або `SQL("…")`, імпортований звідти)."""
        if not isinstance(node, ast.Call):
            return False
        name = self.qualname(node.func) or ""
        return name in ("psycopg.sql.SQL", "psycopg2.sql.SQL") or (
            name == "sql.SQL" and "sql" not in self.aliases
        )

    def _dynamic(self, node: ast.AST, scope: _Scope, line: int) -> bool | None:
        """Рядок, зібраний під час роботи. Повертає «є SQL-слово» або None, якщо не динамічний."""
        if isinstance(node, ast.JoinedStr) and any(
            isinstance(v, ast.FormattedValue) for v in node.values
        ):
            return self._has_sql(node)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            sides = (node.left, node.right)
            if not all(isinstance(s, ast.Constant) for s in sides) and any(
                isinstance(s, (ast.Constant, ast.JoinedStr, ast.BinOp, ast.Name)) for s in sides
            ):
                inner = [self._dynamic(s, scope, line) for s in sides]
                return self._has_sql(node) or any(bool(i) for i in inner)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("format", "join", "format_map")
        ):
            if self._psycopg_composable(node.func.value) and not self._dynamic(
                node.func.value, scope, line
            ):
                # sql.SQL("… {} …").format(sql.Identifier(t)) — безпечне складання запиту
                # psycopg: значення й імена екрануються драйвером (знайдено на реальному проєкті).
                return None
            return self._has_sql(node)
        if self._psycopg_composable(node) and isinstance(node, ast.Call) and node.args:
            # sql.SQL(f"… {x}") — сам шаблон зібрано з рядків: це вже не безпечне складання.
            return self._dynamic(node.args[0], scope, line)
        if isinstance(node, ast.Name):
            known = scope.dynamic.get(node.id)
            if known and known[0] <= line:
                return known[1]
        return None

    # --- збіги ------------------------------------------------------------------------------------

    def run(self, rules: Sequence[Rule]) -> Iterator[Hit]:
        calls = [r for r in rules if any(c.get("kind") == "call" for c in r.spec.match)]
        assigns = [r for r in rules if any(c.get("kind") == "assign" for c in r.spec.match)]
        decos = [r for r in rules if any(c.get("kind") == "decorator" for c in r.spec.match)]
        asserts = [r for r in rules if any(c.get("kind") == "assert" for c in r.spec.match)]
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call) and calls:
                name = self.qualname(node.func)
                if name:
                    yield from self._match_call(node, name, calls)
            elif (
                isinstance(node, (ast.Assign, ast.AnnAssign)) and assigns and node.value is not None
            ):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    tname = self.qualname(target)
                    if tname:
                        yield from self._match_assign(node, tname, node.value, assigns)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and decos:
                for deco in node.decorator_list:
                    dname = self.qualname(deco.func if isinstance(deco, ast.Call) else deco) or ""
                    for rule in decos:
                        for cond in rule.spec.match:
                            if cond.get("kind") == "decorator" and _named(dname, cond):
                                yield self._hit(rule, deco.lineno)
            elif isinstance(node, ast.Assert) and asserts:
                names = {
                    self.qualname(n) or ""
                    for n in ast.walk(node.test)
                    if isinstance(n, (ast.Name, ast.Attribute, ast.Call))
                }
                for rule in asserts:
                    for cond in rule.spec.match:
                        pattern = cond.get("mentions")
                        if (
                            cond.get("kind") == "assert"
                            and pattern
                            and any(re.search(pattern, n, re.I) for n in names)
                        ):
                            yield self._hit(rule, node.lineno)
                            break

    def _file_ok(self, cond: dict[str, Any]) -> bool:
        """Умова з `file:` діє лише для файлів, шлях яких відповідає виразу (напр. settings.py)."""
        pattern = cond.get("file")
        return pattern is None or re.search(pattern, self.rel, re.I) is not None

    def _hit(
        self,
        rule: Rule,
        line: int,
        *,
        source: str = "",
        source_line: int | None = None,
        detail: str = "",
    ) -> Hit:
        return Hit(
            rule_id=rule.id,
            rel=self.rel,
            line=line,
            code=snippet(self.line(line)),
            tainted=bool(source),
            source=source,
            source_line=source_line,
            detail=detail,
        )

    def _arg(self, call: ast.Call, index: int | None, keyword: str | None = None) -> ast.AST | None:
        if keyword:
            for kw in call.keywords:
                if kw.arg == keyword:
                    return kw.value
        if index is not None and index < len(call.args):
            arg = call.args[index]
            return None if isinstance(arg, ast.Starred) else arg
        return None

    def _match_call(self, call: ast.Call, name: str, rules: Sequence[Rule]) -> Iterator[Hit]:
        for rule in rules:
            for cond in rule.spec.match:
                if cond.get("kind") != "call" or not _named(name, cond) or not self._file_ok(cond):
                    continue
                result = self._check_call(call, cond, rule)
                if result is not None:
                    yield result
                    break

    def _check_call(self, call: ast.Call, cond: dict[str, Any], rule: Rule) -> Hit | None:
        scope = self.scope_of(call)
        line = call.lineno
        source, source_line, detail = "", None, ""
        if "arg" in cond or "arg_kw" in cond:
            arg = self._arg(call, cond.get("arg"), cond.get("arg_kw"))
            if arg is None:
                return None
            kind = cond.get("arg_is")
            taint = self._tainted(arg, scope, line)
            dyn = self._dynamic(arg, scope, line)
            literal = isinstance(arg, ast.Constant)
            if kind == "dynamic" and dyn is None:
                return None
            if kind == "nonliteral" and literal:
                return None
            if kind == "literal" and not (
                isinstance(arg, ast.Constant) and isinstance(arg.value, (str, bytes)) and arg.value
            ):
                return None
            if kind == "tainted" and not taint:
                return None
            if kind == "dynamic_or_tainted" and dyn is None and not taint:
                return None
            if cond.get("sql") and not (dyn or self._has_sql(arg)):
                return None
            if "arg_regex" in cond and not (
                isinstance(arg, ast.Constant)
                and isinstance(arg.value, str)
                and re.search(cond["arg_regex"], arg.value, re.I)
            ):
                return None
            if "arg_mentions" in cond:
                names = [
                    self.qualname(n) or ""
                    for n in ast.walk(arg)
                    if isinstance(n, (ast.Name, ast.Attribute))
                ]
                if not any(re.search(cond["arg_mentions"], n, re.I) for n in names):
                    return None
            if taint:
                source = taint
                source_line = self._source_line(arg, scope, line)
        if rule.spec.taint and not source:
            return None
        for key, expected in (cond.get("kwargs") or {}).items():
            value = self._arg(call, None, key)
            if not (isinstance(value, ast.Constant) and value.value == expected):
                return None
        for key, safe in (cond.get("kwarg_unsafe") or {}).items():
            value = self._arg(call, cond.get("pos"), key)
            if value is not None and self._value_name(value) in set(safe):
                return None
            if value is None and cond.get("absent_ok"):
                return None
        if cond.get("kwargs_missing"):
            missing = []
            for key in cond["kwargs_missing"]:
                value = self._arg(call, None, key)
                if value is None or (
                    isinstance(value, ast.Constant) and value.value in (False, None, "")
                ):
                    missing.append(key)
            if not missing:
                return None
            detail = ", ".join(missing)
        for key, fields in (cond.get("kwarg_dict") or {}).items():
            value = self._arg(call, None, key)
            if not isinstance(value, ast.Dict):
                return None
            pairs = {
                k.value: v.value
                for k, v in zip(value.keys, value.values, strict=False)
                if isinstance(k, ast.Constant) and isinstance(v, ast.Constant)
            }
            if any(pairs.get(f) != v for f, v in fields.items()):
                return None
        for key, needle in (cond.get("kwarg_contains") or {}).items():
            value = self._arg(call, None, key)
            if value is None:
                return None
            items = [
                n.value
                for n in ast.walk(value)
                if isinstance(n, ast.Constant) and isinstance(n.value, str)
            ]
            if not any(i.lower() == str(needle).lower() for i in items):
                return None
        if cond.get("any_arg"):
            names = [self._value_name(a) for a in [*call.args, *(k.value for k in call.keywords)]]
            if not any(n and any(fnmatchcase(n, p) for p in cond["any_arg"]) for n in names):
                return None
        if "context" in cond and not re.search(cond["context"], self._context(call), re.I):
            return None
        return self._hit(rule, line, source=source, source_line=source_line, detail=detail)

    def _source_line(self, arg: ast.AST, scope: _Scope, line: int) -> int:
        for leaf in ast.walk(arg):
            if (
                isinstance(leaf, ast.Name)
                and leaf.id in scope.tainted
                and scope.tainted[leaf.id][0] <= line
            ):
                return scope.tainted[leaf.id][0]
        return line

    def _value_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Constant):
            return str(node.value)
        if isinstance(node, ast.Call):
            return (self.qualname(node.func) or "") + "()"
        return self.qualname(node) or ""

    def _context(self, call: ast.Call) -> str:
        """Ім'я змінної, якій присвоюють результат, і ім'я функції навколо."""
        names: list[str] = []
        node: ast.AST | None = call
        while node is not None and not isinstance(node, ast.stmt):
            node = self.parent.get(node)
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names += [self.qualname(t) or "" for t in targets]
        names.append(self.scope_of(call).name)  # `def make_token(): return random…` теж рахується
        return " ".join(names)

    def _match_assign(
        self, node: ast.AST, target: str, value: ast.AST, rules: Sequence[Rule]
    ) -> Iterator[Hit]:
        for rule in rules:
            for cond in rule.spec.match:
                if (
                    cond.get("kind") != "assign"
                    or not _named(target, cond)
                    or not self._file_ok(cond)
                ):
                    continue
                if _value_matches(self, value, cond.get("value") or {}):
                    yield self._hit(rule, getattr(node, "lineno", 1))
                    break


def _named(name: str, cond: dict[str, Any]) -> bool:
    return any(fnmatchcase(name, p) for p in cond.get("names", []))


def _value_matches(pf: PythonFile, value: ast.AST, spec: dict[str, Any]) -> bool:
    if not spec:
        return True
    if "equals" in spec:
        return (
            isinstance(value, ast.Constant)
            and value.value == spec["equals"]
            and type(value.value) is type(spec["equals"])
        )
    if spec.get("literal_string"):
        if not (isinstance(value, ast.Constant) and isinstance(value.value, (str, bytes))):
            return False
        text = value.value.decode("latin-1") if isinstance(value.value, bytes) else value.value
        return len(text.strip()) >= int(spec.get("min_len", 1))
    if "contains" in spec:
        items = [
            n.value
            for n in ast.walk(value)
            if isinstance(n, ast.Constant) and isinstance(n.value, str)
        ]
        return spec["contains"] in items
    if "names" in spec:
        name = pf._value_name(value)
        return any(fnmatchcase(name, p) for p in spec["names"])
    return False


def scan_python(text: str, rel: str, rules: Sequence[Rule]) -> list[Hit]:
    """Усі збіги в одному файлі. PythonParseError — файл не розібрано (статус «помилка» для файлу)."""
    pf = PythonFile(text, rel)
    try:
        applicable = [r for r in rules if r.files_re is None or r.files_re.search(rel)]
        hits = list(pf.run(applicable))
    except (RecursionError, MemoryError) as exc:
        raise PythonParseError(f"{type(exc).__name__}: надто складний вираз") from None
    unique: dict[tuple[str, int, str], Hit] = {}
    for hit in hits:
        key = (hit.rule_id, hit.line, hit.detail)
        if key not in unique or (hit.tainted and not unique[key].tainted):
            unique[key] = hit
    return sorted(unique.values(), key=lambda h: (h.line, h.rule_id))
