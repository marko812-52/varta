"""Лексичні правила для JS/TS (і базово — PHP, Java, Go, C#) без зовнішніх бібліотек розбору.

Повноцінний розбирач JS/TS без компіляції під Windows і без нових завантажень недоступний, тож
рушій чесно лексичний, а впевненість його знахідок — нижча, ніж у Python за `ast`:

1. `lex()` за один прохід (лінійно, без регулярних виразів) будує два «види» файлу тієї ж
   довжини: `code` — без коментарів; `blank` — ще й без вмісту рядків, шаблонних рядків і
   регулярних виразів (лапки лишаються, вирази `${…}` усередині шаблонів — теж). Номери рядків і
   позиції збігаються з оригіналом.
2. Правило — регулярний вираз по `blank` (за замовчуванням) чи `code`. Вирази правил — без
   вкладених повторень і з обмеженими `{0,N}`; тест на ReDoS ганяє їх по довгих «злих» рядках.
3. Потік даних — простий: змінна, якій присвоєно щось із джерела (`req.query`, `location.hash`,
   `$_GET`, `r.FormValue(`…), або вираз з іншої такої змінної — «брудна» до кінця файлу. Якщо
   аргумент небезпечного виклику містить джерело чи брудну змінну — це «Підтверджено».

Умови `match` лексичного правила:
* `pattern` — регулярний вираз (обов'язково); `view: code|blank` (не `on`: YAML 1.1 читає його як true);
* `arg: nonliteral` — перший аргумент після збігу не є простим рядком-константою;
* `arg: tainted` — аргумент містить джерело даних чи брудну змінну (або `taint: true` у правилі);
* `unless` — регулярний вираз; якщо він є в аргументі чи рядку — не спрацьовує (напр. DOMPurify);
* `line_mentions` — регулярний вираз, який має бути в тому ж рядку (напр. password для md5);
* `file_unless` — регулярний вираз; якщо він є будь-де у файлі — правило мовчить.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from sec_auditor.sast.common import Hit, snippet
from sec_auditor.sast.rules import Rule

MAX_SOURCE = (
    1_000_000  # мініфіковані «простирадла» сюди не потрапляють (їх пропускаємо як згенеровані)
)
MAX_ARG = 600

SUFFIX_LANGUAGE = {
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "javascript", ".tsx": "javascript", ".mts": "javascript", ".cts": "javascript",
    ".vue": "javascript", ".svelte": "javascript",
    ".php": "php", ".phtml": "php",
    ".java": "java", ".kt": "java",
    ".go": "go",
    ".cs": "csharp",
}  # fmt: skip

SOURCES = {
    "javascript": re.compile(
        r"\breq\.(?:query|body|params|cookies|headers|url|originalUrl)\b|\brequest\.(?:query|body|params|payload)\b"
        r"|\bctx\.(?:query|params|request\.body)\b|\blocation\.(?:search|hash|href|pathname)\b"
        r"|\bdocument\.(?:URL|documentURI|referrer|cookie|location)\b|\bwindow\.name\b"
        r"|\bnew\s+URLSearchParams\b|\bprocess\.argv\b|\bevent\.data\b|\bsearchParams\.get\("
    ),
    "php": re.compile(
        r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\bfile_get_contents\(\s*['\"]php://input"
    ),
    "java": re.compile(
        r"\.getParameter(?:Values)?\(|\.getQueryString\(|\.getHeader\(|@RequestParam\b|@PathVariable\b|@RequestBody\b"
    ),
    "go": re.compile(
        r"\.URL\.Query\(\)|\.FormValue\(|\.PostFormValue\(|\bmux\.Vars\(|\.Param\(|\.Query\(\s*\""
    ),
    "csharp": re.compile(
        r"\bRequest\.(?:Query|Form|QueryString|Params|Cookies|Headers)\b|\[From(?:Query|Body|Route|Form)\]"
    ),
}
ASSIGN = {
    "javascript": re.compile(
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*(?::\s*[\w<>\[\]|]{1,40}\s*)?=\s*([^;\n]{1,300})"
    ),
    "php": re.compile(r"(\$[A-Za-z_]\w{0,60})\s*=\s*([^;\n]{1,300})"),
    "java": re.compile(r"\b([A-Za-z_]\w{0,60})\s*=\s*([^;\n]{1,300})"),
    "go": re.compile(r"\b([A-Za-z_]\w{0,60})(?:\s*,\s*\w{1,60})?\s*:?=\s*([^;\n]{1,300})"),
    "csharp": re.compile(r"\b([A-Za-z_]\w{0,60})\s*=\s*([^;\n]{1,300})"),
}
DESTRUCTURE = re.compile(r"\b(?:const|let|var)\s*\{([^}]{1,300})\}\s*=\s*([^;\n]{1,200})")
# Обидва варіанти параметра: JS `(req, res)` і Java/Spring `@RequestParam String name`.
ANNOTATED_PARAM = re.compile(
    r"@(?:RequestParam|PathVariable|RequestBody)(?:\([^)]{0,100}\))?\s+(?:final\s+)?[\w<>\[\],.? ]{1,60}?\s+(\w{1,60})\s*[,)]"
)
_REGEX_PREV = set("(,=:[!&|?{};+-*%<>~^") | {""}
_REGEX_KEYWORDS = (
    "return",
    "typeof",
    "case",
    "in",
    "of",
    "delete",
    "void",
    "throw",
    "new",
    "else",
    "do",
    "yield",
    "await",
)


def lex(text: str, *, hash_comments: bool = False, backtick: bool = True) -> tuple[str, str]:
    """(`code`, `blank`) однакової довжини з оригіналом; переводи рядків збережено."""
    code = list(text)
    blank = list(text)
    n = len(text)
    i = 0
    template_depth: list[int] = []  # глибина фігурних дужок у кожному відкритому `${`
    prev = ""  # попередній значущий символ (для розпізнавання /регулярних виразів/)
    word = ""

    def wipe(start: int, end: int, *, both: bool) -> None:
        for k in range(start, min(end, n)):
            if text[k] != "\n":
                blank[k] = " "
                if both:
                    code[k] = " "

    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if (c == "/" and nxt == "/") or (hash_comments and c == "#" and nxt != "["):
            end = text.find("\n", i)
            end = n if end < 0 else end
            wipe(i, end, both=True)
            i = end
            continue
        if c == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            wipe(i, end, both=True)
            i = end
            continue
        if c in "\"'" or (c == "`" and backtick):
            quote = c
            j = i + 1
            while j < n:
                ch = text[j]
                if ch == "\\":
                    j += 2
                    continue
                if ch == quote:
                    break
                if ch == "\n" and quote != "`":
                    break  # незакритий рядок — відновлюємося на кінці рядка
                if quote == "`" and ch == "$" and j + 1 < n and text[j + 1] == "{":
                    break
                j += 1
            wipe(i + 1, j, both=False)
            if quote == "`" and j < n and text[j] == "$":
                template_depth.append(0)
                i = j + 2
                prev = "{"
                continue
            i = j + 1
            prev = quote
            word = ""
            continue
        if c == "}" and template_depth:
            if template_depth[-1] == 0:
                template_depth.pop()
                # продовження шаблонного рядка після `}`
                j = i + 1
                while j < n:
                    ch = text[j]
                    if ch == "\\":
                        j += 2
                        continue
                    if ch == "`" or (ch == "$" and j + 1 < n and text[j + 1] == "{"):
                        break
                    j += 1
                wipe(i + 1, j, both=False)
                if j < n and text[j] == "$":
                    template_depth.append(0)
                    i = j + 2
                    prev = "{"
                else:
                    i = j + 1
                    prev = "`"
                continue
            template_depth[-1] -= 1
        elif c == "{" and template_depth:
            template_depth[-1] += 1
        if c == "/" and (prev in _REGEX_PREV or word in _REGEX_KEYWORDS):
            j = i + 1
            in_class = False
            while j < n and text[j] != "\n":
                ch = text[j]
                if ch == "\\":
                    j += 2
                    continue
                if ch == "[":
                    in_class = True
                elif ch == "]":
                    in_class = False
                elif ch == "/" and not in_class:
                    break
                j += 1
            if j < n and text[j] == "/":
                wipe(i + 1, j, both=False)
                i = j + 1
                prev = "/"
                word = ""
                continue
        if not c.isspace():
            if c.isalnum() or c in "_$":
                word = word + c if prev.isalnum() or prev in "_$" else c
            else:
                word = ""
            prev = c
        i += 1
    return "".join(code), "".join(blank)


@dataclass
class _Taint:
    names: dict[str, tuple[int, str]]  # змінна → (рядок, джерело)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _arg_region(view: str, start: int) -> str:
    """Текст від позиції збігу до закривної дужки виклику (не довше за MAX_ARG)."""
    depth = 0
    end = min(len(view), start + MAX_ARG)
    for k in range(start, end):
        ch = view[k]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return view[start:k]
        elif ch in ";\n" and depth <= 0 and k > start:
            return view[start:k]
    return view[start:end]


# «Динамічний» рядок: шаблон із `${}`, конкатенація з лапками, форматування — для кожної мови своє.
DYNAMIC = {
    "javascript": re.compile(r"`[^`]{0,400}\$\{|[\"'`]\s*\+|\+\s*[\"'`\w(]"),
    "php": re.compile(r"[\"']\s*\.|\.\s*[\"'$]|\"[^\"\n]{0,400}\$[\w{]|\bsprintf\("),
    "java": re.compile(r"[\"']\s*\+|\+\s*[\"'\w(]|String\.format\(|\.formatted\("),
    "go": re.compile(r"[\"`]\s*\+|\+\s*[\"`\w(]|fmt\.Sprintf\("),
    "csharp": re.compile(r"[\"']\s*\+|\+\s*[\"'\w(]|String\.Format\(|\$\"|\$@\""),
}
SQL_WORDS = re.compile(
    r"(?i)\b(?:select|insert|update|delete|replace|drop|create|alter|where|union)\b"
)
_PLAIN_LITERAL = re.compile(r"^\s*\(?\s*(['\"`])\s*\1\s*(?:[,)]|$)")


class LexicalFile:
    def __init__(self, text: str, rel: str, language: str) -> None:
        self.rel = rel
        self.language = language
        self.text = text
        self.lines = text.splitlines()
        self.code, self.blank = lex(
            text, hash_comments=language == "php", backtick=language in ("javascript", "go")
        )
        self.code_lines = self.code.splitlines()
        self.taint = self._taint()

    def _taint(self) -> _Taint:
        source = SOURCES.get(self.language)
        names: dict[str, tuple[int, str]] = {}
        if source is None:
            return _Taint(names)
        assign = ASSIGN[self.language]
        for _ in range(2):
            for match in assign.finditer(self.code):
                name, rhs = match.group(1), match.group(2)
                found = source.search(rhs)
                via = found.group(0) if found else next((n for n in names if _mentions(rhs, n)), "")
                if via and name not in names:
                    line = _line_of(self.code, match.start())
                    names[name] = (line, names[via][1] if via in names else via)
            if self.language == "javascript":
                for match in DESTRUCTURE.finditer(self.code):
                    found = source.search(match.group(2))
                    if found:
                        line = _line_of(self.code, match.start())
                        for part in match.group(1).split(","):
                            local = part.split(":")[-1].split("=")[0].strip()
                            if (
                                re.fullmatch(r"[A-Za-z_$][\w$]*", local or "")
                                and local not in names
                            ):
                                names[local] = (line, found.group(0))
        if self.language == "java":
            for match in ANNOTATED_PARAM.finditer(self.code):
                names.setdefault(
                    match.group(1), (_line_of(self.code, match.start()), "параметр запиту")
                )
        return _Taint(names)

    def tainted(self, region: str, line: int) -> tuple[str, int | None]:
        source = SOURCES.get(self.language)
        if source is not None:
            found = source.search(region)
            if found:
                return found.group(0).rstrip("("), line
        for name, (where, origin) in self.taint.names.items():
            if where <= line and _mentions(region, name):
                return origin.rstrip("("), where
        return "", None

    def run(self, rules: Sequence[Rule]) -> list[Hit]:
        hits: dict[tuple[str, int], Hit] = {}
        for rule in rules:
            if rule.files_re is not None and not rule.files_re.search(self.rel):
                continue
            for cond, pattern in zip(rule.spec.match, rule.compiled, strict=True):
                if pattern is None:
                    continue
                if cond.get("file_unless") and re.search(cond["file_unless"], self.code):
                    continue
                if cond.get("file_requires") and not re.search(cond["file_requires"], self.code):
                    continue
                view = self.code if cond.get("view") == "code" else self.blank
                for match in pattern.finditer(view):
                    hit = self._check(rule, cond, match)
                    if hit is not None:
                        key = (hit.rule_id, hit.line)
                        if key not in hits or (hit.tainted and not hits[key].tainted):
                            hits[key] = hit
        return sorted(hits.values(), key=lambda h: (h.line, h.rule_id))

    def _check(self, rule: Rule, cond: dict[str, Any], match: re.Match[str]) -> Hit | None:
        line = _line_of(self.blank, match.start())
        code_line = self.code_lines[line - 1] if line <= len(self.code_lines) else ""
        region_code = _arg_region(self.code, match.end())
        region_blank = _arg_region(self.blank, match.end())
        if cond.get("unless") and (
            re.search(cond["unless"], region_code) or re.search(cond["unless"], code_line)
        ):
            return None
        if cond.get("line_mentions") and not re.search(cond["line_mentions"], code_line, re.I):
            return None
        arg = cond.get("arg")
        if arg == "nonliteral" and _PLAIN_LITERAL.match(region_blank):
            return None
        source, source_line = self.tainted(region_code, line)
        dynamic = DYNAMIC[self.language].search(region_code) is not None
        if arg == "dynamic" and not dynamic:
            return None
        if arg == "dynamic_or_tainted" and not dynamic and not source:
            return None
        if cond.get("sql") and not SQL_WORDS.search(region_code):
            return None
        if (arg == "tainted" or rule.spec.taint) and not source:
            return None
        raw = self.lines[line - 1] if line <= len(self.lines) else ""
        return Hit(
            rule_id=rule.id,
            rel=self.rel,
            line=line,
            code=snippet(raw),
            tainted=bool(source),
            source=source,
            source_line=source_line,
        )


def _mentions(text: str, name: str) -> bool:
    if name.startswith("$"):
        return re.search(re.escape(name) + r"\b", text) is not None
    return re.search(r"(?<![\w$.])" + re.escape(name) + r"\b", text) is not None


def language_of(rel: str) -> str | None:
    lower = rel.lower()
    dot = lower.rfind(".")
    return SUFFIX_LANGUAGE.get(lower[dot:]) if dot >= 0 else None


def scan_lexical(text: str, rel: str, language: str, rules: Sequence[Rule]) -> list[Hit]:
    if len(text) > MAX_SOURCE:
        return []
    applicable = [r for r in rules if r.language == language and r.spec.engine == "lexical"]
    if not applicable:
        return []
    return LexicalFile(text, rel, language).run(applicable)
