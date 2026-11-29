"""Модель правила SAST/IaC і завантаження правил з YAML.

Формат одного запису (`sast/rules/*.yaml`):

    SAST-PY-SQL:                       # id правила = код знахідки в каталозі
      title: "…{{file}}…"              # далі — звичайні поля шаблону каталогу
      category: code
      cvss: "CVSS:3.1/…"               # або severity: low
      cwe: [CWE-89]                    # обов'язково
      owasp: ["A03:2021 Injection"]    # обов'язково (OWASP Top 10)
      summary / simple / technical / impact: …
      fix:
        generic: …                     # обов'язково
        example: |                     # обов'язково: «було → стало»
          Було: …
          Стало: …
      rule:
        language: python               # мова чи формат файлу
        engine: python-ast             # python-ast | lexical | iac
        message: "…"                   # коротко, одним рядком
        confidence: medium             # high | medium | low
        match: [{…}, {…}]              # умови (будь-яка з них); типи — у python_engine / lexical
        taint: false                   # true — лише якщо аргумент тягнеться від джерела даних

Каталог читає ті самі файли як шаблони (`rule:` для нього — зайве поле, ігнорується), тож
тексти й умова правила лежать поруч і не розходяться.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from sec_auditor.code import safe_yaml
from sec_auditor.models import Confidence

Engine = Literal["python-ast", "lexical", "iac"]
LANGUAGES = frozenset(
    {
        "python", "javascript", "php", "java", "go", "csharp",
        "dockerfile", "compose", "kubernetes", "terraform", "github-actions", "nginx", "apache",
    }
)  # fmt: skip
# Мови, для яких правила лише базові (кілька лексичних шаблонів) — у звіті це видно.
BASIC_LANGUAGES = frozenset({"php", "java", "go", "csharp"})
ID_RE = re.compile(r"^(?:SAST|IAC)-[A-Z0-9]+(?:-[A-Z0-9]+)+$")
MAX_PATTERN = 2000


class RuleError(ValueError):
    """Правило описано неправильно (повідомлення — людською мовою, з id правила)."""


class RuleSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    language: str
    engine: Engine
    message: str = Field(min_length=3, max_length=300)
    confidence: Confidence
    match: list[dict[str, Any]] = Field(default_factory=list)
    taint: bool = False
    files: str | None = None  # регулярний вираз шляху файлу (напр., settings*.py)

    @field_validator("language")
    @classmethod
    def _language(cls, value: str) -> str:
        if value not in LANGUAGES:
            raise ValueError(f"невідома мова {value!r}; доступні: {', '.join(sorted(LANGUAGES))}")
        return value


class Rule(BaseModel):
    """Правило разом із метаданими з шаблону (для звіту й тестів)."""

    id: str
    spec: RuleSpec
    cwe: tuple[str, ...]
    owasp: tuple[str, ...]
    files_re: re.Pattern[str] | None = None
    compiled: tuple[re.Pattern[str] | None, ...] = ()  # для лексичних правил: шаблон кожної умови

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    @property
    def language(self) -> str:
        return self.spec.language

    @property
    def basic(self) -> bool:
        return self.spec.language in BASIC_LANGUAGES


def _compile(rule_id: str, pattern: object) -> re.Pattern[str]:
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_PATTERN:
        raise RuleError(f"{rule_id}: pattern має бути непорожнім рядком до {MAX_PATTERN} символів")
    try:
        return re.compile(pattern, re.MULTILINE)
    except re.error as exc:
        raise RuleError(f"{rule_id}: неправильний регулярний вираз: {exc}") from None


def parse_rules(text: str, *, origin: str = "") -> list[Rule]:
    """Правила з одного YAML-файлу. Записи без `rule:` (звичайні шаблони) пропускаються."""
    data = safe_yaml.load(text) or {}
    if not isinstance(data, dict):
        raise RuleError(f"{origin}: очікувався словник «id → правило»")
    rules: list[Rule] = []
    for rule_id, body in data.items():
        if not isinstance(body, dict) or "rule" not in body:
            continue
        if not isinstance(rule_id, str) or not ID_RE.match(rule_id):
            raise RuleError(
                f"{origin}: id {rule_id!r} має виглядати як SAST-PY-SQL чи IAC-K8S-PRIVILEGED"
            )
        try:
            spec = RuleSpec.model_validate(body["rule"])
        except ValidationError as exc:
            raise RuleError(f"{rule_id}: {exc.errors()[0]['msg']}") from None
        cwe, owasp, fix = body.get("cwe") or [], body.get("owasp") or [], body.get("fix") or {}
        if not cwe or not owasp:
            raise RuleError(f"{rule_id}: потрібні cwe і owasp")
        if "generic" not in fix or "example" not in fix:
            raise RuleError(f"{rule_id}: у fix потрібні generic і example («було → стало»)")
        if spec.engine != "iac" and not spec.match:
            raise RuleError(f"{rule_id}: потрібна хоча б одна умова match")
        compiled: list[re.Pattern[str] | None] = []
        for cond in spec.match:
            compiled.append(_compile(rule_id, cond["pattern"]) if "pattern" in cond else None)
            if spec.engine == "lexical" and "pattern" not in cond:
                raise RuleError(f"{rule_id}: лексична умова без pattern")
        rules.append(
            Rule(
                id=rule_id,
                spec=spec,
                cwe=tuple(cwe),
                owasp=tuple(owasp),
                files_re=re.compile(spec.files, re.I) if spec.files else None,
                compiled=tuple(compiled),
            )
        )
    return rules


def rule_texts() -> list[tuple[str, str]]:
    """Тексти вбудованих файлів правил: (назва, вміст)."""
    folder = resources.files("sec_auditor.sast") / "rules"
    return [
        (entry.name, entry.read_text(encoding="utf-8"))
        for entry in sorted(folder.iterdir(), key=lambda e: e.name)
        if entry.name.endswith(".yaml")
    ]


@lru_cache(maxsize=1)
def builtin_rules() -> tuple[Rule, ...]:
    rules: list[Rule] = []
    for name, text in rule_texts():
        rules.extend(parse_rules(text, origin=name))
    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            raise RuleError(f"правило {rule.id} визначено двічі")
        seen.add(rule.id)
    return tuple(rules)


def load_extra_rules(folders: Iterable[Path]) -> list[Rule]:
    """Правила з додаткових тек (точка розширення для плагінів етапу 8).

    Шаблони таких правил теж треба додати в каталог (`Catalog.from_yaml_texts`) — інакше
    знахідку неможливо побудувати; це робить код, що підключає плагін.
    """
    rules: list[Rule] = []
    for folder in folders:
        for path in sorted(Path(folder).glob("*.yaml")):
            rules.extend(parse_rules(path.read_text(encoding="utf-8"), origin=path.name))
    return rules


def rule_codes(engine: str | None = None) -> tuple[str, ...]:
    return tuple(sorted(r.id for r in builtin_rules() if engine is None or r.spec.engine == engine))
