"""Маскування секретів у будь-якому тексті, що виходить за межі сканера.

Значення секретів не мають потрапити нікуди: ні у звіт, ні в аудит-лог, ні в повідомлення про
помилку, ні в журнал застосунку. Сканер секретів і так не зберігає значень (`Hit` не має такого
поля), але текст може прийти іншим шляхом:

* повідомлення винятку бібліотеки (`ValueError: invalid literal … 'ghp_…'`, помилка YAML
  цитує рядок файлу, git цитує рядок конфігу);
* фрагменти коду у звітах SAST (етап 6) — «ось рядок, де небезпечний виклик».

`mask_secrets()` прибирає з тексту все, що схоже на секрет: відомі формати ключів, значення
присвоєнь `password = …`/`token: …`, паролі в адресах і довгі «випадкові» рядки. Маскувати
зайве (хеш, UUID) — не біда; пропустити ключ — біда, тож правило навмисно грубе.
"""

from __future__ import annotations

import re
from typing import Any

from sec_auditor.code.secrets import ASSIGN_RE, DETECTORS, shannon_entropy
from sec_auditor.models import Finding

MASK = "‹приховано›"
MAX_TEXT = 20_000  # довший текст обрізаємо ДО пошуку: маскування не повинно ставати повільним
# Довгі «слова» з алфавіту ключів (base64, base64url, hex). Один клас символів без вкладених
# повторень — регулярний вираз лінійний, катастрофічного перебору (ReDoS) не буває.
_TOKEN = re.compile(r"[A-Za-z0-9+/_=-]{20,}")


def _random_looking(token: str) -> bool:
    letters = any(c.isalpha() for c in token)
    digits = any(c.isdigit() for c in token)
    return letters and digits and shannon_entropy(token) >= 3.0


def secret_spans(text: str, *, assignments: bool = True) -> list[tuple[int, int]]:
    """Ділянки тексту, які треба сховати (вже злиті й відсортовані).

    `assignments=False` — без правила «значення після password=/token:»: для пояснень із
    каталогу, де є приклади коду на кшталт `SECRET_KEY = os.environ["SECRET_KEY"]`.
    """
    spans: list[tuple[int, int]] = []
    for det in DETECTORS:
        for match in det.pattern.finditer(text):
            spans.append(match.span(det.group))
    if assignments:
        for match in ASSIGN_RE.finditer(text):
            spans.append(match.span("value"))
    for match in _TOKEN.finditer(text):
        if _random_looking(match.group()):
            spans.append(match.span())
    merged: list[tuple[int, int]] = []
    for start, end in sorted(s for s in spans if s[0] < s[1]):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def mask_secrets(text: str, *, max_len: int = MAX_TEXT, assignments: bool = True) -> str:
    """Текст без значень, схожих на секрети (замість них — «‹приховано›»)."""
    if not text:
        return text
    if len(text) > max_len:
        text = text[:max_len] + "…"
    parts: list[str] = []
    last = 0
    for start, end in secret_spans(text, assignments=assignments):
        parts.append(text[last:start])
        parts.append(MASK)
        last = end
    parts.append(text[last:])
    return "".join(parts)


# --- остання лінія захисту для звітів перевірки коду ---------------------------------------------

_KEEP = frozenset(
    {"fingerprint", "code", "check_id", "id", "severity", "evidence_level", "confidence", "references"}
)  # references — лише http(s) з каталогу й OSV, не з проєкту: маскування зламало б посилання
# Усередині (params тощо) не маскуємо лише наші власні відбитки — не `code`: там рядок коду з проєкту.
_KEEP_NESTED = frozenset({"stable_id", "fingerprint"})
_TEMPLATE_FIELDS = frozenset({"simple", "technical", "impact", "remediation", "references", "classification", "cvss"})


def _is_digest(value: Any) -> bool:
    """Наш відбиток: 16–64 шістнадцяткові символи (інше під цими ключами маскується як завжди)."""
    return isinstance(value, str) and 16 <= len(value) <= 64 and all(c in "0123456789abcdef" for c in value)


def _mask_tree(value: Any, *, assignments: bool) -> Any:
    if isinstance(value, str):
        return mask_secrets(value, assignments=assignments)
    if isinstance(value, list):
        return [_mask_tree(v, assignments=assignments) for v in value]
    if isinstance(value, dict):
        return {
            k: v if k in _KEEP_NESTED and _is_digest(v) else _mask_tree(v, assignments=assignments)
            for k, v in value.items()
        }
    return value


def mask_finding(finding: Finding) -> Finding:
    """Знахідка перевірки коду без будь-чого схожого на секрет — навіть якщо його принесла назва
    пакета, шлях чи параметр (так уже бувало: токен у `?token=` адреси з requirements.txt).

    Пояснення з каталогу (`technical`, `remediation`…) маскуються м'якше — без правила
    «значення після password=», бо там приклади виправлень (`os.environ[...]`).
    """
    data = finding.model_dump(mode="json")
    masked = {
        k: v if k in _KEEP else _mask_tree(v, assignments=k not in _TEMPLATE_FIELDS)
        for k, v in data.items()
    }
    return finding if masked == data else Finding.model_validate(masked)


def mask_sbom(sbom: dict[str, Any]) -> dict[str, Any]:
    """SBOM: назви, purl, версії й властивості компонентів — без схожого на секрет (хеші лишаємо)."""
    for component in sbom.get("components", []) or []:
        if not isinstance(component, dict):
            continue
        for key in ("name", "version", "purl", "bom-ref", "group"):
            if isinstance(component.get(key), str):
                component[key] = mask_secrets(component[key])
        for prop in component.get("properties", []) or []:
            if isinstance(prop, dict) and isinstance(prop.get("value"), str):
                prop["value"] = mask_secrets(prop["value"])
    return sbom
