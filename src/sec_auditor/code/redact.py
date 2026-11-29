"""Маскування секретів у будь-якому тексті, що виходить за межі сканера.

Значення секретів не мають потрапити нікуди: ні у звіт, ні в аудит-лог, ні в повідомлення про
помилку, ні в журнал застосунку. Сканер секретів і так не зберігає значень (`Hit` не має такого
поля), але текст може прийти іншим шляхом:

* повідомлення винятку бібліотеки (`ValueError: invalid literal … 'ghp_…'`, помилка YAML
  цитує рядок файлу, git цитує рядок конфігу);
* фрагменти коду у звітах SAST (етап 6) — «ось рядок, де небезпечний виклик».

`mask_secrets()` прибирає з тексту те, що схоже на секрет, і нічого більше:

1. **відомі формати** ключів (ті самі детектори, що й у пошуку секретів) і паролі в адресах;
2. **значення присвоєнь** `password = …` / `token: …`;
3. **«випадкові» рядки** від 16 символів з алфавіту ключів (base64, base64url, hex): ентропія
   плюс ознаки, що це не слова (див. `looks_random`). Шлях `src/v2/components/Button2` чи ім'я
   `XMLHttpRequest2Factory` — слова, їх видно повністю; `aB3xK9mQ2pL7vR4tY8wZ` — ні;
4. **точні значення секретів, знайдених у цьому скані** (`KnownSecrets`): порівнюємо HMAC-відбитки,
   тож самих значень для цього не тримаємо.

Раніше правило 3 було грубим («будь-яке слово з літер і цифр від 20 символів») і ховало шляхи
та імена класів. Нове перевірено на 7 000 справжніх шляхів та імен із `.venv` і на випадкових
рядках (METHODOLOGY.md, «Маскування»): шляхів ховає ~0,3 %, випадкових рядків ловить не менше,
ніж старе, а коротші 16–19 символів і рядки без цифр — тепер теж.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Callable
from typing import Any

from sec_auditor.code.secrets import ASSIGN_RE, DETECTORS, shannon_entropy
from sec_auditor.models import Finding

MASK = "‹приховано›"
MAX_TEXT = 20_000  # довший текст обрізаємо ДО пошуку: маскування не повинно ставати повільним
# Довгі «слова» з алфавіту ключів (base64, base64url, hex). Один клас символів без вкладених
# повторень — регулярний вираз лінійний, катастрофічного перебору (ReDoS) не буває.
_TOKEN = re.compile(r"[A-Za-z0-9+/_=-]{16,}")
_ALNUM = re.compile(r"[A-Za-z0-9]+")
_LONG_ALNUM = re.compile(r"[A-Za-z0-9]{16,}")  # окремий «шматок» між / _ - + = (у довгому шляху)
_HEX_ONLY = re.compile(r"[0-9a-fA-F_-]+")
# «Шматки» слова: Слово, слово, АБРЕВІАТУРА, число — `XMLHttpRequest2` → XML, Http, Request, 2.
_FRAG = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
# Часті пари літер англійських слів і назв у коді. У випадковому рядку їх мало (≈ 45 % пар
# проти 75 %+ у словах), тож «шматок, що складається з частих пар», — слово, а не ключ.
_BIGRAM_TEXT = """th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve
    co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur ca el ta la ns di fo ho pe ec pr no ct us
    ac ot il tr ly nc et ut ss so rs un lo wa ge ie wh ee wi em ad ol rt po we na ul ni ts mo ow pa im
    mi ai sh ir su id os iv ia am fi ci vi pl ig tu ev ld ry mp fe bl ab gh ty op wo sa ay ex ke fr oo
    av ag if ap gr od bo sp rd do uc bu ei ov by rm ep tt oc fa ef cu rn sc gi da yo cr cl du ga qu ue
    ff ba ey ls va um pp ua up lu go ht ru ug ds lt pi rc rr eg au ck ew mu br bi pt ak pu ui rg ib tl
    ny ki rk ys ob mm fu ph og ms ye ud mb ip ub oi rl gu dr hr cc tw ft wn nu af hu nn eo vo rv nf xp
    gn sm fl iz ok nl my gl aw ju oa eq sy sl ps jo lf nv je nk kn gs dy hy ze ks xt bs ik dd cy rp sk
    xi oe oy ws lv dl rf eu dg wr xa yi
    py yt xy yd yc yn yp tp js ql sq ml xm db cf fg pk kg mq sv vg md cm cv gz rx tx ix ux"""
_COMMON_BIGRAMS = frozenset(_BIGRAM_TEXT.split())
_WORDISH_SHARE = 0.75  # частка частих пар у «слові»
_EXPLAINED_MIN = 0.6  # мінімум «пояснених» символів (слова й числа), щоб рядок вважати не ключем
_SWITCH_MAX = 0.3  # частіше чергування «літера ↔ цифра» (k3j9x2…) — ознака випадкового рядка


def _wordish(fragment: str) -> bool:
    if len(fragment) < 3:
        return False
    low = fragment.lower()
    pairs = [low[i : i + 2] for i in range(len(low) - 1)]
    return sum(p in _COMMON_BIGRAMS for p in pairs) >= _WORDISH_SHARE * len(pairs)


def _explained(token: str) -> float:
    """Яка частка літер і цифр — «слова» (`components`, `Button`) і числа на краю частини (`v2`, `2026`)."""
    total = explained = 0
    for part in _ALNUM.findall(token):
        frags = _FRAG.findall(part)
        for i, frag in enumerate(frags):
            total += len(frag)
            if frag.isdigit():
                if i == 0 or i == len(frags) - 1:
                    explained += len(frag)
            elif _wordish(frag):
                explained += len(frag)
    return explained / total if total else 1.0


def _switch_rate(token: str) -> float:
    pairs = switches = 0
    for part in _ALNUM.findall(token):
        for a, b in itertools.pairwise(part):
            pairs += 1
            switches += a.isdigit() != b.isdigit()
    return switches / pairs if pairs else 0.0


def looks_random(token: str) -> bool:
    """Схоже на ключ: «випадковий» рядок з алфавіту ключів, а не слово, шлях чи ім'я в коді.

    Ворота (як і раніше): є літери, є цифри або обидва регістри, ентропія ≥ 3 біт/символ.
    Далі: hex від 20 символів — ключ чи дайджест (маскувати дайджест не біда); інакше — мало
    «слів» (`_explained` < 0,6) або часте чергування літер і цифр.
    """
    letters = any(c.isalpha() for c in token)
    mixed_case = any(c.isupper() for c in token) and any(c.islower() for c in token)
    if not letters or not (mixed_case or any(c.isdigit() for c in token)):
        return False
    if shannon_entropy(token) < 3.0:
        return False
    if _HEX_ONLY.fullmatch(token):
        # 16-символьні відбитки знахідок (HMAC) — наші, їх не ховаємо; довші hex — ховаємо.
        return len(token.replace("-", "").replace("_", "")) >= 20
    return _random_content(token)


def _random_content(token: str) -> bool:
    """Без воріт: мало «слів» або часте чергування літер і цифр."""
    return _explained(token) < _EXPLAINED_MIN or _switch_rate(token) >= _SWITCH_MAX


def _plain_segment(segment: str) -> bool:
    """Тека шляху, що складається лише зі слів і чисел: `components`, `Button2`, `handler`."""
    return len(segment) >= 4 and _explained(segment) >= 0.99 and _switch_rate(segment) < _SWITCH_MAX


def _run_spans(run: str) -> list[tuple[int, int]]:
    """Що сховати в одному «слові» з алфавіту ключів (позиції відносно початку `run`)."""
    if looks_random(run):
        if "/" in run and "+" not in run and "=" not in run:
            # Схоже на шлях (є звичайні теки, немає «+»/«=» як у base64): ховаємо лише «випадкові»
            # теки — `cache/‹приховано›/handler`, а не весь шлях.
            segments = list(re.finditer(r"[^/]+", run))
            plain = sum(len(m.group()) for m in segments if _plain_segment(m.group()))
            if plain >= 0.25 * sum(c.isalnum() for c in run):
                hidden = [
                    m.span()
                    for m in segments
                    if len(m.group()) >= 8
                    and any(c.isalpha() for c in m.group())
                    and _random_content(m.group())
                ]
                if hidden:
                    return hidden
        return [(0, len(run))]
    # Увесь шлях — «слова», але окрема частина може бути ключем: `backups/aB3xK9mQ2pL7vR4t/db`.
    return [p.span() for p in _LONG_ALNUM.finditer(run) if looks_random(p.group())]


_ASCII_ALNUM = re.compile(r"[A-Za-z0-9]")
_KNOWN_CACHE = 4096  # однакові тексти (шаблони каталогу) у різних знахідках — рахуємо раз


class KnownSecrets:
    """Секрети, знайдені в ЦЬОМУ скані, — щоб сховати саме ці значення будь-де у звіті (у назві
    теки, в рядку коду SAST, у повідомленні помилки), навіть якщо вони не схожі на ключ.

    Значень не тримаємо: лише HMAC-відбиток (той самий, що у звіті) і довжину. Кандидатів у
    тексті порівнюємо за відбитком — кожен підрядок потрібної довжини в «словах» без пробілів, де
    є латинські літери чи цифри (значення, «приклеєне» до іншого слова, теж ховаємо).
    """

    def __init__(self, fingerprint: Callable[[str], str]) -> None:
        self._fingerprint = fingerprint
        self._by_length: dict[int, set[str]] = {}
        self._cache: dict[str, list[tuple[int, int]]] = {}

    def add(self, fingerprint: str, length: int) -> None:
        if length >= 6:  # коротші за мінімальний пароль сканер секретів і так не знаходить
            self._by_length.setdefault(length, set()).add(fingerprint)
            self._cache.clear()

    def __bool__(self) -> bool:
        return bool(self._by_length)

    def __len__(self) -> int:
        return sum(len(v) for v in self._by_length.values())

    def spans(self, text: str) -> list[tuple[int, int]]:
        if not self._by_length:
            return []
        cached = self._cache.get(text)
        if cached is not None:
            return cached
        lengths = sorted(self._by_length)
        spans: list[tuple[int, int]] = []
        # Значення секрету не містить пробілів: дивимося лише на достатньо довгі «слова» без них.
        for run in re.finditer(rf"\S{{{lengths[0]},}}", text):
            if not _ASCII_ALNUM.search(run.group()):
                continue  # суто кирилиця — текст пояснення, а не ключ
            start, end = run.span()
            for s in range(start, end - lengths[0] + 1):
                for length in lengths:
                    e = s + length
                    if e > end:
                        break
                    if self._fingerprint(text[s:e]) in self._by_length[length]:
                        spans.append((s, e))
        if len(self._cache) < _KNOWN_CACHE:
            self._cache[text] = spans
        return spans


def secret_spans(
    text: str, *, assignments: bool = True, known: KnownSecrets | None = None
) -> list[tuple[int, int]]:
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
        spans.extend((match.start() + a, match.start() + b) for a, b in _run_spans(match.group()))
    if known:
        spans.extend(known.spans(text))
    merged: list[tuple[int, int]] = []
    for start, end in sorted(s for s in spans if s[0] < s[1]):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def mask_secrets(
    text: str,
    *,
    max_len: int = MAX_TEXT,
    assignments: bool = True,
    known: KnownSecrets | None = None,
) -> str:
    """Текст без значень, схожих на секрети (замість них — «‹приховано›»)."""
    if not text:
        return text
    if len(text) > max_len:
        text = text[:max_len] + "…"
    parts: list[str] = []
    last = 0
    for start, end in secret_spans(text, assignments=assignments, known=known):
        parts.append(text[last:start])
        parts.append(MASK)
        last = end
    parts.append(text[last:])
    return "".join(parts)


# --- остання лінія захисту для звітів перевірки коду ---------------------------------------------

_KEEP = frozenset(
    {
        "fingerprint",
        "code",
        "check_id",
        "id",
        "severity",
        "evidence_level",
        "confidence",
        "references",
    }
)  # references — лише http(s) з каталогу й OSV, не з проєкту: маскування зламало б посилання
# Усередині (params тощо) не маскуємо лише наші власні відбитки — не `code`: там рядок коду з проєкту.
_KEEP_NESTED = frozenset({"stable_id", "fingerprint"})
_TEMPLATE_FIELDS = frozenset(
    {"simple", "technical", "impact", "remediation", "references", "classification", "cvss"}
)


def _is_digest(value: Any) -> bool:
    """Наш відбиток: 16–64 шістнадцяткові символи (інше під цими ключами маскується як завжди)."""
    return (
        isinstance(value, str)
        and 16 <= len(value) <= 64
        and all(c in "0123456789abcdef" for c in value)
    )


def _mask_tree(value: Any, *, assignments: bool, known: KnownSecrets | None = None) -> Any:
    if isinstance(value, str):
        return mask_secrets(value, assignments=assignments, known=known)
    if isinstance(value, list):
        return [_mask_tree(v, assignments=assignments, known=known) for v in value]
    if isinstance(value, dict):
        return {
            k: v
            if k in _KEEP_NESTED and _is_digest(v)
            else _mask_tree(v, assignments=assignments, known=known)
            for k, v in value.items()
        }
    return value


def mask_finding(finding: Finding, known: KnownSecrets | None = None) -> Finding:
    """Знахідка перевірки коду без будь-чого схожого на секрет — навіть якщо його принесла назва
    пакета, шлях чи параметр (так уже бувало: токен у `?token=` адреси з requirements.txt).

    Пояснення з каталогу (`technical`, `remediation`…) маскуються м'якше — без правила
    «значення після password=», бо там приклади виправлень (`os.environ[...]`).
    """
    data = finding.model_dump(mode="json")
    masked = {
        k: v if k in _KEEP else _mask_tree(v, assignments=k not in _TEMPLATE_FIELDS, known=known)
        for k, v in data.items()
    }
    return finding if masked == data else Finding.model_validate(masked)


def mask_sbom(sbom: dict[str, Any], known: KnownSecrets | None = None) -> dict[str, Any]:
    """SBOM: назви, purl, версії й властивості компонентів — без схожого на секрет (хеші лишаємо)."""
    for component in sbom.get("components", []) or []:
        if not isinstance(component, dict):
            continue
        for key in ("name", "version", "purl", "bom-ref", "group"):
            if isinstance(component.get(key), str):
                component[key] = mask_secrets(component[key], known=known)
        for prop in component.get("properties", []) or []:
            if isinstance(prop, dict) and isinstance(prop.get("value"), str):
                prop["value"] = mask_secrets(prop["value"], known=known)
    return sbom
