"""Пошук секретів у проєкті: поточні файли + історія git, з групуванням за відбитком.

Той самий ключ у трьох файлах і двох комітах — це ОДНА знахідка (один ключ треба відкликати
один раз), а місця переліковано в доказах. Групування — за відбитком (HMAC із сіллю), а не за
значенням: значень тут немає.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from sec_auditor.code import git
from sec_auditor.code.files import ProjectFile, ProjectTree
from sec_auditor.code.secrets import Fingerprinter, Hit, ScanStats, scan_text

# Файли, яким не місце в репозиторії: їх перевіряємо окремо — чи не відстежуються git і чи
# ігноруються .gitignore.
SENSITIVE_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"^\.env(\.[\w-]+)?$", "файл змінних оточення .env"),
    (r"\.(pem|key|p12|pfx|jks|keystore|ppk)$", "файл ключа чи сертифіката з ключем"),
    (r"^id_(rsa|dsa|ecdsa|ed25519)$", "приватний SSH-ключ"),
    (r"^credentials(\.json)?$", "файл облікових даних"),
    (r"^(service[-_]?account|client[-_]?secret)[\w.-]*\.json$", "ключ сервісного акаунта"),
    (r"^\.pypirc$", "налаштування PyPI (може містити пароль)"),
    (r"^\.netrc$", "файл паролів .netrc"),
    (r"^secrets?\.(ya?ml|json|toml)$", "файл секретів"),
)
# Ці «.env» — шаблони для інших розробників, у репозиторії вони потрібні.
TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".tpl", ".defaults")


@dataclass
class SecretGroup:
    fingerprint: str
    hits: list[Hit] = field(default_factory=list)  # поточні файли
    history: list[Hit] = field(
        default_factory=list
    )  # лише в історії git (у файлах цього вже немає)
    committed: list[str] = field(default_factory=list)  # коміти, де з'явився той, що досі у файлі

    @property
    def first(self) -> Hit:
        return (self.hits or self.history)[0]

    @property
    def validated(self) -> bool:
        return any(h.validated for h in self.hits + self.history)

    @property
    def checksum_failed(self) -> bool:
        """Сума не збіглася ніде (той самий відбиток = те саме значення = той самий результат)."""
        hits = self.hits + self.history
        return bool(hits) and not self.validated and all(h.checksum_failed for h in hits)

    @property
    def only_in_tests(self) -> bool:
        return all(h.in_test_dir for h in self.hits + self.history)

    @property
    def commits(self) -> list[str]:
        return list(dict.fromkeys([*(h.commit for h in self.history if h.commit), *self.committed]))

    @property
    def place_count(self) -> int:
        """Скільки різних місць: файл:рядок зараз + файл:рядок, що лишився лише в історії."""
        places = {h.location for h in self.hits} | {h.location for h in self.history}
        return len(places)


def scan_files(tree: ProjectTree, fingerprint: Fingerprinter, stats: ScanStats) -> list[Hit]:
    hits: list[Hit] = []
    for file in tree.files():
        tree.check_stop()
        text = tree.read_text(file)
        if text is None:
            continue
        hits.extend(scan_text(text, file.rel, fingerprint, stats=stats))
    return hits


def scan_history(
    root: Path,
    fingerprint: Fingerprinter,
    stats: ScanStats,
    history: git.HistoryStats,
    *,
    max_commits: int,
    stop: Callable[[], None],
) -> list[Hit]:
    hits: list[Hit] = []
    for added in git.added_lines(root, max_commits=max_commits, stop=stop, stats=history):
        if PurePosixPath(added.path).name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
            continue  # тисячі хешів цілісності; паролі в адресах реєстрів знайдуться у файлі
        text = "\n".join(added.lines)
        hits.extend(
            scan_text(
                text,
                added.path,
                fingerprint,
                stats=stats,
                line_map=added.numbers,
                commit=added.commit,
            )
        )
    return hits


def group_hits(file_hits: list[Hit], history_hits: list[Hit]) -> list[SecretGroup]:
    groups: dict[str, SecretGroup] = {}
    for hit in file_hits:
        groups.setdefault(hit.fingerprint, SecretGroup(hit.fingerprint)).hits.append(hit)
    for hit in history_hits:
        group = groups.setdefault(hit.fingerprint, SecretGroup(hit.fingerprint))
        # Рядок, який досі є у файлі, теж є в історії — це не окреме місце, а той самий секрет.
        if any(h.rel == hit.rel for h in group.hits):
            if hit.commit:
                group.committed.append(hit.commit)
        else:
            group.history.append(hit)
    return sorted(groups.values(), key=lambda g: (g.first.rel, g.first.line))


def sensitive_label(name: str) -> str | None:
    """Що це за файл, якщо йому не місце в git (за назвою), інакше None."""
    name = name.lower()
    if name.endswith(TEMPLATE_SUFFIXES):
        return None
    for pattern, label in SENSITIVE_PATTERNS:
        if re.search(pattern, name):
            return label
    return None


def sensitive_files(tree: ProjectTree) -> list[tuple[str, str]]:
    """(відносний шлях, що це) для файлів, яким не місце в git."""
    found = []
    for file in tree.files():
        label = sensitive_label(file.name)
        if label is None:
            continue
        if file.name.lower().endswith((".pem", ".key")) and _public_only(tree, file):
            continue  # відкритий ключ чи сертифікат без приватного ключа — не секрет
        found.append((file.rel, label))
    return found


def _public_only(tree: ProjectTree, file: ProjectFile) -> bool:
    text = tree.read_text(file, limit=200_000)
    return text is not None and "PRIVATE KEY" not in text
