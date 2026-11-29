"""Обхід файлів проєкту — лише читання, з розумними межами.

* Службові й сторонні теки (`.git`, `node_modules`, віртуальні середовища, збірки) пропускаються:
  там чужий код або згенеровані файли, а не те, що написав власник проєкту.
* Символьні посилання й «з'єднання» (junctions у Windows) не відкриваються: так обхід не вийде
  за межі папки, яку вказав користувач.
* Файли з кількома жорсткими посиланнями (`st_nlink > 1`) теж пропускаються з приміткою: жорстке
  посилання — це той самий файл під іншим іменем, і за ним може стояти файл поза папкою
  (`~/.ssh/id_rsa`). Звідки саме — система не каже, тож не читаємо жодного такого файлу.
* Читаються лише ЗВИЧАЙНІ файли: не канали (FIFO), не пристрої, не сокети; на Windows — не
  зарезервовані імена (`CON`, `NUL`, `COM1`…: відкриття такого «файлу» відкриває пристрій).
* Файли OneDrive / «Файли на вимогу», яких немає на диску (атрибути RECALL_ON_DATA_ACCESS,
  RECALL_ON_OPEN, OFFLINE), пропускаються: читання змусило б систему їх завантажити з хмари.
  Атрибути беремо з `scandir` без відкриття файлу.
* Двійкові файли (є байт NUL на початку) і файли, більші за `MAX_FILE_BYTES`, не читаються;
  глибина тек — не більше `MAX_DEPTH`, сумарний обсяг прочитаного — не більше `MAX_TOTAL_BYTES`.
* Довгі шляхи Windows (понад 260 символів) відкриваються з префіксом `\\\\?\\`.
* `stop()` викликається регулярно: кнопка «Зупинити» чи вичерпаний час зупиняють і обхід диска.
"""

from __future__ import annotations

import codecs
import os
import stat as stat_mod
import sys
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from sec_auditor.core.text import printable

# Теки, у які не заходимо. Це не «секрети, яких не можна бачити», а шум: залежності,
# кеші, результати збірки. Залежності перевіряються окремо — за lock-файлами.
EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "bower_components",
        "jspm_packages",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        ".eggs",
        "site-packages",
        "dist",
        "build",
        "target",
        "vendor",
        ".next",
        ".nuxt",
        ".svelte-kit",
        ".gradle",
        ".terraform",
        "coverage",
        "htmlcov",
        ".idea",
        ".cache",
        ".parcel-cache",
    }
)
# Сховища облікових даних — у них не заходимо НІКОЛИ: там паролі, cookies і сесії, а не код.
PRIVATE_STORE_DIRS = frozenset({"AppData", ".mozilla", ".password-store", ".gnupg", "Keychains"})
# Профіль браузера впізнаємо за вмістом (тека може називатися як завгодно, напр. data/browser-profile).
_CHROMIUM_PROFILE_FILES = ("Cookies", "Login Data", "Web Data", "History", "Secure Preferences")
_FIREFOX_PROFILE_FILES = ("cookies.sqlite", "logins.json", "key4.db", "places.sqlite")
MAX_FILE_BYTES = 2_000_000
MAX_FILES = 50_000
MAX_DEPTH = 40
MAX_TOTAL_BYTES = 1_500_000_000  # усі перевірки разом (файл може читатися кількома)
BINARY_SNIFF_BYTES = 8192
# Атрибути Windows для файлів «на вимогу» (OneDrive): відкриття запустило б завантаження.
_CLOUD_ATTRS = (
    0x0040_0000 | 0x0004_0000 | 0x0000_1000
)  # RECALL_ON_DATA_ACCESS | RECALL_ON_OPEN | OFFLINE
_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"}
    | {f"COM{i}" for i in "0123456789¹²³"}
    | {f"LPT{i}" for i in "0123456789¹²³"}
)
_WINDOWS = sys.platform == "win32"


def reserved_name(name: str) -> bool:
    """Ім'я, яке Windows трактує як пристрій (`NUL`, `con.txt`, `COM1.log`) або «обрізає» (`a.`)."""
    stem = name.split(".", 1)[0].rstrip(" ").upper()
    return stem in _RESERVED or name.endswith((".", " "))


def fs_path(path: str) -> str:
    """Шлях для системних викликів: на Windows довгі шляхи — з префіксом `\\\\?\\`."""
    if _WINDOWS and len(path) >= 240 and not path.startswith("\\\\"):
        return "\\\\?\\" + os.path.abspath(path)
    return path


@dataclass(frozen=True)
class ProjectFile:
    rel: str  # шлях відносно кореня проєкту, завжди з «/» (так само на Windows)
    path: Path
    size: int

    @property
    def name(self) -> str:
        return self.path.name


@dataclass
class WalkStats:
    files: int = 0
    skipped_large: int = 0
    skipped_links: int = 0  # символьні посилання й junction
    skipped_hardlinks: int = 0  # st_nlink > 1: той самий файл може лежати й поза папкою
    hardlink_examples: list[str] = field(default_factory=list)  # перші кілька (для примітки)
    skipped_cloud: int = 0  # файли OneDrive «на вимогу» — не завантажуємо
    skipped_special: int = 0  # пристрої, канали, зарезервовані імена Windows
    skipped_deep: int = 0  # теки глибше MAX_DEPTH
    private_stores: list[str] = field(default_factory=list)  # профілі браузерів, сховища паролів
    unreadable: int = 0
    truncated: bool = False
    budget_exhausted: bool = False
    bytes_read: int = 0
    excluded: set[str] = field(default_factory=set)  # які службові теки пропущено

    def limits(self) -> list[str]:
        """Людською: що з файлів не переглянуто і чому (для розділу «Обмеження» звіту)."""
        notes = []
        if self.truncated:
            notes.append(f"у папці понад {self.files} файлів — переглянуто лише частину")
        if self.skipped_large:
            notes.append(
                f"пропущено великих файлів (> {MAX_FILE_BYTES // 10**6} МБ): {self.skipped_large}"
            )
        if self.skipped_links:
            notes.append(
                f"пропущено символьних посилань і з'єднань (junction): {self.skipped_links} — вони можуть вести "
                "за межі папки, тож не відкриваємо"
            )
        if self.skipped_hardlinks:
            shown = ", ".join(self.hardlink_examples)
            more = self.skipped_hardlinks - len(self.hardlink_examples)
            notes.append(
                f"пропущено файлів із кількома жорсткими посиланнями (hardlink): {self.skipped_hardlinks} "
                f"({shown}{f', і ще {more}' if more > 0 else ''}) — це може бути файл поза папкою, тож не "
                "читаємо; перевірте їх самі"
            )
        if self.skipped_cloud:
            notes.append(
                f"пропущено файлів OneDrive, яких немає на диску (лише в хмарі): {self.skipped_cloud} — "
                "щоб не завантажувати їх; зробіть «Завжди зберігати на цьому пристрої», якщо треба"
            )
        if self.skipped_special:
            notes.append(
                f"пропущено спеціальних файлів (пристрої, канали, імена на кшталт NUL): {self.skipped_special}"
            )
        if self.skipped_deep:
            notes.append(f"пропущено тек, вкладених глибше {MAX_DEPTH} рівнів: {self.skipped_deep}")
        if self.private_stores:
            shown = ", ".join(self.private_stores[:_HARDLINK_EXAMPLES])
            more = len(self.private_stores) - _HARDLINK_EXAMPLES
            notes.append(
                f"пропущено профілів браузерів і сховищ облікових даних: {len(self.private_stores)} "
                f"({shown}{f' і ще {more}' if more > 0 else ''}) — паролі, cookies і сесії не читаються"
            )
        if self.unreadable:
            notes.append(f"не вдалося прочитати файлів (доступ, шлях): {self.unreadable}")
        if self.budget_exhausted:
            notes.append(f"прочитано понад {MAX_TOTAL_BYTES // 10**9} ГБ — решту файлів пропущено")
        return notes


def private_store(path: str, name: str) -> str | None:
    """Чи це профіль браузера / сховище облікових даних. Повертає опис або None.

    Перевіряються лише імена файлів (stat), вміст не читається.
    """
    if name in PRIVATE_STORE_DIRS:
        return "сховище облікових даних"

    def has(file: str) -> bool:
        return os.path.isfile(fs_path(os.path.join(path, file)))

    if has("Local State"):
        return "профіль браузера"
    if has("Preferences") and any(has(f) for f in _CHROMIUM_PROFILE_FILES):
        return "профіль браузера"
    if has("prefs.js") and any(has(f) for f in _FIREFOX_PROFILE_FILES):
        return "профіль браузера"
    return None


def _is_link(path: str) -> bool:
    if os.path.islink(path):
        return True
    isjunction = getattr(os.path, "isjunction", None)  # Python 3.12+
    return bool(isjunction and isjunction(path))


_HARDLINK_EXAMPLES = 5


def _link_count(full: str, info: os.stat_result) -> int:
    """Кількість жорстких посилань на файл. На Windows `scandir` завжди дає 0 — тоді питаємо
    систему окремо (`lstat` читає лише метадані, вміст файлу не відкривається)."""
    if info.st_nlink:
        return info.st_nlink
    try:
        return os.lstat(fs_path(full)).st_nlink or 1
    except OSError:
        return 1  # не вдалося дізнатися — далі файл однаково читається через звичайні перевірки


def _entry_is_link(entry: os.DirEntry[str]) -> bool:
    if entry.is_symlink():
        return True
    is_junction = getattr(entry, "is_junction", None)  # Python 3.12+
    if is_junction is not None and is_junction():
        return True
    try:
        info = entry.stat(follow_symlinks=False)
    except OSError:
        return True
    if not getattr(info, "st_file_attributes", 0) & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
        return False
    # Точка повторного розбору — «посилання», лише якщо її тег «замінник імені» (symlink,
    # junction, монтування). Файли OneDrive теж мають reparse-тег, але не такий — їх читаємо.
    tag = getattr(info, "st_reparse_tag", 0)
    return tag == 0 or bool(tag & 0x2000_0000)


class ProjectTree:
    """Перелік файлів проєкту (обчислюється один раз) і безпечне читання тексту."""

    def __init__(
        self,
        root: Path,
        *,
        stop: Callable[[], None] | None = None,
        max_files: int = MAX_FILES,
    ) -> None:
        self.root = root
        self._stop = stop or (lambda: None)
        self._max_files = max_files
        self._files: list[ProjectFile] | None = None
        # Перевірки йдуть паралельно (asyncio.to_thread): без блокування кожна запускала власний
        # обхід, тож папка читалась кілька разів, а лічильники пропусків множились (реальний прогін).
        self._files_lock = threading.Lock()
        self.stats = WalkStats()

    def check_stop(self) -> None:
        self._stop()

    def files(self) -> list[ProjectFile]:
        with self._files_lock:
            if self._files is None:
                self._files = list(self._walk())
            return self._files

    def _walk(self) -> Iterable[ProjectFile]:
        root = os.path.abspath(str(self.root))
        if kind := private_store(root, os.path.basename(root)):
            # Сама вибрана папка — профіль браузера чи сховище паролів: не читаємо нічого.
            self.stats.private_stores.append(f". — {kind}")
            return
        count = 0
        stack: list[tuple[str, int]] = [(root, 0)]
        while stack:
            current, depth = stack.pop()
            self._stop()
            try:
                with os.scandir(fs_path(current)) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError:
                self.stats.unreadable += 1
                continue
            subdirs: list[str] = []
            for entry in entries:
                name = entry.name
                full = os.path.join(current, name)
                if _entry_is_link(entry):
                    self.stats.skipped_links += 1
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    self.stats.unreadable += 1
                    continue
                if stat_mod.S_ISDIR(info.st_mode):
                    if name in EXCLUDED_DIRS:
                        self.stats.excluded.add(name)
                    elif os.path.isfile(fs_path(os.path.join(full, "pyvenv.cfg"))):
                        self.stats.excluded.add(f"{name} (віртуальне середовище)")
                    elif kind := private_store(full, name):
                        rel_dir = printable(os.path.relpath(full, root).replace(os.sep, "/"))
                        self.stats.private_stores.append(f"{rel_dir} — {kind}")
                    elif depth + 1 > MAX_DEPTH:
                        self.stats.skipped_deep += 1
                    else:
                        subdirs.append(full)
                    continue
                attrs = getattr(info, "st_file_attributes", 0)
                if attrs & _CLOUD_ATTRS:
                    self.stats.skipped_cloud += 1
                    continue
                if not stat_mod.S_ISREG(info.st_mode) or (_WINDOWS and reserved_name(name)):
                    self.stats.skipped_special += 1
                    continue
                if _link_count(full, info) > 1:
                    self.stats.skipped_hardlinks += 1
                    if len(self.stats.hardlink_examples) < _HARDLINK_EXAMPLES:
                        self.stats.hardlink_examples.append(
                            printable(os.path.relpath(full, root).replace(os.sep, "/"))
                        )
                    continue
                if count >= self._max_files:
                    self.stats.truncated = True
                    return
                count += 1
                self.stats.files = count
                # Для звіту — без керівних символів і одиночних сурогатів (читаємо за `full`).
                rel = printable(os.path.relpath(full, root).replace(os.sep, "/"))
                yield ProjectFile(rel=rel, path=Path(full), size=info.st_size)
            # Стек: щоб порядок обходу був алфавітним (зручно для тестів і стабільних звітів).
            stack.extend((d, depth + 1) for d in reversed(subdirs))

    def by_name(self, *names: str) -> list[ProjectFile]:
        wanted = {n.lower() for n in names}
        return [f for f in self.files() if f.name.lower() in wanted]

    def read_text(self, file: ProjectFile, *, limit: int = MAX_FILE_BYTES) -> str | None:
        """Текст файлу або None (завеликий, двійковий, немає доступу)."""
        if file.size > limit:
            self.stats.skipped_large += 1
            return None
        if self.stats.bytes_read + file.size > MAX_TOTAL_BYTES:
            self.stats.budget_exhausted = True
            return None
        try:
            with open(fs_path(str(file.path)), "rb") as fh:
                data = fh.read(limit + 1)  # не більше межі, навіть якщо файл виріс після обходу
        except OSError:
            self.stats.unreadable += 1
            return None
        self.stats.bytes_read += len(data)
        if len(data) > limit:
            self.stats.skipped_large += 1
            return None
        # UTF-16 з BOM (так зберігає PowerShell `>` і деякі редактори) — це текст, а не двійковий файл.
        if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            return data.decode("utf-16", errors="replace")
        if b"\x00" in data[:BINARY_SNIFF_BYTES]:
            return None
        # BOM прибираємо (Windows-блокнот любить його додавати до requirements.txt).
        return data.decode("utf-8-sig", errors="replace")

    def has(self, rel: str) -> bool:
        return any(f.rel == rel for f in self.files())
