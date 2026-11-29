"""Читання історії git — локально, лише читанням, із запобіжниками.

`git` з репозиторію може виконати чужу команду, якщо в його налаштуваннях задано зовнішню
diff-програму, textconv-фільтр, fsmonitor, pager, програму перевірки підписів (gpg.program) чи
«лінивий» довантажувач об'єктів з віддаленого сховища (partial clone). Тому:
* `--no-ext-diff --no-textconv --no-show-signature --no-pager`, `core.fsmonitor=false`,
  `core.pager=cat`, `core.hooksPath` у неіснуючу теку, `log.showSignature=false`;
* мережу вимкнено повністю: `GIT_ALLOW_PROTOCOL=none` (жоден транспорт, навіть `ext::` чи `file://`,
  хоч би що було в конфігу репозиторію), `GIT_NO_LAZY_FETCH=1`, `protocol.allow=never`;
* системний і глобальний конфіг не читаються (`GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL`), щоб
  результат не залежав від налаштувань комп'ютера; `GIT_TERMINAL_PROMPT=0` — без запитів пароля;
  `GIT_CEILING_DIRECTORIES` — git не шукає репозиторій вище за вказану папку;
* сам `git` шукається лише в абсолютних теках PATH і ніколи — у поточній теці чи в папці проєкту
  (Windows інакше першим запустив би `git.exe`/`git.bat` з поточної теки);
* `.git`, що є посиланням або вказує (`gitdir:`) за межі папки, не читається;
* виконуються лише `log`, `ls-files`, `check-ignore`, `rev-parse` — команди, що нічого не змінюють;
* обсяг виводу й кількість комітів обмежено, процес завершується за кнопкою «Зупинити».

Хуки (`.git/hooks`) запускають лише команди, що змінюють репозиторій (commit, checkout, merge…);
жодна з наших чотирьох їх не викликає, а `core.hooksPath` додатково веде в порожнечу.
"""

from __future__ import annotations

import contextlib
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from sec_auditor.code.redact import mask_secrets

ALLOWED_COMMANDS = frozenset({"log", "ls-files", "check-ignore", "rev-parse"})
_NO_HOOKS = "/dev/null/sec-auditor-no-hooks"  # теки з такою назвою не буває ніде
SAFE_CONFIG = (
    "-c", "core.fsmonitor=false",
    "-c", "core.pager=cat",
    "-c", "diff.external=",
    "-c", "core.quotepath=off",
    "-c", "log.showSignature=false",
    "-c", f"core.hooksPath={_NO_HOOKS}",
    "-c", "protocol.allow=never",
    "-c", "core.untrackedCache=false",
    "-c", "core.splitIndex=false",
    # Шляхи з конфігу репозиторію, які git читав би поза папкою (зокрема \\сервер\… — SMB):
    "-c", "core.excludesFile=",
    "-c", "core.attributesFile=",
    "-c", "mailmap.file=",
    "-c", "mailmap.blob=",
    "-c", "log.mailmap=false",
    # Формат diff, на який розраховує розбір `+++ b/шлях` (інакше історія «тихо» порожня):
    "-c", "diff.noprefix=false",
    "-c", "diff.mnemonicPrefix=false",
    "-c", "diff.srcPrefix=a/",
    "-c", "diff.dstPrefix=b/",
    "-c", "diff.relative=false",
)  # fmt: skip
# Прапорці для КОЖНОГО `git log`: без зовнішніх diff, textconv і перевірки підписів.
SAFE_LOG_FLAGS = ("--no-ext-diff", "--no-textconv", "--no-show-signature", "--no-color")
MAX_HISTORY_BYTES = 300_000_000
MAX_FILE_HISTORY_BYTES = 2_000_000  # як і для файлів на диску: далі рядки одного файлу не беремо


class GitUnavailable(Exception):
    """git не встановлено, це не репозиторій або git відмовився працювати (пояснення — людською)."""


def _inside(path: Path, root: Path) -> bool:
    a, b = os.path.normcase(os.path.abspath(path)), os.path.normcase(os.path.abspath(root))
    try:
        return os.path.commonpath([a, b]) == b
    except ValueError:  # різні диски на Windows
        return False


def git_binary(*, avoid: Path | None = None) -> str | None:
    """Абсолютний шлях до git із PATH — без поточної теки й без папки, яку перевіряємо.

    `shutil.which` на Windows спершу дивиться в поточну теку й приймає `.bat`/`.cmd`, тому
    шукаємо самі: лише абсолютні записи PATH і лише `git.exe` (на інших ОС — виконуваний `git`).
    """
    names = ("git.exe",) if sys.platform == "win32" else ("git",)
    cwd = Path.cwd()
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        entry = entry.strip().strip('"')
        if not entry or not os.path.isabs(entry):
            continue  # «.» чи відносна тека = поточна тека
        folder = Path(entry)
        if _inside(cwd, folder) and _inside(folder, cwd):
            continue  # сама поточна тека, записана абсолютним шляхом
        if avoid is not None and _inside(folder, avoid):
            continue
        for name in names:
            candidate = folder / name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    return None


def _env(root: Path | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_ATTR_NOSYSTEM="1",
        GIT_TERMINAL_PROMPT="0",
        GIT_ASKPASS="",
        SSH_ASKPASS="",
        GIT_OPTIONAL_LOCKS="0",  # не оновлювати індекс навіть «між іншим»
        GIT_ALLOW_PROTOCOL="none",  # жоден транспорт — переважує protocol.*.allow з конфігу репозиторію
        GIT_NO_LAZY_FETCH="1",  # partial clone не довантажує об'єкти (і не запускає sshCommand)
        GIT_PROTOCOL_FROM_USER="0",
        GIT_NO_REPLACE_OBJECTS="1",  # replace-refs не підмінюють історію
        LC_ALL="C",
    )
    if root is not None:
        # Не шукати репозиторій вище за папку, яку вказав користувач.
        env["GIT_CEILING_DIRECTORIES"] = str(Path(os.path.abspath(root)).parent)
    return env


def _creationflags() -> int:
    # Застосунок без консолі (.exe) не повинен «блимати» чорними вікнами git.
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0


def _command(root: Path, args: list[str]) -> list[str]:
    binary = git_binary(avoid=root)
    if binary is None:
        raise GitUnavailable("git не встановлено — історію не перевірено")
    if args[0] not in ALLOWED_COMMANDS:
        raise ValueError(f"git {args[0]} не дозволено (лише читання)")
    return [binary, "-C", str(root), *SAFE_CONFIG, "--no-pager", *args]


def run_git(
    root: Path, args: list[str], *, input_text: str | None = None, timeout: float = 60
) -> str:
    try:
        proc = subprocess.run(  # noqa: S603 — фіксований бінарний файл і білий список команд
            _command(root, args),
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_env(root),
            timeout=timeout,
            check=False,
            creationflags=_creationflags(),
        )
    except subprocess.TimeoutExpired:
        raise GitUnavailable(f"git {args[0]} не відповів за {timeout:g} с") from None
    except OSError as exc:
        raise GitUnavailable(f"не вдалося запустити git: {exc}") from None
    if proc.returncode not in (0, 1):  # check-ignore повертає 1, коли нічого не ігнорується
        message = (proc.stderr or "").strip().splitlines()
        # Останній рядок stderr — лише після маскування: git може процитувати рядок конфігу.
        hint = mask_secrets(message[-1]) if message else f"код {proc.returncode}"
        if "dubious ownership" in (proc.stderr or ""):
            hint = "git вважає власника папки «підозрілим» (safe.directory) — історію не читаю"
        raise GitUnavailable(hint[:200])
    return proc.stdout


def git_dir_problem(root: Path) -> str | None:
    """Чому `.git` цієї папки не читаємо (або None, якщо все гаразд).

    `.git` може бути посиланням чи файлом `gitdir: <шлях>` (worktree, submodule). Якщо він веде
    за межі вказаної папки, git читав би чужий репозиторій — це вже не «ваша папка».
    """
    dot_git = root / ".git"
    isjunction = getattr(os.path, "isjunction", None)

    def is_link(path: Path) -> bool:
        return os.path.islink(path) or bool(isjunction and isjunction(path))

    if is_link(dot_git):
        return ".git — це посилання; історію не читаю"
    if dot_git.is_dir():
        return _git_dir_contents_problem(dot_git, root, is_link)
    if dot_git.is_file():
        try:
            first = dot_git.read_text(encoding="utf-8", errors="replace")[:4096].strip()
        except OSError:
            return ".git не читається"
        if not first.startswith("gitdir:"):
            return ".git має невідомий формат"
        target = Path(first[len("gitdir:") :].strip().splitlines()[0].strip())
        if not target.is_absolute():
            target = root / target
        if not _inside(target.resolve(), root.resolve()):
            return (
                ".git вказує на репозиторій поза папкою (worktree чи submodule) — історію не читаю"
            )
    return None


_INCLUDE = re.compile(r"^\s*\[\s*include(?:if)?\b", re.I | re.M)
# core.worktree / gitdir — інша робоча тека; diff.orderFile — файл, який git читає (а порожнім
# значенням його не вимкнути: git тоді падає), тож такий конфіг просто не приймаємо.
_OUTSIDE_KEYS = re.compile(r"^\s*(?:worktree|gitdir|orderfile)\s*=", re.I | re.M)


def _git_dir_contents_problem(
    dot_git: Path, root: Path, is_link: Callable[[Path], bool]
) -> str | None:
    """Усе в `.git`, що змусило б git читати поза папкою: посилання/junction усередині,
    `commondir`, `objects/info/alternates`, `[include]`/`[includeIf]` і `core.worktree` у конфігу."""
    real_root = root.resolve()
    for child in (
        dot_git,
        *dot_git.iterdir(),
        *(dot_git / "objects").glob("*"),
        *(dot_git / "refs").glob("*"),
    ):
        if child != dot_git and is_link(child):
            return f".git/{child.relative_to(dot_git).as_posix()} — посилання; історію не читаю"
    for name in ("commondir", "objects/info/alternates", "objects/info/http-alternates"):
        if (dot_git / name).exists():
            return f".git/{name} вказує на інше сховище — історію не читаю"
    for name in ("config", "config.worktree"):
        path = dot_git / name
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:1_000_000]
        except OSError:
            return f".git/{name} не читається"
        if _INCLUDE.search(text):
            return f".git/{name} підключає інші файли налаштувань ([include]) — історію не читаю"
        if _OUTSIDE_KEYS.search(text):
            return f".git/{name} задає робочу теку (core.worktree) — історію не читаю"
    if not _inside(dot_git.resolve(), real_root):
        return ".git поза папкою — історію не читаю"
    return None


def is_repo(root: Path) -> bool:
    if git_binary(avoid=root) is None or not (root / ".git").exists():
        return False
    if git_dir_problem(root) is not None:
        return False
    try:
        return run_git(root, ["rev-parse", "--is-inside-work-tree"]).strip() == "true"
    except GitUnavailable:
        return False


def tracked_files(root: Path) -> set[str]:
    out = run_git(root, ["ls-files", "-z"])
    return {p for p in out.split("\0") if p}


def ignored(root: Path, paths: list[str]) -> set[str]:
    """Які з шляхів (навіть неіснуючих) ігнорує .gitignore."""
    if not paths:
        return set()
    out = run_git(
        root, ["check-ignore", "--no-index", "--stdin", "-z"], input_text="\0".join(paths) + "\0"
    )
    return {p for p in out.split("\0") if p}


def added_paths(root: Path, *, max_commits: int) -> dict[str, str]:
    """{шлях: коміт} — файли, які колись ДОДАВАЛИ в репозиторій (навіть якщо їх потім видалили)."""
    out = run_git(
        root,
        [
            "log", *SAFE_LOG_FLAGS, "--all", "--no-renames", "--diff-filter=A", "--name-only",
            f"--max-count={max_commits}", "--format=%x00%H",
        ],
        timeout=120,
    )  # fmt: skip
    found: dict[str, str] = {}
    commit = ""
    for line in out.splitlines():
        if line.startswith("\0"):
            commit = line[1:].strip()
        elif line.strip():
            found.setdefault(line.strip(), commit)  # перший у виводі — найновіше додавання
    return found


@dataclass
class Added:
    """Додані рядки одного файлу в одному коміті (лише «+», як у `git log -p`)."""

    commit: str
    path: str
    lines: list[str] = field(default_factory=list)
    numbers: list[int] = field(default_factory=list)  # номер кожного рядка в новій версії файлу
    size: int = 0
    truncated: bool = False  # файл у коміті більший за MAX_FILE_HISTORY_BYTES — решту пропущено


@dataclass
class HistoryStats:
    commits: int = 0
    truncated: str | None = None  # чому зупинились раніше (ліміт комітів чи обсягу)
    large_files: int = 0  # скільки файлів у комітах обрізано за розміром
    unparsed: int = 0  # рядків «+++ …» незрозумілого формату (історія могла бути прочитана не вся)


_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def added_lines(
    root: Path,
    *,
    max_commits: int,
    stop: Callable[[], None],
    stats: HistoryStats,
) -> Iterator[Added]:
    """Ітерує додані рядки з усіх гілок і тегів (`--all`), від новіших комітів до старіших."""
    args = [
        "log", *SAFE_LOG_FLAGS, "--all", "-p", "--unified=0",
        "--no-renames", f"--max-count={max_commits}", "--format=%x00commit %H",
    ]  # fmt: skip
    errors = tempfile.TemporaryFile()  # noqa: SIM115 — закривається у finally генератора; stderr git — лише щоб знати, чи історію прочитано повністю
    proc = subprocess.Popen(  # noqa: S603 — фіксований бінарний файл і білий список команд
        _command(root, args),
        stdout=subprocess.PIPE,
        stderr=errors,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_env(root),
        creationflags=_creationflags(),
    )
    assert proc.stdout is not None  # noqa: S101 — stdout=PIPE гарантує потік
    current: Added | None = None
    commit = ""
    new_line = 0
    read = 0
    complete = False
    try:
        for raw in proc.stdout:
            read += len(raw)
            if read > MAX_HISTORY_BYTES:
                stats.truncated = (
                    f"історія завелика (> {MAX_HISTORY_BYTES // 10**6} МБ) — переглянуто частину"
                )
                break
            line = raw.rstrip("\n")
            if line.startswith("\0commit "):
                stop()
                if current is not None and current.lines:
                    yield current
                current = None
                commit = line.split(" ", 1)[1].strip()
                stats.commits += 1
                continue
            if line.startswith("diff --git "):
                if current is not None and current.lines:
                    yield current
                current = None
                continue
            if line.startswith("+++ "):
                target = line[4:]
                path = target[2:] if target.startswith("b/") else None
                if path is None and target != "/dev/null":
                    stats.unparsed += 1  # незрозумілий формат — не мовчимо, а кажемо про це
                current = Added(commit, path) if path else None
                continue
            hunk = _HUNK.match(line)
            if hunk:
                new_line = int(hunk.group(1))
                continue
            if current is not None and line.startswith("+"):
                current.size += len(line)
                if current.size > MAX_FILE_HISTORY_BYTES:
                    if not current.truncated:
                        current.truncated = True
                        stats.large_files += 1
                    continue
                current.lines.append(line[1:])
                current.numbers.append(new_line)
                new_line += 1
        if current is not None and current.lines:
            yield current
        complete = read <= MAX_HISTORY_BYTES  # вивід дочитано до кінця, а не обірвано нами
    finally:
        if complete:
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=30)
        killed = proc.poll() is None
        if killed:
            proc.kill()
        proc.wait()
        if not killed and proc.returncode != 0 and stats.truncated is None:
            errors.seek(0)
            tail = errors.read()[-2000:].decode("utf-8", "replace").strip().splitlines()
            hint = mask_secrets(tail[-1])[:200] if tail else f"код {proc.returncode}"
            stats.truncated = f"git не зміг прочитати всю історію ({hint}) — переглянуто частину"
        errors.close()
    if stats.commits >= max_commits and stats.truncated is None:
        stats.truncated = f"переглянуто лише останні {max_commits} комітів"
