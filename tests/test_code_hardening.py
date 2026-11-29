"""Частина 1 ревізії етапу 5: «атакуємо» власну перевірку коду.

Що тут доводимо (кожен пункт — окремим тестом):
1. значення секретів не потрапляють НІКУДИ — ні у звіти, ні в аудит-лог, SBOM, вивід терміналу,
   журнал застосунку, повідомлення про помилки, кеш чи тимчасові файли; навіть у вигляді base64,
   hex чи URL-кодування; ключ відбитків — випадковий і лежить у профілі, а не в проєкті;
2. «шкідливий» репозиторій (fsmonitor, textconv, зовнішній diff, gpg.program, pager, sshCommand,
   хуки, partial clone з `ext::`) не виконує жодної команди — маркерних файлів немає; і для
   чесності — ті самі налаштування СПРАЦЬОВУЮТЬ у звичайному git (контрольний запуск);
3. лише читання: вміст папки, включно з `.git`, байт у байт той самий; звіти й кеші — поза нею;
   код проєкту не виконується, архіви не розпаковуються;
9. OSV: без згоди — жодного запиту з будь-якого шляху; у запиті лише назва, екосистема, версія;
   повтори обмежені, відповідь обмежена розміром, збій = статус «помилка», а не «чисто».
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import random
import shutil
import string
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import pytest
from typer.testing import CliRunner

from lab.code_project import Synthetic, generate, github_token
from sec_auditor.checks.base import Check
from sec_auditor.cli import app
from sec_auditor.code import git as gitmod
from sec_auditor.code.consent import ConsentStore
from sec_auditor.code.online import MAX_RESPONSE_BYTES, ExternalClient, ExternalRefused
from sec_auditor.code.osv import OnlineOsv, check_query
from sec_auditor.code.outputs import clashes, relocated
from sec_auditor.code.redact import MASK, mask_secrets
from sec_auditor.code.secrets import Fingerprinter
from sec_auditor.config import Settings
from sec_auditor.engine.planner import PlanError, Planner, ScanRequest
from sec_auditor.engine.runner import Scanner
from sec_auditor.models import CheckStatus, ScanReport
from sec_auditor.nlp.dialog import Conversation
from sec_auditor.targets import TargetKind
from tests.osv_stub import ExternalStub, build_snapshot

GIT = shutil.which("git")
needs_git = pytest.mark.skipif(GIT is None, reason="git не встановлено")
cli = CliRunner()


def rnd(n: int = 32) -> str:
    """Випадковий рядок з літерами й цифрами — кожен запуск свій, у репозиторії його немає."""
    rng = random.SystemRandom()
    body = [rng.choice(string.ascii_letters + string.digits) for _ in range(n - 2)]
    return "".join([rng.choice(string.ascii_letters), rng.choice(string.digits), *body])


def plain_git(root: Path, *args: str, env: dict[str, str] | None = None, check: bool = True) -> str:
    """Звичайний git (не наш захищений) — лише щоб ЗБУДУВАТИ тестовий репозиторій."""
    assert GIT is not None
    base = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    base.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    base.update(env or {})
    proc = subprocess.run(  # noqa: S603 — тестовий git із фіксованими аргументами
        [GIT, "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t.invalid", *args],
        capture_output=True,
        text=True,
        env=base,
        check=check,
        timeout=60,
    )
    return proc.stdout


def tree_digest(root: Path) -> dict[str, str]:
    """SHA-256 кожного файлу (включно з .git) і перелік тек — для порівняння «до/після»."""
    state: dict[str, str] = {}
    for current, dirs, files in os.walk(root):
        for name in dirs:
            state[os.path.relpath(os.path.join(current, name), root) + "/"] = "dir"
        for name in files:
            full = os.path.join(current, name)
            with open(full, "rb") as fh:
                state[os.path.relpath(full, root)] = hashlib.sha256(fh.read()).hexdigest()
    return state


# --- 2. git у чужому репозиторії не виконує коду ---------------------------------------------------


def _evil(tmp: Path, name: str) -> str:
    """Скрипт, що лише створює маркер `markers/<name>`. Повертає шлях у форматі для git (/)."""
    markers = tmp / "markers"
    markers.mkdir(exist_ok=True)
    script = tmp / "bin" / f"evil-{name}"
    script.parent.mkdir(exist_ok=True)
    script.write_text(
        f"#!/bin/sh\n: > '{(markers / name).as_posix()}'\nexit 0\n", encoding="utf-8", newline="\n"
    )
    script.chmod(0o755)
    return script.as_posix()


def _armed_repo(tmp: Path) -> Path:
    root = tmp / "evil-repo"
    root.mkdir()
    plain_git(root, "init", "-q", "-b", "main")
    (root / "app.py").write_text("print('hello')\n", encoding="utf-8")
    (root / ".gitattributes").write_text("* diff=evil filter=evil\n", encoding="utf-8")
    hooks = tmp / "hooks"
    hooks.mkdir()
    for hook in (
        "pre-commit",
        "post-checkout",
        "post-index-change",
        "reference-transaction",
        "fsmonitor-watchman",
    ):
        shutil.copy(_evil(tmp, f"hook-{hook}"), hooks / hook)
    plain_git(root, "add", "-A")
    plain_git(root, "commit", "-qm", "1")
    (root / "app.py").write_text("print('hello')\nprint('world')\n", encoding="utf-8")
    plain_git(root, "commit", "-qam", "2")
    # Тепер «заряджаємо» конфіг репозиторію: усе, що могло б запустити програму.
    sh = lambda name: f"sh '{_evil(tmp, name)}'"  # noqa: E731
    for key, value in {
        "core.fsmonitor": sh("fsmonitor"),
        "core.pager": sh("pager"),
        "core.sshCommand": sh("ssh"),
        "core.gitProxy": sh("proxy"),
        "core.hooksPath": hooks.as_posix(),
        "diff.external": sh("diff-external"),
        "diff.evil.textconv": sh("textconv"),
        "diff.evil.command": sh("diff-command"),
        "filter.evil.clean": sh("filter-clean"),
        "filter.evil.smudge": sh("filter-smudge"),
        "gpg.program": _evil(tmp, "gpg"),
        "gpg.ssh.program": _evil(tmp, "gpg-ssh"),
        "log.showSignature": "true",
        "alias.log": f"!{sh('alias')}",
        "pager.log": sh("pager-log"),
    }.items():
        plain_git(root, "config", key, value)
    # Підписаний коміт (фальшивий підпис): з log.showSignature=true git викликав би gpg.program.
    raw = plain_git(root, "cat-file", "commit", "HEAD")
    head, _, message = raw.partition("\n\n")
    signed = (
        head
        + "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n iQEzBAABCAAdFiEE\n -----END PGP SIGNATURE-----\n\n"
        + message
    )
    proc = subprocess.run(  # noqa: S603
        [GIT or "git", "-C", str(root), "hash-object", "-t", "commit", "-w", "--stdin"],
        input=signed.encode(),
        capture_output=True,
        check=True,
        env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"},
    )  # fmt: skip — байти, а не текст: Windows у текстовому режимі замінив би LF на CRLF
    plain_git(root, "update-ref", "refs/heads/main", proc.stdout.decode().strip())
    return root


def _markers(tmp: Path) -> set[str]:
    folder = tmp / "markers"
    return {p.name for p in folder.iterdir()} if folder.is_dir() else set()


def _clear_markers(tmp: Path) -> None:
    for p in (tmp / "markers").iterdir():
        p.unlink()


@needs_git
async def test_malicious_repo_runs_nothing(settings: Settings, tmp_path: Path) -> None:
    root = _armed_repo(tmp_path)
    # Контроль: звичайний git на цьому репозиторії справді запускає чужі програми.
    plain_git(root, "log", "-p", check=False)
    plain_git(root, "status", check=False)
    fired = _markers(tmp_path)
    assert {"textconv", "gpg"} <= fired, f"контрольний запуск не спрацював: {fired}"
    _clear_markers(tmp_path)
    before = tree_digest(root)
    # Наш git: ті самі чотири команди, що використовує перевірка.
    assert gitmod.is_repo(root)
    assert "app.py" in gitmod.tracked_files(root)
    gitmod.ignored(root, ["app.py", ".env"])
    assert gitmod.added_paths(root, max_commits=10)
    added = list(
        gitmod.added_lines(root, max_commits=10, stop=lambda: None, stats=gitmod.HistoryStats())
    )
    assert any(a.path == "app.py" for a in added)
    # І повна перевірка папки з історією.
    report = await Scanner(settings).run(
        Planner(settings).build(ScanRequest(targets=[str(root)], kind=TargetKind.CODE, vulns="off"))
    )
    assert report.checks
    assert _markers(tmp_path) == set(), f"git виконав чужу команду: {_markers(tmp_path)}"
    assert tree_digest(root) == before, "перевірка змінила репозиторій"


@needs_git
def test_partial_clone_lazy_fetch_is_blocked(tmp_path: Path) -> None:
    """Partial clone без об'єкта: git спробував би довантажити його з `ext::<команда>`."""
    root = tmp_path / "partial"
    root.mkdir()
    plain_git(root, "init", "-q", "-b", "main")
    (root / "data.txt").write_text("v1\n", encoding="utf-8")
    plain_git(root, "add", "-A")
    plain_git(root, "commit", "-qm", "1")
    (root / "data.txt").write_text("v2\n", encoding="utf-8")
    plain_git(root, "commit", "-qam", "2")
    blob = plain_git(root, "rev-parse", "HEAD~1:data.txt").strip()
    for key, value in {
        "core.repositoryformatversion": "1",
        "extensions.partialClone": "origin",
        "remote.origin.url": f"ext::sh {_evil(tmp_path, 'lazy-fetch')}",
        "remote.origin.promisor": "true",
        "protocol.ext.allow": "always",
    }.items():
        plain_git(root, "config", key, value)
    obj = root / ".git" / "objects" / blob[:2] / blob[2:]
    obj.chmod(0o644)  # git робить об'єкти лише для читання — на Windows інакше не видалити
    obj.unlink()
    plain_git(root, "log", "-p", check=False)  # контроль: звичайний git полізе по об'єкт
    assert "lazy-fetch" in _markers(tmp_path), "контрольний запуск не спрацював"
    _clear_markers(tmp_path)
    list(gitmod.added_lines(root, max_commits=10, stop=lambda: None, stats=gitmod.HistoryStats()))
    gitmod.added_paths(root, max_commits=10)
    assert _markers(tmp_path) == set()


def test_git_binary_never_from_cwd_or_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    fake_dir = tmp_path / "fake-bin"
    fake_dir.mkdir()
    for folder in (project, fake_dir):
        for name in ("git.exe", "git.bat", "git.cmd", "git"):
            (folder / name).write_text("@echo off\n", encoding="utf-8")
            (folder / name).chmod(0o755)
    monkeypatch.chdir(project)
    # PATH: відносний запис, сама поточна тека абсолютним шляхом, тека проєкту — усе має бути пропущено.
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", str(project), str(fake_dir)]))
    assert gitmod.git_binary(avoid=project) == str(
        fake_dir / ("git.exe" if sys.platform == "win32" else "git")
    )
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(project)]))
    assert gitmod.git_binary(avoid=project) is None
    with pytest.raises(gitmod.GitUnavailable):
        gitmod.run_git(project, ["rev-parse", "--git-dir"])


def test_git_env_blocks_network_and_global_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "elsewhere"))
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_SSH_COMMAND", "evil")
    env = gitmod._env(tmp_path / "project")
    assert "GIT_DIR" not in env and "GIT_CONFIG_COUNT" not in env and "GIT_SSH_COMMAND" not in env
    assert env["GIT_ALLOW_PROTOCOL"] == "none" and env["GIT_NO_LAZY_FETCH"] == "1"
    assert env["GIT_CONFIG_NOSYSTEM"] == "1" and env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert env["GIT_CEILING_DIRECTORIES"] == str(tmp_path)
    command = gitmod._command(tmp_path, ["log"]) if gitmod.git_binary() else []
    if command:
        joined = " ".join(command)
        assert "core.fsmonitor=false" in joined and "core.hooksPath=" in joined
    with pytest.raises(ValueError, match="не дозволено"):
        gitmod._command(tmp_path, ["checkout"])


@needs_git
def test_dot_git_pointing_outside_is_not_read(tmp_path: Path) -> None:
    other = tmp_path / "other-repo"
    other.mkdir()
    plain_git(other, "init", "-q", "-b", "main")
    project = tmp_path / "project"
    project.mkdir()
    (project / ".git").write_text(f"gitdir: {(other / '.git').as_posix()}\n", encoding="utf-8")
    assert gitmod.git_dir_problem(project) is not None
    assert not gitmod.is_repo(project)
    inner = tmp_path / "inside"
    (inner / "real").mkdir(parents=True)
    plain_git(inner / "real", "init", "-q")
    (inner / ".git").write_text("gitdir: real/.git\n", encoding="utf-8")
    assert gitmod.git_dir_problem(inner) is None  # усередині папки — можна


# --- 1. значення секретів не виходять нікуди ---------------------------------------------------------


def _variants(value: str) -> set[str]:
    """Сам секрет і його кодування: base64 (звичайний і URL-safe, з будь-яким вирівнюванням), hex,
    URL-кодування. Від base64 беремо середину — вона не залежить від сусідніх байтів."""
    raw = value.encode()
    found = {value, raw.hex(), quote(value, safe="")}
    for shift in range(3):
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            encoded = encode(b"\0" * shift + raw + b"\0\0").decode()
            found.add(encoded[4:-4])
    return {v for v in found if len(v) >= 12}


def _leak_project(tmp_path: Path) -> tuple[Path, list[str]]:
    """Навчальний проєкт з lab/ плюс секрети в місцях, де вони могли б «протекти» іншим шляхом."""
    root = tmp_path / "leaky-project"
    values: Synthetic = generate(root, with_git=GIT is not None)
    names = (
        "req",
        "npm_git",
        "registry",
        "auth",
        "yaml",
        "json",
        "toml",
        "bare",
        "port_l",
        "port_r",
    )
    extra = {name: rnd() for name in names}
    sha = "a" * 40
    (root / "requirements-private.txt").write_text(
        f"privpkg @ git+https://deploy:{extra['req']}@git.example.invalid/team/privpkg.git@{sha}\n"
        # C1: «гола» адреса з токеном у параметрі; C2: «#» у паролі — urllib бачить «порт».
        f"https://pypi.example.invalid/simple/barepkg-1.0.tar.gz?token={extra['bare']}\n"
        f"https://deploy:{extra['port_l']}#{extra['port_r']}@files.example.invalid/portpkg-1.0.whl\n",
        encoding="utf-8",
    )
    (root / "web").mkdir()
    (root / "web" / "package.json").write_text(
        json.dumps(
            {
                "name": "web",
                "dependencies": {
                    "priv": f"git+https://u:{extra['npm_git']}@github.com/a/b.git#{sha}"
                },
            }
        ),
        encoding="utf-8",
    )
    (root / "web" / ".npmrc").write_text(
        f"registry=https://u:{extra['registry']}@registry.example.invalid/\n"
        f"//registry.example.invalid/:_authToken={extra['auth']}\n",
        encoding="utf-8",
    )
    # Зламані lock-файли: повідомлення парсера могло б процитувати рядок із секретом.
    (root / "web" / "pnpm-lock.yaml").write_text(
        f"lockfileVersion: '6.0'\npackages:\n  token: [{extra['yaml']}\n  : : :\n", encoding="utf-8"
    )
    (root / "web" / "package-lock.json").write_text(
        '{"packages": {"x": "' + extra["json"] + '", ', encoding="utf-8"
    )
    (root / "poetry.lock").write_text(
        f'[[package]]\nname = "x"\nversion = {extra["toml"]}\n', encoding="utf-8"
    )
    secrets_list = [
        values.github_ok, values.github_bad, values.aws_id, values.aws_secret, values.stripe_test,
        values.slack_webhook, values.db_password, values.generic_secret, values.history_token,
        values.env_secret, values.test_aws_id, *extra.values(),
        *[line for line in values.private_key_body.splitlines() if len(line) >= 40][:3],
    ]  # fmt: skip
    return root, secrets_list


def _all_text(paths: list[Path], skip: Path) -> dict[str, str]:
    texts: dict[str, str] = {}
    for base in paths:
        if not base.exists():
            continue
        for current, _dirs, files in os.walk(base):
            if Path(current) == skip or skip in Path(current).parents:
                continue
            for name in files:
                full = Path(current) / name
                if full.stat().st_size > 20_000_000:
                    continue
                texts[str(full)] = full.read_bytes().decode("utf-8", errors="replace")
    return texts


def _assert_no_leak(texts: dict[str, str], secrets_list: list[str]) -> None:
    for value in secrets_list:
        for variant in _variants(value):
            for where, text in texts.items():
                assert variant not in text, (
                    f"значення секрету (чи його кодування) знайдено в {where}"
                )


@needs_git
def test_secret_values_never_leave_the_scanner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    started = time.time()
    root, secrets_list = _leak_project(tmp_path)
    before = tree_digest(root)
    work = tmp_path / "work"
    work.mkdir()
    settings = Settings(
        reports_dir=work / "reports",
        data_dir=work / "data",
        key_dir=work / "profile",
        permits_dir=work / "permits",
    )
    build_snapshot(settings.osv_db, tmp_path / "zips")
    caplog.set_level(logging.DEBUG)
    # (а) CLI: термінальний вивід, JSON/HTML-звіти, аудит-лог, SBOM.
    monkeypatch.chdir(work)
    result = cli.invoke(
        app,
        ["code", str(root), "--offline", "-o", str(settings.reports_dir), "--data", str(settings.data_dir),
         "--sbom", str(work / "bom.cdx.json"), "--show-info"],
        env={"SEC_AUDITOR_HOME": str(work / "profile"), "COLUMNS": "200"},
    )  # fmt: skip
    assert result.exit_code in (0, 1), result.output
    assert (work / "bom.cdx.json").is_file(), "CLI мав справді просканувати папку"
    cli_reports = list(settings.reports_dir.iterdir())
    assert cli_reports and any(p.suffix == ".html" for p in cli_reports[0].iterdir())
    # (б) онлайн-шлях зі згодою: тіла запитів, кеш OSV.
    store = ConsentStore(settings.data_dir)
    store.grant("osv", via="test")
    stub = ExternalStub()
    plan = Planner(settings).build(
        ScanRequest(targets=[str(root)], kind=TargetKind.CODE, vulns="online")
    )
    report = asyncio.run(Scanner(settings, external_transport=stub.transport).run(plan))
    assert stub.requests, "онлайн-шлях мав надіслати запити до заглушки"
    # (в) розмова: відповідь після скану.
    conversation = Conversation(Planner(settings))
    chat = conversation.scan_finished(report).text
    sent = "".join(r.content.decode("utf-8", "replace") + str(r.url) for r in stub.requests)
    texts = _all_text([work, tmp_path / "zips"], skip=root)
    texts.update(
        {
            "stdout": result.output,
            "log": caplog.text,
            "chat": chat,
            "requests": sent,
            "report-model": report.model_dump_json(),
        }
    )
    # Нові тимчасові файли системи за час тесту (крім самого проєкту).
    tmp_root = Path(tempfile.gettempdir())
    for path in tmp_root.glob("*"):
        try:
            if (
                path.is_file()
                and path.stat().st_mtime >= started
                and path.stat().st_size < 5_000_000
            ):
                texts[str(path)] = path.read_bytes().decode("utf-8", errors="replace")
        except OSError:
            continue
    _assert_no_leak(texts, secrets_list)
    assert tree_digest(root) == before, "перевірка змінила папку проєкту"
    # Ключ відбитків — у профілі (поза проєктом і поточною текою), випадковий, 32 байти.
    salt = (work / "profile" / "secret-salt").read_text(encoding="ascii").strip()
    assert len(bytes.fromhex(salt)) == 32
    assert not any(p.name == "secret-salt" for p in root.rglob("*"))


async def test_exception_messages_are_masked(
    settings: Settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Збій перевірки з секретом у тексті винятку: у звіті й журналі лише ‹приховано›."""
    token = github_token()
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")

    async def boom(self: Check, ctx: Any) -> None:
        raise ValueError(f"invalid literal for int() with base 10: '{token}' password='{rnd()}'")

    from sec_auditor.checks.code.deps import DependencyHygieneCheck

    monkeypatch.setattr(DependencyHygieneCheck, "run", boom)
    caplog.set_level(logging.DEBUG)
    report = await Scanner(settings).run(
        Planner(settings).build(
            ScanRequest(targets=[str(project)], kind=TargetKind.CODE, vulns="off")
        )
    )
    failed = [r for r in report.checks if r.status is CheckStatus.ERROR]
    assert failed and all(token not in (r.error or "") for r in failed)
    assert MASK in (failed[0].error or "")
    assert token not in caplog.text and token not in report.model_dump_json()
    assert token not in json.dumps(report.model_dump(mode="json"))


def test_mask_secrets_rules() -> None:
    token, password = github_token(), rnd(20)
    text = f"tok {token} url postgres://app:{password}@db.local/x key={rnd()} uuid ok"
    masked = mask_secrets(text)
    assert token not in masked and password not in masked and masked.count(MASK) >= 3
    assert (
        mask_secrets("звичайний текст 1.2.3 без секретів") == "звичайний текст 1.2.3 без секретів"
    )
    started = time.perf_counter()
    mask_secrets("a" * 200_000 + "password=" + "b" * 100_000)
    assert time.perf_counter() - started < 2.0


def test_fingerprint_key_lives_in_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    monkeypatch.setenv("SEC_AUDITOR_HOME", str(tmp_path / "home"))
    settings = Settings()
    assert settings.key_dir == tmp_path / "home"
    monkeypatch.delenv("SEC_AUDITOR_HOME")
    monkeypatch.setattr(
        "sec_auditor.paths.user_data_dir", lambda: tmp_path / "AppData" / "sec-auditor"
    )
    assert Settings().key_dir == tmp_path / "AppData" / "sec-auditor"  # ніколи не поточна тека
    first = Fingerprinter.for_dir(tmp_path / "a")
    second = Fingerprinter.for_dir(tmp_path / "b")
    assert first("x") != second("x"), "ключ випадковий для кожного встановлення"


# --- 3. лише читання ----------------------------------------------------------------------------------


def test_outputs_inside_scanned_folder_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    (project / "src").mkdir(parents=True)
    (project / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    inside = Settings(
        reports_dir=project / "reports", data_dir=project / "data", key_dir=tmp_path / "k"
    )
    assert clashes(inside, project)
    with pytest.raises(PlanError, match="лише читанням"):
        Planner(inside).build(
            ScanRequest(targets=[str(project)], kind=TargetKind.CODE, vulns="off")
        )
    # Регістр і «..» на Windows не допомагають обійти перевірку.
    tricky = Settings(
        reports_dir=Path(str(project).upper()) / "src" / ".." / "out", key_dir=tmp_path / "k"
    )
    if sys.platform == "win32":
        assert clashes(tricky, project)
    moved, notes = relocated(inside, [project], explicit=set())
    assert not clashes(moved, project) and len(notes) == 2
    kept, _ = relocated(inside, [project], explicit={"reports_dir"})
    assert clashes(kept, project)  # явно вказане --out не переносимо — планувальник відмовить


def test_cli_from_project_folder_writes_outside(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    before = tree_digest(project)
    home = tmp_path / "home"
    monkeypatch.chdir(project)
    monkeypatch.setattr("sec_auditor.cli.REPORTS_DIR", Path("reports"))
    monkeypatch.setattr("sec_auditor.cli.DATA_DIR", Path("data"))
    result = cli.invoke(
        app, ["code", ".", "--no-vulns"], env={"SEC_AUDITOR_HOME": str(home), "COLUMNS": "200"}
    )
    assert result.exit_code in (0, 1), result.output
    assert "поза папкою проєкту" in result.output
    assert tree_digest(project) == before, "звіт чи кеш з'явилися в папці проєкту"
    assert any((home / "reports").iterdir())


async def test_project_code_is_never_executed(settings: Settings, tmp_path: Path) -> None:
    """setup.py, conftest.py, скрипти npm, Makefile, архіви — нічого не запускається й не розпаковується."""
    project = tmp_path / "project"
    project.mkdir()
    marker = tmp_path / "executed"
    py = f"open({str(marker)!r}, 'w').close()\n"
    for name in (
        "setup.py",
        "conftest.py",
        "manage.py",
        "__init__.py",
        "sitecustomize.py",
        "noxfile.py",
    ):
        (project / name).write_text(py, encoding="utf-8")
    (project / "package.json").write_text(
        json.dumps(
            {
                "name": "x",
                "scripts": {"preinstall": f'node -e "{py}"', "postinstall": "touch executed"},
            }
        ),
        encoding="utf-8",
    )
    (project / "Makefile").write_text("all:\n\ttouch executed\n", encoding="utf-8")
    (project / ".envrc").write_text("touch executed\n", encoding="utf-8")
    import io
    import tarfile
    import zipfile

    with zipfile.ZipFile(project / "bundle.zip", "w") as zf:
        zf.writestr("../escaped.txt", "x")
        zf.writestr("inner/requirements.txt", "django==1.0\n")
    with tarfile.open(project / "bundle.tar.gz", "w:gz") as tf:
        data = b"x"
        info = tarfile.TarInfo("../../escaped-tar.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    (project / "wheel-1.0-py3-none-any.whl").write_bytes((project / "bundle.zip").read_bytes())
    before = tree_digest(project)
    scanner = Scanner(settings)
    report = await scanner.run(
        Planner(settings).build(
            ScanRequest(targets=[str(project)], kind=TargetKind.CODE, vulns="off")
        )
    )
    assert report.checks
    assert not marker.exists()
    assert not (tmp_path / "escaped.txt").exists() and not (tmp_path / "escaped-tar.txt").exists()
    assert tree_digest(project) == before
    components: list[dict[str, Any]] = [
        c
        for sbom in scanner.sboms
        for c in sbom.get("components", [])  # type: ignore[attr-defined]
    ]
    names = {c.get("name") for c in components}
    assert "django" not in names, "вміст архіву не повинен ставати частиною складу проєкту"


# --- 9. OSV: згода, межі, помилки ---------------------------------------------------------------------


def _code_project(tmp_path: Path) -> Path:
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("django==3.2.0\nrequests==2.19.0\n", encoding="utf-8")
    return project


async def _scan(
    settings: Settings, project: Path, transport: httpx.AsyncBaseTransport
) -> ScanReport:
    plan = Planner(settings).build(
        ScanRequest(targets=[str(project)], kind=TargetKind.CODE, vulns="online")
    )
    return await Scanner(settings, external_transport=transport).run(plan)


def _vulns_result(report: ScanReport) -> Any:
    return next(r for r in report.checks if r.check_id == "code.vulns")


async def test_osv_failure_is_error_never_clean(settings: Settings, tmp_path: Path) -> None:
    project = _code_project(tmp_path)
    ConsentStore(settings.data_dir).grant("osv", via="test")
    stub = ExternalStub(fail_status=503)
    report = await _scan(settings, project, stub.transport)
    result = _vulns_result(report)
    assert result.status is CheckStatus.ERROR and not result.findings
    osv = [r for r in stub.requests if r.url.host == "api.osv.dev"]
    assert len(osv) == 3, "рівно 1 спроба + 2 повтори, не більше"


async def test_osv_incomplete_or_huge_response_is_error(settings: Settings, tmp_path: Path) -> None:
    project = _code_project(tmp_path)
    ConsentStore(settings.data_dir).grant("osv", via="test")

    def short(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"results": [{}]})  # два пакети — одна відповідь

    assert (
        _vulns_result(await _scan(settings, project, httpx.MockTransport(short))).status
        is CheckStatus.ERROR
    )

    def huge(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"{" + b" " * (MAX_RESPONSE_BYTES + 10) + b"}")

    assert (
        _vulns_result(await _scan(settings, project, httpx.MockTransport(huge))).status
        is CheckStatus.ERROR
    )

    def not_json(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"<html>")

    assert (
        _vulns_result(await _scan(settings, project, httpx.MockTransport(not_json))).status
        is CheckStatus.ERROR
    )


async def test_osv_connect_error_is_retried_then_succeeds(
    settings: Settings, tmp_path: Path
) -> None:
    project = _code_project(tmp_path)
    ConsentStore(settings.data_dir).grant("osv", via="test")
    stub = ExternalStub()
    calls: list[str] = []

    def flaky(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if len(calls) == 1:
            raise httpx.ConnectError("boom", request=request)
        return stub._handle(request)

    report = await _scan(settings, project, httpx.MockTransport(flaky))
    assert _vulns_result(report).status is CheckStatus.FAILED  # знайшла вразливості Django
    assert calls[0] == calls[1] == "/v1/querybatch"


async def test_external_client_refuses_without_consent_and_other_hosts(
    settings: Settings, tmp_path: Path
) -> None:
    sent: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={})

    transport = httpx.MockTransport(record)
    from tests.test_code_osv import make_guard

    guard = make_guard(tmp_path)
    store = ConsentStore(settings.data_dir)
    async with ExternalClient(
        "osv", OnlineOsv.ALLOWED, guard, store, transport=transport
    ) as client:
        assert client._client.trust_env is False
        with pytest.raises(ExternalRefused):
            await client.request("POST", "/v1/querybatch", body={"queries": []}, why="t")
        store.grant("osv", via="test")
        with pytest.raises(ExternalRefused):
            await client.request("GET", "/v1/query", why="t")  # шлях поза білим списком
        with pytest.raises(ExternalRefused):
            await client.request("GET", "/v1/vulns/@evil.example", why="t")
    assert sent == []


async def test_osv_sends_only_name_version_ecosystem(settings: Settings, tmp_path: Path) -> None:
    root = tmp_path / "secret-company-project"
    values = generate(root, with_git=False)
    ConsentStore(settings.data_dir).grant("osv", via="test")
    stub = ExternalStub()
    await _scan(settings, root, stub.transport)
    queries = [q for b in stub.bodies if isinstance(b, dict) for q in b.get("queries", [])]
    assert queries
    for query in queries:
        assert set(query) == {"package", "version"} and set(query["package"]) == {
            "name",
            "ecosystem",
        }
    sent = json.dumps(stub.bodies) + " ".join(str(r.url) for r in stub.requests)
    for private in (str(root), root.name, "settings.py", "registry.example", values.db_password):
        assert private not in sent
    for bad in ({"package": {"name": "x", "ecosystem": "PyPI", "purl": "p"}, "version": "1"},
                {"package": {"name": "x", "ecosystem": "PyPI"}, "version": "1", "path": "/home"},
                {"package": {"name": "x\nPath: /etc", "ecosystem": "PyPI"}, "version": "1"}):  # fmt: skip
        with pytest.raises(ValueError):
            check_query(bad)


def test_no_request_without_consent_from_any_entry_point(
    settings: Settings, tmp_path: Path
) -> None:
    """CLI (людина відмовилась), розмова, телефон — жоден шлях не надсилає запиту без згоди."""
    project = _code_project(tmp_path)
    stub = ExternalStub()
    # CLI: --online, на питання про згоду — «ні».
    import sec_auditor.engine.runner as runner_mod

    original = runner_mod.Scanner.__init__

    def patched(self: Scanner, *args: Any, **kwargs: Any) -> None:
        kwargs["external_transport"] = stub.transport
        original(self, *args, **kwargs)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(runner_mod.Scanner, "__init__", patched)
        result = cli.invoke(
            app,
            [
                "code",
                str(project),
                "--online",
                "-o",
                str(settings.reports_dir),
                "--data",
                str(settings.data_dir),
            ],
            input="n\nn\n",
            env={"COLUMNS": "200"},
        )
    assert result.exit_code in (0, 1, 2), result.output
    # Розмова й телефон.
    conv = Conversation(Planner(settings))
    conv.handle(f'перевір папку "{project}" онлайн')
    conv.handle(f'перевір папку "{project}" онлайн', from_phone=True)
    conv.handle_action("consent_yes:osv", from_phone=True)
    assert not ConsentStore(settings.data_dir).granted("osv")
    assert stub.requests == []
