"""Частина 1 ревізії етапу 5, пункти 4–8: шляхи Windows, межі, парсери, ReDoS, версії.

* Шляхи: пробіли, кирилиця, довгі (> 260), junction/symlink не виводять за межі папки,
  UNC і мережеві диски відхиляються ще ДО звернення, файли OneDrive «лише в хмарі» не
  відкриваються, NUL/CON та інші спецфайли не читаються.
* Межі: кількість файлів, глибина, обсяг читання, кнопка «Зупинити», stop-файл, час, биті кодування.
* Парсери: фаз-тест із фіксованим зерном (випадкові байти, мутації справжніх файлів, плутанина
  типів), бомби вкладеності й посилань YAML, XXE, довгі рядки — жоден файл не ламає решти.
* ReDoS: кожна регулярка секретів на зловмисних рядках укладається в бюджет часу.
* Версії: PEP 440 (epoch, pre, post, dev, local), SemVer, Go (псевдоверсії, +incompatible),
  нормалізація назв.
"""

from __future__ import annotations

import ctypes
import json
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from tests.test_code_hardening import rnd
from varta.code import files as files_mod
from varta.code import safe_yaml
from varta.code.deps import BY_NAME, build_inventory
from varta.code.files import MAX_DEPTH, ProjectTree, fs_path
from varta.code.hygiene import analyze
from varta.code.inventory import Dependency, Ecosystem, normalize_name, safe_spec
from varta.code.redact import mask_secrets
from varta.code.sbom import build_sbom
from varta.code.secrets import Fingerprinter, scan_text
from varta.code.versions import VersionError, compare
from varta.config import Settings
from varta.core.errors import StopRequested
from varta.core.guard import StopToken
from varta.engine.planner import Planner, ScanRequest
from varta.engine.runner import Scanner
from varta.models import CheckStatus
from varta.targets import TargetKind, parse_code_target

WINDOWS = sys.platform == "win32"
# Є не на всіх ОС: беремо через getattr, щоб mypy на Linux/macOS не сварився.
WINDLL: Any = getattr(ctypes, "windll", None)
MKFIFO: Any = getattr(os, "mkfifo", None)
FP = Fingerprinter(b"limits-test-salt-0123456789")


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def secrets_found(root: Path) -> list[str]:
    tree = ProjectTree(root)
    found = []
    for f in tree.files():
        text = tree.read_text(f)
        if text:
            found += [h.rel for h in scan_text(text, f.rel, FP)]
    return found


# --- 4. шляхи Windows -------------------------------------------------------------------------------


async def test_spaces_and_cyrillic_paths(settings: Settings, tmp_path: Path) -> None:
    root = tmp_path / "Мій проєкт (копія)" / "магазин"
    write(root, "requirements.txt", "django==3.2.0\n")
    write(root, "конфіг/налаштування.py", f'API_TOKEN = "{rnd(40)}"\n')
    report = await Scanner(settings).run(
        Planner(settings).build(ScanRequest(targets=[str(root)], kind=TargetKind.CODE, vulns="off"))
    )
    files = {
        loc for f in report.all_findings() for loc in [f.params.get("file", ""), f.location or ""]
    }
    assert any("налаштування.py" in x for x in files), files


@pytest.mark.skipif(not WINDOWS, reason="довгі шляхи — особливість Windows")
def test_long_paths_are_read(tmp_path: Path) -> None:
    deep = os.path.join(str(tmp_path), *(["папка-з-довгою-назвою-" + "x" * 20] * 8))
    assert len(deep) > 300
    os.makedirs(fs_path(deep))
    with open(fs_path(os.path.join(deep, ".env")), "w", encoding="utf-8") as fh:
        fh.write(f"SECRET_KEY={rnd(40)}\n")
    tree = ProjectTree(tmp_path)
    found = [f for f in tree.files() if f.name == ".env"]
    assert found and tree.read_text(found[0])


@pytest.mark.skipif(not WINDOWS, reason="junction — Windows")
def test_junction_does_not_escape_root(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    write(outside, "leak.env", f"PASSWORD={rnd(24)}\n")
    root = tmp_path / "project"
    write(root, "app.py", "print(1)\n")
    subprocess.run(  # noqa: S603 — фіксований список аргументів
        ["cmd", "/c", "mklink", "/J", str(root / "link"), str(outside)],  # noqa: S607
        check=True,
        capture_output=True,
    )
    tree = ProjectTree(root)
    assert all("leak" not in f.rel for f in tree.files())
    assert tree.stats.skipped_links >= 1
    assert secrets_found(root) == []


def test_symlink_does_not_escape_root(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    write(outside, "leak.env", f"PASSWORD={rnd(24)}\n")
    root = tmp_path / "project"
    root.mkdir()
    try:
        (root / "dir-link").symlink_to(outside, target_is_directory=True)
        (root / "file-link.env").symlink_to(outside / "leak.env")
    except OSError:
        pytest.skip("немає права створювати symlink (Windows без режиму розробника)")
    assert ProjectTree(root).files() == []
    assert secrets_found(root) == []


def _hardlink(target: Path, link: Path) -> None:
    try:
        os.link(target, link)
    except (OSError, NotImplementedError, AttributeError):
        pytest.skip("ця файлова система чи ОС не підтримує жорстких посилань")


def test_hardlink_to_file_outside_is_skipped_with_note(tmp_path: Path) -> None:
    # Жорстке посилання — той самий файл під іншим іменем: так у папку можна «принести» файл
    # ззовні (`~/.ssh/id_rsa`). Звідки він, система не каже, тож не читаємо жодного з nlink > 1.
    outside = write(tmp_path / "outside", "leak.env", f"PASSWORD={rnd(24)}\n")
    root = tmp_path / "project"
    write(root, "app.py", "print(1)\n")
    _hardlink(outside, root / "config.env")
    tree = ProjectTree(root)
    assert [f.rel for f in tree.files()] == ["app.py"]  # звичайні файли читаються як і раніше
    assert tree.stats.skipped_hardlinks == 1 and tree.stats.hardlink_examples == ["config.env"]
    note = " ".join(tree.stats.limits())
    assert "жорсткими посиланнями" in note and "config.env" in note
    assert secrets_found(root) == []


def test_hardlink_examples_are_capped(tmp_path: Path) -> None:
    root = tmp_path / "project"
    source = write(root, "a.txt", "x\n")
    for i in range(8):
        _hardlink(source, root / f"copy{i}.txt")
    tree = ProjectTree(root)
    assert tree.files() == []  # усі 9 імен — один файл із nlink = 9
    assert tree.stats.skipped_hardlinks == 9 and len(tree.stats.hardlink_examples) == 5
    assert "і ще 4" in " ".join(tree.stats.limits())


async def test_hardlink_note_reaches_report(settings: Settings, tmp_path: Path) -> None:
    outside = write(tmp_path / "outside", "id_rsa.env", f"API_SECRET={rnd(32)}\n")
    root = tmp_path / "project"
    write(root, "requirements.txt", "requests==2.32.3\n")
    _hardlink(outside, root / "deploy.env")
    plan = Planner(settings).build(
        ScanRequest(targets=[str(root)], kind=TargetKind.CODE, vulns="off", git_history=False)
    )
    report = await Scanner(settings).run(plan)
    limits = " ".join(x for c in report.checks for x in c.limits)
    assert "жорсткими посиланнями" in limits and "deploy.env" in limits
    assert not [f for c in report.checks for f in c.findings if "deploy.env" in f.location]


@pytest.mark.parametrize(
    "path",
    [
        r"\\server\share\project",
        r"\\?\UNC\server\share\x",
        r"\\.\PhysicalDrive0",
        "//server/share/x",
    ],
)
def test_unc_and_device_paths_are_rejected(path: str) -> None:
    if path.startswith("//") and not WINDOWS:
        pytest.skip("на Linux //x — звичайний шлях")
    with pytest.raises(ValueError, match=r"Мережеві|пристроїв"):
        parse_code_target(path)


@pytest.mark.skipif(not WINDOWS, reason="мережеві диски — Windows")
def test_mapped_network_drive_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(WINDLL.kernel32, "GetDriveTypeW", lambda _root: 4)  # DRIVE_REMOTE
    with pytest.raises(ValueError, match="Мережеві"):
        parse_code_target(str(tmp_path))
    monkeypatch.undo()
    assert parse_code_target("\\\\?\\" + str(tmp_path)).path  # локальний довгий шлях — можна


@pytest.mark.skipif(not WINDOWS, reason="атрибути файлів Windows")
def test_cloud_only_files_are_not_opened(tmp_path: Path) -> None:
    """Файл «лише в хмарі» (OFFLINE / RECALL_ON_*) не читаємо — інакше OneDrive його завантажив би."""
    root = tmp_path / "onedrive-project"
    cloud = write(root, "cloud.env", f"PASSWORD={rnd(24)}\n")
    write(root, "local.py", "print(1)\n")
    offline = 0x1000  # FILE_ATTRIBUTE_OFFLINE — єдиний з трьох, який дозволено ставити вручну
    assert WINDLL.kernel32.SetFileAttributesW(str(cloud), offline)
    try:
        tree = ProjectTree(root)
        assert [f.rel for f in tree.files()] == ["local.py"]
        assert tree.stats.skipped_cloud == 1 and "OneDrive" in " ".join(tree.stats.limits())
    finally:
        WINDLL.kernel32.SetFileAttributesW(str(cloud), 0x80)  # NORMAL


@pytest.mark.skipif(not WINDOWS, reason="зарезервовані імена — Windows")
def test_reserved_device_names_are_skipped(tmp_path: Path) -> None:
    root = tmp_path / "project"
    write(root, "ok.py", "print(1)\n")
    for name in ("con.txt", "NUL", "aux.env", "trailing."):
        with open("\\\\?\\" + str(root / name), "w", encoding="utf-8") as fh:  # інакше не створити
            fh.write("x\n")
    started = time.perf_counter()
    tree = ProjectTree(root)
    assert [f.rel for f in tree.files()] == ["ok.py"]
    assert tree.stats.skipped_special == 4 and time.perf_counter() - started < 5
    for name in ("con.txt", "NUL", "aux.env", "trailing."):
        os.remove("\\\\?\\" + str(root / name))


@pytest.mark.skipif(WINDOWS, reason="FIFO — POSIX")
def test_fifo_is_not_read(tmp_path: Path) -> None:
    MKFIFO(tmp_path / "pipe.env")  # є лише на POSIX
    write(tmp_path, "ok.py", "print(1)\n")
    tree = ProjectTree(tmp_path)
    assert [f.rel for f in tree.files()] == ["ok.py"] and tree.stats.skipped_special == 1


# --- 5. межі ---------------------------------------------------------------------------------------


def test_file_count_depth_and_read_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for i in range(10):
        write(tmp_path / "many", f"f{i}.txt", "x\n")
    tree = ProjectTree(tmp_path / "many", max_files=5)
    assert len(tree.files()) == 5 and tree.stats.truncated
    deep = tmp_path / "deep" / Path(*["d"] * (MAX_DEPTH + 3))
    write(deep, "bottom.env", "PASSWORD=x\n")
    write(tmp_path / "deep", "top.txt", "x\n")
    tree = ProjectTree(tmp_path / "deep")
    assert [f.rel for f in tree.files()] == ["top.txt"] and tree.stats.skipped_deep == 1
    monkeypatch.setattr(files_mod, "MAX_TOTAL_BYTES", 10)
    tree = ProjectTree(tmp_path / "many")
    texts = [tree.read_text(f) for f in tree.files()]
    assert None in texts and tree.stats.budget_exhausted
    assert any("ГБ" in note for note in tree.stats.limits())


def test_file_growing_after_walk_is_capped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write(tmp_path, "grow.txt", "small\n")
    tree = ProjectTree(tmp_path)
    file = tree.files()[0]
    path.write_text("x" * 3_000_000, encoding="utf-8")  # після обходу файл виріс
    assert tree.read_text(file) is None and tree.stats.skipped_large == 1


def test_stop_interrupts_walk(tmp_path: Path) -> None:
    for i in range(30):
        write(tmp_path / f"d{i}", "a.txt", "x\n")
    calls = 0

    def stop() -> None:
        nonlocal calls
        calls += 1
        if calls > 3:
            raise StopRequested("кнопка «Зупинити»")

    with pytest.raises(StopRequested):
        ProjectTree(tmp_path, stop=stop).files()


async def test_stop_file_and_deadline_stop_code_scan(settings: Settings, tmp_path: Path) -> None:
    project = tmp_path / "project"
    write(project, "requirements.txt", "django==3.2.0\n")
    plan = Planner(settings).build(
        ScanRequest(targets=[str(project)], kind=TargetKind.CODE, vulns="off")
    )
    settings.reports_dir.mkdir(parents=True, exist_ok=True)
    token = StopToken(stop_file=settings.stop_file)
    time.sleep(0.05)
    settings.stop_file.write_text("stop", encoding="utf-8")  # reports/STOP після старту
    report = await Scanner(settings).run(plan, token)
    assert all(r.status is CheckStatus.SKIPPED for r in report.checks)
    assert (
        sum("зупинено" in (r.skipped_reason or "") for r in report.checks) >= 4
    )  # code.vulns вимкнено планом
    token = StopToken(deadline=time.monotonic() - 1)
    plan.max_duration_s = 0
    report = await Scanner(settings).run(plan, token)
    assert all(r.status is not CheckStatus.PASSED for r in report.checks)


def test_broken_encodings_do_not_crash(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_bytes(
        "django==3.2.0\n".encode("utf-16")
    )  # PowerShell `>`
    (tmp_path / "bad.env").write_bytes(b"PASSWORD=\xff\xfe\xfa\xc3\x28abc123XYZ\n")
    (tmp_path / "latin1.py").write_bytes("# café\nTOKEN = 'x'\n".encode("latin-1"))
    tree = ProjectTree(tmp_path)
    inventory = build_inventory(tree)
    assert [d.name for d in inventory.dependencies] == ["django"]
    for f in tree.files():
        text = tree.read_text(f)
        assert text is not None
        scan_text(text, f.rel, FP)


# --- 6. парсери: фаз-тест і бомби -----------------------------------------------------------------

VALID = {
    "requirements.txt": "django==3.2.0\nrequests>=2.0 ; python_version > '3'\n-e git+https://x.invalid/a.git#egg=a\n",
    "pipfile.lock": json.dumps(
        {
            "_meta": {"sources": [{"url": "https://pypi.org/simple"}]},
            "default": {"django": {"version": "==3.2.0", "hashes": ["sha256:aa"]}},
            "develop": {},
        }
    ),
    "pipfile": '[[source]]\nurl = "https://pypi.org/simple"\n[packages]\ndjango = "*"\n',
    "poetry.lock": '[[package]]\nname = "django"\nversion = "3.2.0"\ncategory = "main"\n[metadata]\ncontent-hash = "x"\n',
    "uv.lock": 'version = 1\n[[package]]\nname = "django"\nversion = "3.2.0"\nsource = { registry = "https://pypi.org/simple" }\n',
    "pyproject.toml": '[project]\nname = "x"\ndependencies = ["django==3.2.0"]\n',
    "package.json": json.dumps(
        {"name": "x", "dependencies": {"lodash": "^4.17.0"}, "devDependencies": {"jest": "29.0.0"}}
    ),
    "package-lock.json": json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "x"},
                "node_modules/lodash": {
                    "version": "4.17.20",
                    "integrity": "sha512-" + "A" * 86 + "==",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
                },
            },
        }
    ),
    "npm-shrinkwrap.json": json.dumps(
        {"lockfileVersion": 1, "dependencies": {"lodash": {"version": "4.17.20"}}}
    ),
    "yarn.lock": '# yarn lockfile v1\n\nlodash@^4.17.0:\n  version "4.17.20"\n  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz"\n',
    "pnpm-lock.yaml": "lockfileVersion: '6.0'\npackages:\n  /lodash@4.17.20:\n    resolution: {integrity: sha512-x}\n    dev: false\n",
    "go.mod": "module example.com/x\n\ngo 1.21\n\nrequire (\n\tgolang.org/x/text v0.3.7\n)\n",
    "cargo.lock": 'version = 3\n[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
    "cargo.toml": '[package]\nname = "x"\n[dependencies]\nserde = "1"\n',
    "pom.xml": "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version></dependency></dependencies></project>",
    "gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.0)\n\nDEPENDENCIES\n  rails\n",
    "gemfile": "source 'https://rubygems.org'\ngem 'rails', '7.0.0'\n",
    "composer.lock": json.dumps(
        {"packages": [{"name": "a/b", "version": "1.0.0"}], "packages-dev": []}
    ),
    "composer.json": json.dumps({"require": {"a/b": "^1.0"}}),
    ".npmrc": "registry=https://registry.npmjs.org/\nstrict-ssl=true\n",
    ".yarnrc.yml": "npmRegistryServer: https://registry.npmjs.org\n",
    "go.sum": "golang.org/x/text v0.3.7 h1:abc=\n",
}
assert set(BY_NAME) <= set(VALID), set(BY_NAME) - set(VALID)

BOMBS = {
    "deep-json": "[" * 200_000 + "]" * 200_000,
    "deep-json-obj": '{"a":' * 100_000 + "1" + "}" * 100_000,
    "deep-yaml": "a:\n" + "".join("  " * i + f"k{i}:\n" for i in range(1, 300)),
    "yaml-flow-deep": "x: " + "[" * 50_000 + "]" * 50_000,
    "yaml-alias-bomb": "a: &a [x, x, x, x, x, x, x, x, x]\n"
    + "".join(
        f"{chr(98 + i)}: &{chr(98 + i)} [" + ", ".join([f"*{chr(97 + i)}"] * 9) + "]\n"
        for i in range(9)
    ),
    "deep-toml": "a = " + "[" * 50_000 + "]" * 50_000 + "\n",
    "xml-xxe": '<?xml version="1.0"?><!DOCTYPE p [<!ENTITY x SYSTEM "file:///c:/windows/win.ini">]><project>&x;</project>',
    "xml-laughs": '<!DOCTYPE l [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]><project>&b;</project>',
    "xml-deep": "<project>" + "<a>" * 100_000 + "</a>" * 100_000 + "</project>",
    "long-line": "django==3.2.0 " + "x" * 1_500_000,
    "nul-bytes": "django==3.2.0\x00\x00\x00",
    "type-confusion-json": json.dumps(
        {
            "packages": [1, None, "x"],
            "dependencies": {"a": 5, "b": [1], "c": {"version": {"x": 1}}},
            "lockfileVersion": "abc",
        }
    ),
}


def _mutate(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 12)):
        op = rng.random()
        pos = rng.randrange(len(chars) + 1)
        if op < 0.4 and chars:
            del chars[min(pos, len(chars) - 1)]
        elif op < 0.8:
            chars.insert(pos, rng.choice("{}[]\":,=\n\t #<>/&*!|-\\'" + "\x00\u202e\ud800"))
        else:
            chars = chars[:pos]
    return "".join(chars)


def _cases() -> list[tuple[str, str]]:
    rng = random.Random(20261129)  # фіксоване зерно: тест відтворюваний
    cases: list[tuple[str, str]] = []
    for name, sample in VALID.items():
        for _ in range(25):
            cases.append((name, _mutate(rng, sample)))
        cases.append((name, bytes(rng.randrange(256) for _ in range(400)).decode("latin-1")))
        for bomb in BOMBS.values():
            cases.append((name, bomb))
    return cases


def test_parsers_fuzz_and_bombs_never_break_the_rest(tmp_path: Path) -> None:
    """Кожен зламаний файл — окремо, поруч зі справжнім requirements.txt: той має розібратися."""
    started = time.perf_counter()
    for index, (name, content) in enumerate(_cases()):
        root = tmp_path / f"c{index}"
        root.mkdir()
        (root / "sub").mkdir()
        (root / "sub" / name).write_text(content, encoding="utf-8", errors="surrogatepass")
        (root / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
        tree = ProjectTree(root)
        case_started = time.perf_counter()
        inventory = build_inventory(tree)
        analyze(inventory, tree)
        json.dumps(build_sbom(inventory, None, project_name="x"))
        assert time.perf_counter() - case_started < 5, f"{name}: розбір завис"
        assert "flask" in {d.name for d in inventory.dependencies}, f"{name} зламав розбір решти"
        shutil.rmtree(root)
    assert time.perf_counter() - started < 240


def test_yaml_loader_refuses_aliases_and_depth() -> None:
    with pytest.raises(safe_yaml.UnsafeYaml):
        safe_yaml.load(BOMBS["yaml-alias-bomb"])
    with pytest.raises(safe_yaml.UnsafeYaml):
        safe_yaml.load(BOMBS["deep-yaml"])
    with pytest.raises((safe_yaml.UnsafeYaml, RecursionError)):
        safe_yaml.load(BOMBS["yaml-flow-deep"])
    with pytest.raises(Exception, match=r"could not determine a constructor") as info:
        safe_yaml.load("!!python/object/apply:os.system ['echo hacked']")
    assert info.type.__name__ == "ConstructorError"
    assert safe_yaml.load("a: [1, 2]\nb: {c: d}\n") == {"a": [1, 2], "b": {"c": "d"}}
    assert len(safe_yaml.load_all("a: 1\n---\nb: 2\n")) == 2


def test_xml_xxe_is_refused(tmp_path: Path) -> None:
    for bomb in ("xml-xxe", "xml-laughs"):
        root = tmp_path / bomb
        (root).mkdir()
        (root / "pom.xml").write_text(BOMBS[bomb], encoding="utf-8")
        inventory = build_inventory(ProjectTree(root))
        assert inventory.dependencies == [] and any("DOCTYPE" in p for p in inventory.problems)


def test_one_strange_dependency_does_not_break_others() -> None:
    weird = Dependency(Ecosystem.NPM, 123, ["1", "2"], "package.json", spec={"a": 1})  # type: ignore[arg-type]
    assert (
        isinstance(weird.name, str)
        and isinstance(weird.version, str)
        and isinstance(weird.spec, str)
    )
    long = Dependency(Ecosystem.PYPI, "x", "9" * 10_000, "requirements.txt")
    assert long.version is not None and len(long.version) <= 200  # обрізано ще в моделі
    with pytest.raises(VersionError):
        compare(Ecosystem.PYPI, "9" * 10_000, "1.0")  # int() з тисяч цифр не викликаємо
    with pytest.raises(VersionError):
        compare(Ecosystem.NPM, "1." + "9" * 5000 + ".0", "1.0.0")


def test_safe_spec_strips_credentials() -> None:
    token = rnd(30)
    assert token not in safe_spec(f"git+https://deploy:{token}@git.example.com/x.git#abc")
    assert safe_spec(f"git+https://deploy:{token}@git.example.com/x.git#abc").endswith(
        "git.example.com/x.git#abc"
    )
    assert token not in safe_spec(f"https://example.com/pkg.tgz?token={token}")
    assert safe_spec("^4.17.0") == "^4.17.0"


# --- 7. ReDoS -------------------------------------------------------------------------------------

EVIL = [
    "-----BEGIN PRIVATE KEY-----" + "A" * 150_000,
    ("-----BEGIN RSA PRIVATE KEY-----" + "A" * 200 + "\n") * 500,
    "-----BEGIN PRIVATE KEY-----" + " \\n" * 50_000,
    "a" * 200_000,
    "secret" * 30_000,
    "password" * 25_000 + "=",
    "x_api_key_" * 20_000,
    "aws" + "_secret" * 20_000,
    "AKIA" * 50_000,
    "xoxb-" + "1" * 100_000 + "-",
    "xoxb-123456-" + "-" * 100_000 + "!",
    "eyJ" * 60_000,
    "eyJ" + "A" * 100_000 + ".eyJ" + "B" * 100_000,
    "https://" + "a" * 100_000 + ":",
    "a://" * 50_000,
    "a://b:" + "c" * 100_000,
    "ghp_" * 50_000,
    ("token = '" + "a" * 199 + "\n") * 1000,
    "=" * 200_000,
    "\"'" * 100_000,
]


@pytest.mark.parametrize("index", range(len(EVIL)))
def test_secret_regexes_have_no_redos(index: int) -> None:
    text = EVIL[index]
    started = time.perf_counter()
    scan_text(text, "evil.txt", FP)
    scan_text(text, "evil.py", FP)
    mask_secrets(text, max_len=len(text))
    assert time.perf_counter() - started < 3.0, f"рядок №{index} обробляється підозріло довго"


# --- 8. версії й назви -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("eco", "a", "b", "expected"),
    [
        (Ecosystem.PYPI, "1.0", "1.0.0", 0),
        (Ecosystem.PYPI, "1!0.1", "2.0", 1),  # epoch важливіший за все
        (Ecosystem.PYPI, "1.0rc1", "1.0", -1),
        (Ecosystem.PYPI, "1.0.dev1", "1.0a1", -1),
        (Ecosystem.PYPI, "1.0.post1", "1.0", 1),
        (Ecosystem.PYPI, "1.0+local.1", "1.0", 1),
        (Ecosystem.PYPI, "3.2.14", "3.2.9", 1),
        (Ecosystem.NPM, "1.0.0-alpha", "1.0.0-alpha.1", -1),
        (Ecosystem.NPM, "1.0.0-alpha.1", "1.0.0-beta", -1),
        (Ecosystem.NPM, "1.0.0-beta.11", "1.0.0-beta.2", 1),
        (Ecosystem.NPM, "1.0.0-rc.1", "1.0.0", -1),
        (Ecosystem.NPM, "1.0.0+build.5", "1.0.0", 0),
        (Ecosystem.NPM, "4.17.21", "4.17.3", 1),
        (Ecosystem.GO, "v1.2.3", "1.2.3", 0),
        (Ecosystem.GO, "v0.0.0-20210101000000-abcdef123456", "v0.0.1", -1),
        (Ecosystem.GO, "v1.2.4-0.20210101000000-abcdef123456", "v1.2.3", 1),
        (Ecosystem.GO, "v2.0.0+incompatible", "v2.0.0", 0),
        (Ecosystem.CARGO, "1.0.0", "0.99.99", 1),
        (Ecosystem.MAVEN, "2.15.0", "2.0-beta9", 1),
        (Ecosystem.MAVEN, "1.0-SNAPSHOT", "1.0", -1),
    ],
)
def test_version_ordering(eco: Ecosystem, a: str, b: str, expected: int) -> None:
    assert compare(eco, a, b) == expected
    assert compare(eco, b, a) == -expected


def test_package_name_normalization() -> None:
    assert normalize_name(Ecosystem.PYPI, "Django_Rest.Framework") == normalize_name(
        Ecosystem.PYPI, "django-rest-framework"
    )
    assert normalize_name(Ecosystem.PYPI, "PyYAML") == "pyyaml"
    assert normalize_name(Ecosystem.NPM, "@Babel/Core") == "@babel/core"
    assert normalize_name(Ecosystem.MAVEN, "Org.X:Art") == "Org.X:Art"  # Maven чутливий до регістру
    assert (
        normalize_name(Ecosystem.GO, "github.com/BurntSushi/toml") == "github.com/BurntSushi/toml"
    )


def test_dev_and_transitive_flags(tmp_path: Path) -> None:
    write(tmp_path, "package.json", VALID["package.json"])
    write(
        tmp_path,
        "package-lock.json",
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {
                        "name": "x",
                        "dependencies": {"lodash": "^4"},
                        "devDependencies": {"jest": "29.0.0"},
                    },
                    "node_modules/lodash": {"version": "4.17.20"},
                    "node_modules/jest": {"version": "29.0.0", "dev": True},
                    "node_modules/jest/node_modules/chalk": {"version": "4.0.0", "dev": True},
                },
            }
        ),
    )
    deps = {d.name: d for d in build_inventory(ProjectTree(tmp_path)).dependencies if d.version}
    assert deps["lodash"].direct is True and deps["lodash"].dev is False
    assert deps["jest"].dev is True and deps["jest"].direct is True
    assert deps["chalk"].direct is False and deps["chalk"].dev is True


# --- профілі браузерів і сховища облікових даних (знайдено на реальному прогоні) ---------------


@pytest.mark.parametrize(
    ("folder", "files"),
    [
        ("data/browser-profile", ["Local State", "Default/Preferences"]),  # корінь Chromium
        ("bot/chrome/Default", ["Preferences", "Cookies"]),  # окремий профіль Chromium
        ("ff/abcd.default-release", ["prefs.js", "logins.json"]),  # профіль Firefox
        ("home/AppData", ["Roaming/app/config.json"]),  # сховище за назвою
        ("keys/.password-store", ["site.gpg"]),
    ],
)
def test_browser_profiles_and_credential_stores_are_not_read(
    tmp_path: Path, folder: str, files: list[str]
) -> None:
    # Регресія: власний проєкт користувача мав data/browser-profile (профіль Chromium для бота),
    # і пошук секретів читав його Preferences. Такі теки не обходимо зовсім — лише примітка.
    root = tmp_path / "project"
    write(root, "app.py", "print(1)\n")
    for name in files:
        write(root / folder, name, f'{{"API_SECRET": "{rnd(32)}"}}\n')
    tree = ProjectTree(root)
    assert [f.rel for f in tree.files()] == ["app.py"]
    assert [s.split(" — ")[0] for s in tree.stats.private_stores] == [folder]
    note = " ".join(tree.stats.limits())
    assert folder in note and "паролі, cookies і сесії не читаються" in note
    assert secrets_found(root) == []


def test_folder_named_like_profile_without_profile_files_is_read(tmp_path: Path) -> None:
    # Звичайна тека з файлом Preferences (без Cookies/Login Data…) — це код, її читаємо.
    root = tmp_path / "project"
    write(root, "ui/Preferences", "theme = dark\n")
    assert [f.rel for f in ProjectTree(root).files()] == ["ui/Preferences"]


def test_selected_folder_itself_being_a_profile_reads_nothing(tmp_path: Path) -> None:
    root = tmp_path / "User Data"
    write(root, "Local State", "{}\n")
    write(root, "Default/Preferences", "{}\n")
    tree = ProjectTree(root)
    assert tree.files() == [] and tree.stats.private_stores == [". — профіль браузера"]


def test_tree_is_walked_once_even_from_parallel_checks(tmp_path: Path) -> None:
    # Регресія з реального прогону: 5 перевірок одночасно викликали files() з потоків і кожна
    # обходила папку заново — примітка про профіль браузера повторювалась 5 разів.
    import threading

    root = tmp_path / "project"
    for i in range(300):
        write(root, f"pkg{i % 10}/m{i}.py", "x = 1\n")
    write(root / "profile", "Local State", "{}\n")
    tree = ProjectTree(root)
    barrier = threading.Barrier(6)

    def worker() -> None:
        barrier.wait()
        tree.files()

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(tree.files()) == 300 and tree.stats.files == 300
    assert tree.stats.private_stores == ["profile — профіль браузера"]


def test_non_utf8_tty_like_stream_is_switched_to_utf8(monkeypatch: pytest.MonkeyPatch) -> None:
    # Регресія: `audit code … > NUL` на Windows падав з UnicodeEncodeError на значку спінера
    # і не записував звіт — NUL «є терміналом» (isatty() == True), а кодування cp1251.
    import io

    from varta.cli import use_utf8_streams

    class TtyLike(io.TextIOWrapper):
        def isatty(self) -> bool:
            return True

    out = TtyLike(io.BytesIO(), encoding="cp1251")
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", out)
    use_utf8_streams()
    print("⠙ перевіряю", file=out)  # раніше: UnicodeEncodeError
    assert out.encoding.lower().replace("-", "") == "utf8"
