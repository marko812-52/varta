"""Частина 1 ревізії етапу 5, блок 4, і виправлення за звітом субагента-атакувальника.

Що тут доводимо:
* C1–C7b — кожна підтверджена субагентом вада має свій тест (назва з URL, «порт» з пароля,
  `.git/commondir`, junction у `.git`, `[include]`, `--sbom` у папку, збій git ≠ «чисто»,
  порожня відповідь deps.dev ≠ «свіжий»), плюс телефон і мережева помилка;
* 10. хибні спрацювання: приклади з документації, заглушки, мініфіковані файли, хеші, UUID;
  один «галасливий» детектор не валить оцінку;
* 11. безпечний вивід: HTML без XSS, термінал без керівних послідовностей, JSON завжди валідний;
* остання лінія захисту: `mask_finding` / `mask_sbom`.

Секрети-подібні рядки генеруються під час тесту (`rnd()`), у репозиторії їх немає.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import io
import json
import os
import random
import string
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest
from rich.console import Console
from typer.testing import CliRunner

from sec_auditor.cli import EXIT_USAGE, app
from sec_auditor.code import git as gitmod
from sec_auditor.code.consent import ConsentStore
from sec_auditor.code.deps import _short
from sec_auditor.code.freshness import DepsDevClient
from sec_auditor.code.inventory import Dependency, Ecosystem, safe_url
from sec_auditor.code.parsers_python import parse_requirements
from sec_auditor.code.redact import (
    MASK,
    KnownSecrets,
    looks_random,
    mask_finding,
    mask_sbom,
    mask_secrets,
)
from sec_auditor.code.secrets import (
    Fingerprinter,
    ScanStats,
    is_known_example,
    scan_text,
    shannon_entropy,
)
from sec_auditor.config import Settings
from sec_auditor.engine.planner import Planner, ScanRequest
from sec_auditor.engine.runner import Scanner
from sec_auditor.knowledge.catalog import builtin_catalog
from sec_auditor.models import (
    Category,
    CheckResult,
    CheckStatus,
    Evidence,
    Finding,
    Mode,
    ScanReport,
    Severity,
)
from sec_auditor.nlp.dialog import Conversation
from sec_auditor.report.html import render_html
from sec_auditor.report.json_out import render_json
from sec_auditor.report.terminal import print_report
from sec_auditor.scoring.grade import compute_grade
from sec_auditor.targets import TargetKind
from tests.osv_stub import ExternalStub
from tests.test_code_hardening import needs_git, plain_git, rnd, tree_digest
from tests.test_code_osv import make_guard

WINDOWS = sys.platform == "win32"
FP = Fingerprinter(b"output-test-salt-0123456789abcdef")
cli = CliRunner()


def _scan(settings: Settings, project: Path) -> ScanReport:
    plan = Planner(settings).build(ScanRequest(targets=[str(project)], kind=TargetKind.CODE))
    return asyncio.run(Scanner(settings).run(plan))


# --- C1, C2: облікові дані в адресах залежностей ----------------------------------------------------


def test_bare_url_requirement_does_not_leak_token() -> None:
    """C1: назва пакета з «голої» адреси бралась разом із `?token=…` і `логін:пароль@`."""
    token, password = rnd(), rnd()
    text = (
        f"https://pypi.example.invalid/simple/privpkg-1.0.tar.gz?token={token}\n"
        f"https://deploy:{password}@files.example.invalid/pkg2-1.0.whl\n"
        f"git+https://ci:{password}@git.example.invalid/team/pkg3.git#egg=pkg3\n"
    )
    _manifest, deps = parse_requirements(text, "requirements.txt")
    assert deps, "залежності з адрес мають розпізнаватися"
    dumped = repr(deps)
    assert token not in dumped and password not in dumped
    assert {d.name.lower() for d in deps} >= {"privpkg-1.0.tar.gz", "pkg3"}


def test_password_with_hash_sign_does_not_leak_via_port_error() -> None:
    """C2: якщо в паролі адреси є «#», urllib вважає частину пароля портом і цитує її у ValueError."""
    left, right = rnd(16), rnd(16)
    url = f"https://deploy:{left}#{right}@files.example.invalid/x.whl"
    cleaned = safe_url(url) or ""
    assert left not in cleaned and right not in cleaned
    dep = Dependency(Ecosystem.PYPI, "x", "1.0", "requirements.txt", source_url=url)
    assert left not in repr(dep) and right not in repr(dep)
    # Повідомлення стороннього винятку не цитується взагалі — лише тип і рядок.
    exc = ValueError(f"Port could not be cast to integer value as {left!r}")
    assert _short(exc) == "ValueError"


# --- C3, C4, C5: git не читає поза папкою ------------------------------------------------------------


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    plain_git(root, "init", "-q", "-b", "main")
    (root / "app.py").write_text("print(1)\n", encoding="utf-8")
    plain_git(root, "add", "-A")
    plain_git(root, "commit", "-qm", "1")
    return root


@needs_git
@pytest.mark.parametrize(
    ("rel", "content", "expected"),
    [
        ("commondir", "../../elsewhere/.git\n", "commondir"),
        ("objects/info/alternates", "C:/elsewhere/objects\n", "alternates"),
        ("config", "[include]\n\tpath = //server/share/evil.cfg\n", "[include]"),
        ("config", '[includeIf "gitdir:C:/"]\n\tpath = C:/evil.cfg\n', "[include]"),
        ("config", "[core]\n\tworktree = C:/elsewhere\n", "core.worktree"),
        ("config.worktree", "[include]\n\tpath = ../x\n", "[include]"),
    ],
)
def test_git_data_pointing_outside_is_refused(
    tmp_path: Path, rel: str, content: str, expected: str
) -> None:
    """C3/C5: commondir, alternates, include і worktree змусили б git читати чужі файли (і SMB)."""
    root = _repo(tmp_path)
    target = root / ".git" / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as fh:
        fh.write(content)
    problem = gitmod.git_dir_problem(root)
    assert problem is not None and expected in problem
    assert not gitmod.is_repo(root), "з таким .git історію не читаємо взагалі"


@needs_git
@pytest.mark.skipif(not WINDOWS, reason="junction є лише у Windows")
def test_junction_inside_dot_git_is_refused(tmp_path: Path) -> None:
    """C4: junction у `.git/refs` вів би git у чужу теку."""
    root = _repo(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    link = root / ".git" / "refs" / "evil"
    subprocess.run(  # noqa: S603 — фіксований список аргументів
        ["cmd", "/c", "mklink", "/J", str(link), str(outside)],  # noqa: S607
        check=True,
        capture_output=True,
    )
    problem = gitmod.git_dir_problem(root)
    assert problem is not None and "посилання" in problem


@needs_git
def test_clean_repo_has_no_problem(tmp_path: Path) -> None:
    assert gitmod.git_dir_problem(_repo(tmp_path)) is None


# --- C6: --sbom не пише в перевірювану папку -----------------------------------------------------------


def test_sbom_inside_scanned_folder_is_refused(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    before = tree_digest(project)
    work = tmp_path / "work"
    result = cli.invoke(
        app,
        ["code", str(project), "--offline", "-o", str(work / "reports"), "--data", str(work / "data"),
         "--sbom", str(project / "bom.cdx.json")],
        env={"SEC_AUDITOR_HOME": str(work / "profile")},
    )  # fmt: skip
    assert result.exit_code == EXIT_USAGE, result.output
    assert tree_digest(project) == before, "у папку проєкту нічого не записано"


# --- C7: збій git чи незвичний формат diff — не «чисто» -------------------------------------------------


def _history(root: Path) -> tuple[list[gitmod.Added], gitmod.HistoryStats]:
    stats = gitmod.HistoryStats()
    added = list(gitmod.added_lines(root, max_commits=100, stop=lambda: None, stats=stats))
    return added, stats


@needs_git
def test_git_failure_marks_history_incomplete(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / "conf.py").write_text(f'token = "{rnd()}"\n', encoding="utf-8")
    plain_git(root, "add", "-A")
    plain_git(root, "commit", "-qm", "2")
    blob = plain_git(root, "rev-parse", "HEAD:conf.py").strip()
    obj = root / ".git" / "objects" / blob[:2] / blob[2:]
    obj.chmod(0o644)
    obj.unlink()  # «битий» репозиторій: git log -p упаде на цьому коміті
    _added, stats = _history(root)
    assert stats.truncated is not None and "git не зміг" in stats.truncated


@needs_git
def test_noprefix_config_does_not_hide_history(tmp_path: Path) -> None:
    """diff.noprefix=true у конфігу репозиторію раніше давав «історія порожня» без попередження."""
    root = _repo(tmp_path)
    for key in ("diff.noprefix", "diff.mnemonicPrefix", "diff.relative"):
        plain_git(root, "config", key, "true")
    added, stats = _history(root)
    assert any(a.path == "app.py" and "print(1)" in a.lines for a in added)
    assert stats.unparsed == 0 and stats.truncated is None


# --- C7b: deps.dev без даних — «невідомо», а не «свіжий» ------------------------------------------------


async def test_depsdev_unknown_package_is_not_counted_as_checked(tmp_path: Path) -> None:
    consent = ConsentStore(tmp_path / "consent")
    consent.grant("depsdev", via="test")
    client = DepsDevClient(make_guard(tmp_path), consent, transport=ExternalStub().transport)
    result = await client.lookup(
        [Dependency(Ecosystem.PYPI, "zz-no-such-package", "1.0", "requirements.txt")]
    )
    assert (result.checked, result.unknown, result.dates) == (0, 1, {})


# --- телефон і мережева помилка ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "action", ["confirm", "passive", "intensity:active", "consent:osv", "consent_yes:osv"]
)
def test_phone_cannot_drive_code_plan(settings: Settings, tmp_path: Path, action: str) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    conversation = Conversation(Planner(settings))
    conversation.handle(f'перевір папку "{project}"')
    assert conversation.pending_request is not None
    reply = conversation.handle_action(action, from_phone=True)
    assert "лише на самому комп'ютері" in reply.text and not reply.start_scan
    assert conversation.confirmed_plan is None
    # Зміна плану текстом з телефона теж не проходить.
    reply = conversation.handle("тільки пасивно", from_phone=True)
    assert not reply.start_scan and conversation.confirmed_plan is None


async def test_network_error_is_reported_as_network_error(
    settings: Settings, tmp_path: Path
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("django==3.2.0\n", encoding="utf-8")
    ConsentStore(settings.data_dir).grant("osv", via="test")
    plan = Planner(settings).build(
        ScanRequest(targets=[str(project)], kind=TargetKind.CODE, vulns="online")
    )
    report = await Scanner(
        settings, external_transport=ExternalStub(fail_status=502).transport
    ).run(plan)
    result = next(r for r in report.checks if r.check_id == "code.vulns")
    assert result.status is CheckStatus.ERROR and result.error
    assert result.error.startswith("мережева помилка") and "Traceback" not in result.error


# --- 10. хибні спрацювання ---------------------------------------------------------------------------------


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def jwt_io_example() -> str:
    """Відомий приклад JWT із jwt.io — будуємо під час тесту (HMAC з ключем із документації)."""
    head = _b64(b'{"alg":"HS256","typ":"JWT"}')
    body = _b64(b'{"sub":"1234567890","name":"John Doe","iat":1516239022}')
    sig = _b64(hmac.new(b"your-256-bit-secret", f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def test_documentation_examples_and_placeholders_are_not_secrets() -> None:
    jwt = jwt_io_example()
    assert is_known_example(jwt)
    aws_doc = "AKIA" + "IOSFODNN7" + "EXAMPLE"
    cases = {
        "README.md": f"aws_access_key_id = {aws_doc}\nAuthorization: Bearer {jwt}\n",
        ".env.example": "SECRET_KEY=changeme\nAPI_KEY=<your-api-key>\nPASSWORD=xxxxxxxxxxxx\n"
        "DB_PASSWORD=${DB_PASSWORD}\nTOKEN=your_token_here\n",
        # Заглушку складаємо під час тесту — у файлі немає нічого схожого на токен GitHub.
        "docs/guide.md": "```\nexport GITHUB_TOKEN="
        + "ghp_"
        + "x" * 36
        + '\npassword = "your-password"\n```\n',
    }
    for rel, text in cases.items():
        stats = ScanStats()
        assert scan_text(text, rel, FP, stats=stats) == [], rel
        assert stats.skipped, rel  # не знахідка, але слід лишився: причина й місце
    # Контроль: справжній (випадковий) JWT з тією ж структурою — знаходимо.
    head = _b64(b'{"alg":"HS256"}')
    body = _b64(json.dumps({"sub": rnd()}).encode())
    other = f"{head}.{body}.{_b64(os.urandom(32))}"
    assert scan_text(f"Authorization: Bearer {other}\n", "app.py", FP)


def test_hashes_uuids_and_minified_files_are_not_secrets() -> None:
    sha = hashlib.sha256(os.urandom(8)).hexdigest()
    integrity = "sha512-" + base64.b64encode(os.urandom(64)).decode()
    code = (
        f'request_id = "{uuid.uuid4()}"\npassword_hash = "{sha}"\nhashed_password = "{sha}"\n'
        f'token_digest = "{sha}"\nintegrity = "{integrity}"\napi_key_id = "{uuid.uuid4()}"\n'
        f'session_token = "{uuid.uuid4()}"\ncommit = "{os.urandom(20).hex()}"\n'
    )
    assert scan_text(code, "app.py", FP) == []
    lock = json.dumps(
        {"packages": {"node_modules/x": {"version": "1.0.0", "integrity": integrity}}}
    )
    assert scan_text(lock, "package-lock.json", FP) == []
    minified = f'var a="{base64.b64encode(os.urandom(30)).decode()}";function b(){{return "{os.urandom(20).hex()}"}}'
    assert scan_text(minified, "static/app.min.js", FP) == []
    # Контроль: той самий хеш під назвою «secret» — це вже секрет.
    assert scan_text(f'client_secret = "{sha}"\n', "app.py", FP)


def _finding(code: str, n: int, severity: Severity) -> Finding:
    f = builtin_catalog().build(
        code, check_id="t", location=f"f{n}.py:1", evidence=[Evidence(source=f"s{n}", summary="x")]
    )
    return f.model_copy(update={"severity": severity})


def _result(findings: list[Finding]) -> CheckResult:
    return CheckResult(
        check_id="code.secrets", name="t", category=Category.CODE, target="p", mode=Mode.PASSIVE,
        status=CheckStatus.FAILED, findings=findings,
    )  # fmt: skip


def test_one_noisy_detector_does_not_sink_the_grade() -> None:
    noisy = [_finding("SEC-GENERIC", n, Severity.MEDIUM) for n in range(30)]
    grade = compute_grade([_result(noisy)])
    assert grade.score is not None and grade.score >= 60, (
        "30 однакових знахідок важать як одна група"
    )
    # Але критична знахідка все одно дає F — жорсткі обмеження не послаблено.
    critical = compute_grade(
        [_result([*noisy, _finding("SEC-GITHUB-TOKEN", 99, Severity.CRITICAL)])]
    )
    assert critical.grade == "F"


# --- 11. безпечний вивід -------------------------------------------------------------------------------------

NASTY = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "[bold red]fake[/]",
    "\x1b[31mred\x1b]0;title\x07",
    "bidi\u202eevil",
    "lone\ud800surrogate",
]


def _nasty_project(tmp_path: Path) -> Path:
    project = tmp_path / "nasty"
    project.mkdir()
    deps = {name: "1.0.0" for name in NASTY}
    # json.dumps з ensure_ascii=True пише «\ud800» як escape — так у файл потрапляє «самотній» сурогат.
    (project / "package.json").write_text(
        json.dumps({"name": "x", "dependencies": deps}), encoding="ascii"
    )
    return project


def test_reports_are_safe_with_hostile_package_names(settings: Settings, tmp_path: Path) -> None:
    report = _scan(settings, _nasty_project(tmp_path))
    html = render_html(report)
    assert "<script>alert(1)" not in html and "<img src=x" not in html
    raw = render_json(report)
    raw.encode("utf-8")  # без самотніх сурогатів: інакше впало б тут
    json.loads(raw)
    assert "\x1b" not in raw and "\u202e" not in raw
    out = io.StringIO()
    console = Console(
        file=out, width=200, force_terminal=True, color_system=None, legacy_windows=False
    )
    print_report(report, console, show_info=True)  # без MarkupError від «[bold red]»
    text = out.getvalue()
    assert "\x1b]0;" not in text and "\x07" not in text and "\u202e" not in text


def test_sbom_with_hostile_names_is_valid_json(settings: Settings, tmp_path: Path) -> None:
    project = _nasty_project(tmp_path)
    work = tmp_path / "work"
    result = cli.invoke(
        app,
        ["code", str(project), "--offline", "-o", str(work / "reports"), "--data", str(work / "data"),
         "--sbom", str(work / "bom.cdx.json")],
        env={"SEC_AUDITOR_HOME": str(work / "profile"), "COLUMNS": "200"},
    )  # fmt: skip
    assert result.exit_code in (0, 1), result.output
    data = json.loads((work / "bom.cdx.json").read_bytes().decode("utf-8"))
    names = json.dumps([c.get("name") for c in data["components"]], ensure_ascii=False)
    assert "\x1b" not in names and "\ud800" not in names


@pytest.mark.skipif(
    not WINDOWS, reason="самотній сурогат у назві файлу можливий лише у Windows (WTF-16)"
)
def test_lone_surrogate_file_name_does_not_break_reports(
    settings: Settings, tmp_path: Path
) -> None:
    project = tmp_path / "surrogate"
    project.mkdir()
    try:
        (project / "conf\ud800.py").write_text(f'api_token = "{rnd()}"\n', encoding="utf-8")
    except (OSError, UnicodeError):
        pytest.skip("файлова система не прийняла таку назву")
    report = _scan(settings, project)
    render_json(report).encode("utf-8")
    render_html(report).encode("utf-8")


def test_references_are_http_only() -> None:
    f = builtin_catalog().build(
        "SEC-GENERIC", check_id="t", location="a.py:1", evidence=[Evidence(source="s", summary="x")]
    )
    data = f.model_dump(mode="json")
    data["references"] = [
        "javascript:alert(1)",
        "https://ok.example/a",
        "https://a b",
        "data:text/html,x",
    ]
    assert type(f).model_validate(data).references == ["https://ok.example/a"]


# --- остання лінія захисту ----------------------------------------------------------------------------------


def test_mask_finding_hides_secrets_in_any_field() -> None:
    token = rnd(40)
    f = builtin_catalog().build(
        "SEC-GENERIC",
        check_id="code.secrets",
        location=f"https://x.invalid/?token={token}",
        evidence=[Evidence(source="file", summary=f"рядок: api_token = '{token}'")],
    )
    f = f.model_copy(update={"params": {"name": f"pkg?token={token}"}})
    masked = mask_finding(f)
    dumped = masked.model_dump_json()
    assert token not in dumped and MASK in dumped
    assert masked.fingerprint == f.fingerprint and masked.code == f.code
    assert masked.references == f.references, "посилання каталогу не ламаємо"
    assert masked.remediation == f.remediation, (
        "приклади виправлень із каталогу лишаються читабельними"
    )
    # Чиста знахідка не змінюється взагалі.
    clean = builtin_catalog().build(
        "SEC-GENERIC", check_id="t", location="a.py:1", evidence=[Evidence(source="s", summary="x")]
    )
    assert mask_finding(clean) is clean


PATHS_AND_NAMES = (
    "src/v2/components/Button2/index.tsx:12",
    "packages/web-app2/src/routes/v3/users.ts:7",
    "tests/fixtures/v1beta2/k8sDeployment.yaml:3",
    "lib/AbstractSingletonProxyFactoryBean2.java:40",
    "XMLHttpRequest2Factory",
    "backup-20261129-103000.tar.gz",
    "report_2026_11_29_103000.json",
    "img/icons/favicon-32x32.png",
    "node_modules/lodash4/lodash.min.js",
    "python3.12/site-packages/pydantic_core2/core.py",
)


@pytest.mark.parametrize("text", PATHS_AND_NAMES)
def test_paths_and_names_are_shown_fully(text: str) -> None:
    assert mask_secrets(text) == text
    f = builtin_catalog().build(
        "SEC-GENERIC", check_id="t", location=text, evidence=[Evidence(source="s", summary=text)]
    )
    assert mask_finding(f) is f


def _old_rule(token: str) -> bool:
    """Колишнє грубе правило — для порівняння: літери + цифри + ентропія ≥ 3, від 20 символів."""
    return (
        len(token) >= 20
        and any(c.isalpha() for c in token)
        and any(c.isdigit() for c in token)
        and shannon_entropy(token) >= 3.0
    )


@pytest.mark.parametrize(
    ("alphabet", "length"),
    [
        (string.ascii_letters + string.digits, 16),
        (string.ascii_letters + string.digits, 20),
        (string.ascii_letters + string.digits + "+/", 40),
        (string.ascii_letters, 24),
        (string.ascii_lowercase + string.digits, 20),
        (string.ascii_lowercase + string.digits, 32),
        (string.ascii_uppercase + string.digits, 24),
        ("0123456789abcdef", 40),
    ],
)
def test_random_tokens_are_masked_at_least_as_often_as_before(alphabet: str, length: int) -> None:
    # Захист не слабший: на тих самих випадкових рядках нове правило ловить не менше, ніж старе
    # (з допуском 1 % для однорегістрових «літери + цифри» — їх страхує перелік знайденого).
    rng = random.Random(f"{alphabet}{length}")  # детерміновано: тест не «блимає»
    tokens = ["".join(rng.choice(alphabet) for _ in range(length)) for _ in range(1000)]
    new = sum(looks_random(t) for t in tokens)
    old = sum(_old_rule(t) for t in tokens)
    assert new >= old - 10, (new, old)
    assert new >= 975, new
    token = tokens[0] if looks_random(tokens[0]) else next(t for t in tokens if looks_random(t))
    assert MASK in mask_secrets(f"cache/{token}/data.bin")


def test_found_secret_masked_exactly_even_if_not_random() -> None:
    fp = Fingerprinter(b"k" * 32)
    value = (
        "Winter"
        + str(random.randrange(1000, 9999))
        + "Garden"
        + str(random.randrange(100000, 999999))
    )
    assert not looks_random(value)  # евристика його не бачить…
    known = KnownSecrets(fp)
    known.add(fp(value), len(value))
    text = f"uploads/{value}/handler.py:5 і ще {value}-x (інше слово) та pre{value}"
    masked = mask_secrets(text, known=known)
    assert masked == f"uploads/{MASK}/handler.py:5 і ще {MASK}-x (інше слово) та pre{MASK}"
    assert value not in mask_secrets(f'connect(user, "{value}")', known=known)
    assert repr(known).find(value) == -1 and len(known) == 1


def test_known_secrets_matching_is_fast() -> None:
    fp = Fingerprinter(b"k" * 32)
    known = KnownSecrets(fp)
    for n in range(6, 60, 3):
        known.add(fp(rnd()[:n]), n)
    text = " ".join(rnd() for _ in range(400))  # ≈ 17 тис. символів довгих «слів»
    started = time.perf_counter()
    mask_secrets(text, known=known)
    assert time.perf_counter() - started < 3.0


def test_mask_sbom_second_line_of_defence() -> None:
    token = rnd(40)
    sbom = {"components": [{"name": f"x{token}", "purl": f"pkg:pypi/x?t={token}", "properties": [{"name": "p", "value": token}],
                            "hashes": [{"alg": "SHA-256", "content": "ab" * 32}]}]}  # fmt: skip
    out = json.dumps(mask_sbom(sbom))
    assert token not in out and "ab" * 32 in out
