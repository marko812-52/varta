"""Етап 6: SAST та IaC — точність на стенді, ігнор, baseline, стійкість, ReDoS, безпечний вивід.

Усі «вразливі» фрагменти тут — лише текст для читання сканером: нічого не запускається.
Значення секретів генеруються під час тесту (`secrets`), у репозиторії їх немає.
"""

from __future__ import annotations

import contextlib
import json
import re
import secrets
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from lab.sast_project import TRAPS, all_cases, case_dir, generate, score
from sec_auditor.cli import app
from sec_auditor.code.files import ProjectTree
from sec_auditor.config import Settings
from sec_auditor.engine.planner import Planner, ScanRequest
from sec_auditor.engine.runner import Scanner
from sec_auditor.knowledge.catalog import builtin_catalog
from sec_auditor.models import CheckStatus, EvidenceLevel, ScanReport
from sec_auditor.sast import baseline as baseline_mod
from sec_auditor.sast import hcl
from sec_auditor.sast.common import Ignores, skip_reason
from sec_auditor.sast.iac import kind_of, scan_iac
from sec_auditor.sast.lexical import lex, scan_lexical
from sec_auditor.sast.python_engine import PythonParseError, scan_python
from sec_auditor.sast.rules import Rule, RuleError, builtin_rules, load_extra_rules, parse_rules
from sec_auditor.sast.scan import scan_infrastructure, scan_sources
from sec_auditor.targets import TargetKind
from tests.test_code_hardening import tree_digest

cli = CliRunner()
# Свідоме хибне спрацювання (див. METHODOLOGY): SQL через f-рядок ловимо завжди, навіть з int().
KNOWN_TRAP_FP = {"trap-py-int-id"}


def _noop() -> None:
    return None


def _rules(language: str) -> list[Rule]:
    return [r for r in builtin_rules() if r.spec.language == language]


async def _scan(settings: Settings, root: Path, **kw: object) -> ScanReport:
    request = ScanRequest.model_validate(
        {
            "targets": [str(root)],
            "kind": TargetKind.CODE,
            "vulns": "off",
            "git_history": False,
            **kw,
        }
    )
    return await Scanner(settings).run(Planner(settings).build(request))


def _check(report: ScanReport, check_id: str):  # type: ignore[no-untyped-def]
    return next(c for c in report.checks if c.check_id == check_id)


# --- правила й каталог -----------------------------------------------------------------------


def test_every_rule_has_template_cwe_owasp_and_example() -> None:
    catalog = builtin_catalog()
    rules = builtin_rules()
    assert len(rules) >= 90
    for rule in rules:
        t = catalog.get(rule.id)
        assert t.cwe and t.owasp, rule.id
        assert "example" in t.fix and "Було" in t.fix["example"] and "Стало" in t.fix["example"], (
            rule.id
        )
        assert rule.spec.confidence is not None


def test_every_rule_has_a_lab_case() -> None:
    covered = {c.rule for c in all_cases()}
    assert {r.id for r in builtin_rules()} == covered


def test_basic_languages_are_marked() -> None:
    for rule in builtin_rules():
        assert rule.basic == (rule.language in {"php", "java", "go", "csharp"})


def test_fix_from_reuses_web_templates() -> None:
    fix = builtin_catalog().get("IAC-WEBSRV-NO-HSTS").fix
    assert "nginx" in fix and "apache" in fix and "Стало" in fix["example"]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("bad-id:\n  rule: {language: python, engine: lexical, message: abc, confidence: low}\n", "id"),
        ("SAST-X-Y:\n  cwe: [CWE-1]\n  owasp: [A1]\n  fix: {generic: g}\n  rule: {language: python, engine: lexical, message: abc, confidence: low}\n", "example"),
        ("SAST-X-Y:\n  cwe: [CWE-1]\n  owasp: [A1]\n  fix: {generic: g, example: e}\n  rule: {language: cobol, engine: lexical, message: abc, confidence: low}\n", "мова"),
        ("SAST-X-Y:\n  cwe: [CWE-1]\n  owasp: [A1]\n  fix: {generic: g, example: e}\n  rule: {language: javascript, engine: lexical, message: abc, confidence: low, match: [{pattern: '(unclosed'}]}\n", "регулярний"),
    ],
)  # fmt: skip
def test_bad_rules_are_rejected_with_reason(text: str, message: str) -> None:
    with pytest.raises(RuleError, match=message):
        parse_rules(text)


def test_extra_rules_folder_for_plugins(tmp_path: Path) -> None:
    (tmp_path / "my.yaml").write_text(
        "SAST-JS-MY-RULE:\n  cwe: [CWE-79]\n  owasp: ['A03:2021 Injection']\n"
        "  fix: {generic: g, example: 'Було: a\nСтало: b'}\n"
        "  rule: {language: javascript, engine: lexical, message: 'мій шаблон', confidence: low,"
        " match: [{pattern: '\\bdangerous\\s*\\('}]}\n",
        encoding="utf-8",
    )
    rules = load_extra_rules([tmp_path])
    assert [r.id for r in rules] == ["SAST-JS-MY-RULE"]
    hits = scan_lexical("dangerous(x);\n", "a.js", "javascript", rules)
    assert [h.line for h in hits] == [1]


# --- точність на стенді ------------------------------------------------------------------


def test_lab_accuracy(tmp_path: Path) -> None:
    root = tmp_path / "sast-lab"
    expected = generate(root)
    result = score(root)
    assert result["missed"] == [], result["missed"]
    false_positives = result["false_positives"]
    assert isinstance(false_positives, list)
    fps = {str(fp).split("/")[1] for fp in false_positives}
    assert fps <= KNOWN_TRAP_FP, result["false_positives"]
    assert result["detected"] == len(expected) and len(TRAPS) >= 10


async def test_lab_full_scan_report(settings: Settings, tmp_path: Path) -> None:
    root = tmp_path / "sast-lab"
    generate(root)
    before = tree_digest(root)
    report = await _scan(settings, root)
    assert tree_digest(root) == before, "перевірка змінила папку"
    sast, iac = _check(report, "code.sast"), _check(report, "code.iac")
    assert sast.status is CheckStatus.FAILED and iac.status is CheckStatus.FAILED
    for result in (sast, iac):
        for f in result.findings:
            assert f.params["file"].startswith("vulnerable/") or f.params["file"].startswith(
                "safe/trap-py-int-id"
            )
            assert f.params["stable_id"] and len(f.params["stable_id"]) == 20
            assert f.remediation.get("example")
    # «Підтверджено» лише там, де видно потік даних з джерела.
    sql = [
        f
        for f in sast.findings
        if f.code == "SAST-PY-SQL" and f.params["file"].startswith("vulnerable/")
    ]
    assert sql and sql[0].evidence_level is EvidenceLevel.CONFIRMED
    tls = [f for f in sast.findings if f.code == "SAST-PY-TLS-VERIFY"]
    assert tls and tls[0].evidence_level is EvidenceLevel.DETECTED
    # Базові мови позначені чесно.
    php = [f for f in sast.findings if f.code.startswith("SAST-PHP-")]
    assert php and all("базове" in f.summary for f in php)


async def test_secret_values_never_in_sast_report(settings: Settings, tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    key = secrets.token_urlsafe(24)
    (root / "config.py").write_text(f'SECRET_KEY = "{key}"\n', encoding="utf-8")
    (root / "server.js").write_text(f'app.use(session({{ secret: "{key}" }}));\n', encoding="utf-8")
    (root / "Dockerfile").write_text(
        f"FROM alpine:3.20\nENV API_TOKEN={key}\nUSER app\nHEALTHCHECK CMD true\n", encoding="utf-8"
    )
    report = await _scan(settings, root)
    codes = {f.code for c in report.checks for f in c.findings}
    assert {"SAST-PY-HARDCODED-KEY", "SAST-JS-HARDCODED-KEY", "IAC-DOCKER-SECRET-ENV"} <= codes
    assert key not in report.model_dump_json()
    for path in Path(report.report_dir or "").iterdir():
        assert key not in path.read_text(encoding="utf-8", errors="replace"), path.name


async def test_paths_shown_fully_but_secret_in_folder_name_masked(
    settings: Settings, tmp_path: Path
) -> None:
    # Маскування шляхів: звичайні шляхи (src/v2/components/Button2) — повністю; секрет у назві
    # теки — сховано: і відомий формат, і «випадковий» рядок, і ТОЧНЕ значення пароля, знайденого
    # в цьому ж скані (воно не схоже на ключ — сховати його може лише перелік знайденого).
    rng = secrets.SystemRandom()
    human = f"{rng.choice(['Summer', 'Winter', 'Autumn'])}{rng.randrange(1000, 9999)}"
    human += f"{rng.choice(['Garden', 'Bridge', 'Pocket'])}{rng.randrange(100000, 999999)}"
    aws_id = (
        "AK" + "IA" + "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
    )
    random_dir = secrets.token_urlsafe(18).replace("-", "x").replace("_", "y")
    root = tmp_path / "proj"
    folders = {
        "src/v2/components/Button2": None,
        f"uploads/{human}": human,
        f"keys/{aws_id}": aws_id,
        f"cache/{random_dir}": random_dir,
    }
    for folder in folders:
        (root / folder).mkdir(parents=True)
        (root / folder / "handler.py").write_text(
            "import os\n\n\ndef run(cmd):\n    os.system(cmd)\n", encoding="utf-8"
        )
    (root / "settings.py").write_text(f'DB_PASSWORD = "{human}"\n', encoding="utf-8")
    report = await _scan(settings, root, iac=False)
    locations = {f.location for f in _check(report, "code.sast").findings}
    assert "src/v2/components/Button2/handler.py:5" in locations, locations
    assert {
        "uploads/‹приховано›/handler.py:5",
        "keys/‹приховано›/handler.py:5",
        "cache/‹приховано›/handler.py:5",
    } <= locations
    assert "SEC-GENERIC" in {f.code for f in _check(report, "code.secrets").findings}
    dumped = report.model_dump_json()
    for value in (human, aws_id, random_dir):
        assert value not in dumped
    for path in Path(report.report_dir or "").iterdir():
        text = path.read_text(encoding="utf-8", errors="replace")
        for value in (human, aws_id, random_dir):
            assert value not in text, path.name


# --- ігнор і baseline -------------------------------------------------------------------------


def test_ignore_requires_reason(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        "import os\n"
        "os.system(cmd)  # sec-auditor: ignore[SAST-PY-CMD] команда з конфігурації адміністратора\n"
        "\n"
        "os.system(cmd2)  # sec-auditor: ignore[SAST-PY-CMD]\n",
        encoding="utf-8",
    )
    result = scan_sources(ProjectTree(tmp_path), builtin_rules(), stop=_noop)
    assert [h.line for h in result.hits] == [4]  # без причини — не приховано
    assert result.stats.suppressed == 1
    assert result.stats.ignore_without_reason == ["a.py:4"]


def test_ignore_next_line_and_wildcard() -> None:
    ignores = Ignores.parse(["// sec-auditor: ignore[SAST-JS-*] стенд для навчання", "eval(x);"])
    hits = scan_lexical("x\neval(x);\n", "a.js", "javascript", _rules("javascript"))
    assert hits and all(ignores.covers(h) for h in hits)


def test_baseline_hides_known_and_is_read_only(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import os\nos.system(cmd)\n", encoding="utf-8")
    tree = ProjectTree(tmp_path)
    first = scan_sources(tree, builtin_rules(), stop=_noop).hits
    assert first
    (tmp_path / baseline_mod.FILE_NAME).write_text(
        baseline_mod.dump([h.stable_id for h in first]), encoding="utf-8"
    )
    known, origin = baseline_mod.load(ProjectTree(tmp_path), None)
    assert origin == baseline_mod.FILE_NAME
    second = scan_sources(ProjectTree(tmp_path), builtin_rules(), stop=_noop, baseline=known)
    assert second.hits == [] and second.stats.baseline_hidden == len(first)
    # Відбиток не залежить від номера рядка: зсув коду не «воскрешає» знахідку.
    (tmp_path / "a.py").write_text("import os\n\n\nos.system(cmd)\n", encoding="utf-8")
    third = scan_sources(ProjectTree(tmp_path), builtin_rules(), stop=_noop, baseline=known)
    assert third.hits == []


def test_baseline_rejects_garbage() -> None:
    with pytest.raises(baseline_mod.BaselineError):
        baseline_mod.parse("[1, 2, 3]")


def test_cli_write_baseline_refuses_inside_folder(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "a.py").write_text("x = 1\n", encoding="utf-8")
    result = cli.invoke(
        app, ["code", str(root), "--write-baseline", str(root / "b.json"), "--no-vulns"]
    )
    assert result.exit_code != 0 and not (root / "b.json").exists()


async def test_module_flags_skip_checks(settings: Settings, tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "a.py").write_text("eval(x)\n", encoding="utf-8")
    plan = Planner(settings).build(
        ScanRequest(targets=[str(root)], kind=TargetKind.CODE, vulns="off", sast=False, iac=False)
    )
    skipped = {c.id for c, _ in plan.targets[0].skipped}
    assert {"code.sast", "code.iac"} <= skipped


# --- пропуск тестів і згенерованого -----------------------------------------------------------


def test_tests_and_generated_are_skipped_with_note(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_a.py").write_text("eval(x)\n", encoding="utf-8")
    (tmp_path / "app.min.js").write_text("eval(x);\n", encoding="utf-8")
    (tmp_path / "gen.py").write_text(
        "# Code generated by protoc. DO NOT EDIT.\neval(x)\n", encoding="utf-8"
    )
    result = scan_sources(ProjectTree(tmp_path), builtin_rules(), stop=_noop)
    assert result.hits == []
    assert result.stats.skipped_tests == 1 and result.stats.skipped_generated == 2
    assert skip_reason("src/app.py") is None and skip_reason("pkg/__tests__/x.js") == "tests"


# --- помилки розбору, бомби, ReDoS -------------------------------------------------------------


def test_python_syntax_error_is_reported_not_raised() -> None:
    with pytest.raises(PythonParseError):
        scan_python("def f(:\n", "a.py", _rules("python"))


@pytest.mark.parametrize(
    "text",
    [
        "x = " + "(" * 5000 + ")" * 5000 + "\n",
        "x = " + "[" * 200 + "]" * 200 + "\n",
        "x = 1" + " + 1" * 50_000 + "\n",
    ],
)
def test_python_bombs_do_not_crash_scan(tmp_path: Path, text: str) -> None:
    (tmp_path / "bomb.py").write_text(text, encoding="utf-8")
    (tmp_path / "ok.py").write_text("import os\nos.system(cmd)\n", encoding="utf-8")
    started = time.monotonic()
    result = scan_sources(ProjectTree(tmp_path), builtin_rules(), stop=_noop)
    assert time.monotonic() - started < 20
    assert any(h.rel == "ok.py" for h in result.hits)  # сусідній файл перевірено


async def test_all_files_broken_gives_error_status(settings: Settings, tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "a.py").write_text("def f(:\n", encoding="utf-8")
    report = await _scan(settings, root, iac=False)
    sast = _check(report, "code.sast")
    assert sast.status is CheckStatus.ERROR
    assert report.overall.grade != "F"  # помилка розбору не впливає на оцінку


def test_hcl_bombs_and_garbage() -> None:
    # Дужки виразу рахуються лічильником, без рекурсії: глибокий список не валить розбір.
    started = time.monotonic()
    assert hcl.parse("a = " + "[" * 50_000 + "]" * 50_000).attrs["a"]
    assert time.monotonic() - started < 10
    # А вкладені блоки — рекурсивні, тому обмежені.
    with pytest.raises(hcl.HclError):
        hcl.parse("a {\n" * 100 + "}\n" * 100)
    for garbage in ['resource "x" {', "}}}}", "a = <<EOF\nnever closed", '"' * 1001, "\x00\x01{"]:
        with contextlib.suppress(hcl.HclError):
            hcl.parse(garbage)
    deep = 'resource "a" "b" {\n' + "x {\n" * 40 + "}\n" * 40 + "}\n"
    assert hcl.parse(deep).blocks


def test_iac_garbage_never_crashes(tmp_path: Path) -> None:
    files = {
        "docker-compose.yml": "a: &x [*x]\n",  # якір — безпечний YAML відмовляє
        "k8s.yaml": "apiVersion: v1\nkind: Pod\nspec: " + "[" * 100 + "]" * 100 + "\n",
        "main.tf": 'resource "aws_s3_bucket" {{{{\n',
        ".github/workflows/x.yml": "on: [push\n",
        "Dockerfile": "\\\n" * 5000,
        "nginx/site.conf": "server {" * 10000,
    }
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    started = time.monotonic()
    result = scan_infrastructure(ProjectTree(tmp_path), builtin_rules(), stop=_noop)
    assert time.monotonic() - started < 20
    assert result.stats.files + len(result.stats.errors) >= 4


_EVIL = [
    "a" * 50_000,
    "(" * 20_000,
    "${" * 10_000,
    "'" + "\\'" * 20_000,
    "res.cookie(" + " " * 30_000,
    "x." * 20_000,
    "createCipheriv(" + "a" * 79 + "," + "b" * 119 + "," + " " * 20_000,
    "session({" + "{" * 20_000,
    "\n".join("db.query(`SELECT ${a}" for _ in range(3000)),
]


def test_lexical_patterns_have_no_redos() -> None:
    rules = [r for r in builtin_rules() if r.spec.engine == "lexical"]
    for text in _EVIL:
        for language in ("javascript", "php", "java", "go", "csharp"):
            started = time.monotonic()
            scan_lexical(text, "x", language, [r for r in rules if r.language == language])
            assert time.monotonic() - started < 5, (language, text[:30])
        for rule in rules:
            for pattern in rule.compiled:
                if pattern is None:
                    continue
                started = time.monotonic()
                pattern.search(text)
                assert time.monotonic() - started < 1, (rule.id, pattern.pattern)


def test_iac_regexes_have_no_redos() -> None:
    ids = {r.id for r in builtin_rules() if r.spec.engine == "iac"}
    started = time.monotonic()
    for text in _EVIL:
        scan_iac("RUN curl " + text + "\n", "Dockerfile", "dockerfile", ids)
        scan_iac("server {\n ssl_protocols " + text + ";\n", "nginx/a.conf", "nginx", ids)
        scan_iac(
            'resource "aws_iam_policy" "p" {\n policy = "' + text.replace('"', "") + '"\n}\n',
            "a.tf",
            "terraform",
            ids,
        )
    assert time.monotonic() - started < 15


# --- лексер і розпізнавання файлів ------------------------------------------------------------


def test_lexer_blanks_strings_and_comments_keeps_lines() -> None:
    text = 'a = "eval(x)"; // eval(y)\nb = `t ${eval(z)} u`; /* eval(w)\n*/ c = /eval\\(/;\n'
    code, blank = lex(text, hash_comments=False, backtick=True)
    assert code.count("\n") == text.count("\n") == blank.count("\n")
    assert "eval(y)" not in code and "eval(w)" not in code
    assert "eval(x)" in code and "eval(x)" not in blank  # рядок лишається в code, у blank — ні
    assert "eval(z)" in blank  # вираз у ${} — це код
    assert "eval\\(" not in blank  # вміст регулярного виразу


def test_php_hash_comments() -> None:
    hits = scan_lexical("<?php\n# system($_GET['x']);\n", "a.php", "php", _rules("php"))
    assert hits == []


@pytest.mark.parametrize(
    ("rel", "head", "kind"),
    [
        ("Dockerfile", "", "dockerfile"),
        ("build/Dockerfile.prod", "", "dockerfile"),
        ("docker-compose.override.yml", "", "compose"),
        ("compose.yaml", "", "compose"),
        ("deploy/app.yaml", "apiVersion: apps/v1\nkind: Deployment\n", "kubernetes"),
        ("config.yaml", "name: x\n", None),
        (".github/workflows/ci.yml", "", "github-actions"),
        ("docs/.github/workflows/ci.yml", "", "github-actions"),
        ("infra/main.tf", "", "terraform"),
        ("nginx/site.conf", "server {\n", "nginx"),
        (".htaccess", "", "apache"),
    ],
)
def test_kind_of(rel: str, head: str, kind: str | None) -> None:
    assert kind_of(rel, head) == kind


def test_snippets_are_short_and_masked() -> None:
    key = secrets.token_urlsafe(30)
    long_line = 'cur.execute("SELECT * FROM t WHERE a = " + x + "' + "y" * 400 + '")\n'
    hits = scan_python(
        f'TOKEN = "{key}"\nSECRET_KEY = "{key}"\n' + long_line, "a.py", _rules("python")
    )
    assert hits
    for h in hits:
        assert key not in h.code and len(h.code) <= 170


def test_stable_id_survives_moves_but_not_content() -> None:
    a = scan_python("import os\nos.system(cmd)\n", "a.py", _rules("python"))[0]
    b = scan_python("import os\n\n\nos.system(cmd)\n", "a.py", _rules("python"))[0]
    c = scan_python("import os\nos.system(other)\n", "a.py", _rules("python"))[0]
    assert a.stable_id == b.stable_id != c.stable_id


def test_lab_case_dirs_unique() -> None:
    names = [case_dir(i, c) for i, c in enumerate(all_cases(), 1)]
    assert len(names) == len(set(names))
    # Без цифр: шлях «vulnerable/…» не має виглядати як токен для страхувального маскування.
    assert all(re.fullmatch(r"[a-z-]+", n) for n in names)


def test_expected_json_matches_cases(tmp_path: Path) -> None:
    expected = generate(tmp_path / "lab")
    on_disk = json.loads((tmp_path / "lab" / "expected.json").read_text(encoding="utf-8"))
    assert on_disk == expected and len(expected) == len(all_cases())


def test_nested_code_param_is_masked_but_stable_id_kept() -> None:
    """Страхувальне маскування: `params.code` — рядок з проєкту, тож маскується; наш відбиток — ні."""
    from sec_auditor.checks.code import file_evidence
    from sec_auditor.code.redact import MASK, mask_finding

    key = secrets.token_urlsafe(30)
    finding = builtin_catalog().build(
        "SAST-PY-SQL",
        check_id="code.sast",
        location="a.py:1",
        evidence=[file_evidence("a.py", "рядок 1")],
        params={
            "file": "a.py",
            "line": 1,
            "code": f"x = '{key}'",
            "message": "m",
            "stable_id": "ab" * 10,
        },
    )
    masked = mask_finding(finding)
    assert key not in masked.model_dump_json() and MASK in masked.params["code"]
    assert masked.params["stable_id"] == "ab" * 10


# --- власні workflow GitHub Actions -------------------------------------------------------------

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


@pytest.mark.skipif(not WORKFLOWS.is_dir(), reason="немає .github/workflows")
def test_own_actions_are_pinned_to_commit_sha() -> None:
    # Усі дії (офіційні actions/* і сторонні) закріплено на повний SHA коміту з коментарем-версією (`# v5.1.0`):
    # тег можна пересунути, коміт — ні. YAML має розбиратися, а наш сканер не має їх позначати.
    import yaml

    ids = {r.id for r in builtin_rules() if r.spec.engine == "iac"}
    for path in sorted(WORKFLOWS.glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        assert isinstance(yaml.safe_load(text), dict), path.name
        rel = f".github/workflows/{path.name}"
        flagged = {
            h.line
            for h in scan_iac(text, rel, kind_of(rel) or "", ids)
            if h.rule_id == "IAC-GHA-UNPINNED"
        }
        for number, line in enumerate(text.splitlines(), 1):
            match = re.search(r"uses:\s*([\w.-]+/[\w./-]+)@(\S+)(.*)", line)
            if match:
                assert re.fullmatch(r"[0-9a-f]{40}", match.group(2)), line
                assert re.search(r"#\s*v\d+\.\d+\.\d+", match.group(3)), (
                    f"немає коментаря-версії: {line}"
                )
                assert number not in flagged, line


PSYCOPG_SAFE = """from psycopg import sql


def count(conn, table, item_id):
    query = sql.SQL("SELECT count(*) FROM {} WHERE id = %s").format(sql.Identifier(table))
    conn.execute(query, (item_id,))
    conn.execute(sql.SQL("SELECT * FROM ({}) AS t").format(sub))
    cols = sql.SQL(", ").join(map(sql.Placeholder, names))
    conn.execute(sql.SQL("INSERT INTO t VALUES ({})").format(cols))
"""

PSYCOPG_UNSAFE = """from psycopg import sql


def find(conn, name):
    conn.execute(sql.SQL(f"SELECT * FROM users WHERE name = '{name}'"))
    conn.execute("SELECT * FROM {} WHERE x = 1".format(name))
"""


def test_psycopg_sql_composition_is_not_string_building() -> None:
    # Регресія з реального прогону (власний проєкт devops-lab4): 6 хибних SAST-PY-SQL на
    # sql.SQL(...).format(sql.Identifier(...)) — це безпечне складання запиту psycopg.
    hits = scan_python(PSYCOPG_SAFE, "repo.py", _rules("python"))
    assert [h for h in hits if h.rule_id == "SAST-PY-SQL"] == []
    # Але f-рядок усередині sql.SQL і звичайний str.format — як і раніше знахідки.
    unsafe = scan_python(PSYCOPG_UNSAFE, "repo.py", _rules("python"))
    assert sorted(h.line for h in unsafe if h.rule_id == "SAST-PY-SQL") == [5, 6]
