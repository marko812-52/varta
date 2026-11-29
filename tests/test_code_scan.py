"""Етап 5: повна перевірка папки проєкту — на згенерованому навчальному проєкті з lab/.

Мережі немає: OSV і deps.dev — заглушка `tests.osv_stub`, офлайн-знімок — синтетичний.
Перевіряємо не лише «що знайдено», а й етику:
* значення секретів не потрапляють НІКУДИ: ні у звіт (JSON, HTML), ні в аудит-лог, ні в SBOM;
* без згоди назовні не йде жодного запиту; з `--offline` — теж жодного;
* у папці проєкту нічого не змінюється.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from lab.code_project import Synthetic, generate
from sec_auditor.cli import app
from sec_auditor.code.consent import ConsentStore
from sec_auditor.config import Settings
from sec_auditor.engine.planner import PlanError, Planner, ScanPlan, ScanRequest
from sec_auditor.engine.runner import Scanner
from sec_auditor.models import CheckStatus, Confidence, EvidenceLevel, Finding, ScanReport, Severity
from sec_auditor.nlp.dialog import Conversation
from sec_auditor.targets import TargetKind
from tests.conftest import codes
from tests.osv_stub import ExternalStub, build_snapshot, make_archive

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git не встановлено")


@pytest.fixture
def lab(tmp_path: Path) -> tuple[Path, Synthetic]:
    root = tmp_path / "code-project"
    return root, generate(root, with_git=shutil.which("git") is not None)


def plan_for(settings: Settings, root: Path, **request: Any) -> ScanPlan:
    return Planner(settings).build(
        ScanRequest(targets=[str(root)], kind=TargetKind.CODE, **request)
    )


async def run(
    settings: Settings, root: Path, *, stub: ExternalStub | None = None, **request: Any
) -> ScanReport:
    plan = plan_for(settings, root, **request)
    scanner = Scanner(settings, external_transport=stub.transport if stub else None)
    return await scanner.run(plan)


def by_code(report: ScanReport, code: str) -> list[Finding]:
    return [f for f in report.all_findings() if f.code == code]


def secret_values(values: Synthetic) -> list[str]:
    """Значення і їхні «хвости» (випадкова частина) — нічого з цього не має бути у звітах."""
    raw = [
        values.github_ok, values.github_bad, values.aws_id, values.aws_secret, values.stripe_test,
        values.slack_webhook, values.db_password, values.generic_secret, values.history_token,
        values.env_secret, values.test_aws_id, *values.private_key_body.splitlines()[:3],
    ]  # fmt: skip
    return raw + [v[-12:] for v in raw]


def report_files(report: ScanReport) -> dict[str, str]:
    folder = Path(report.report_dir or "")
    return {p.name: p.read_text(encoding="utf-8") for p in folder.iterdir() if p.is_file()}


# --- офлайн: знімок OSV, без мережі ---------------------------------------------------------------------


async def test_lab_offline_full_scan(settings: Settings, lab, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    root, _ = lab
    build_snapshot(settings.osv_db, tmp_path / "zips")
    stub = ExternalStub()
    ConsentStore(settings.data_dir).grant(
        "depsdev", via="test"
    )  # навіть зі згодою — offline = нуль запитів
    report = await run(settings, root, stub=stub, vulns="offline")
    assert stub.requests == [], "у режимі offline не має бути жодного запиту назовні"
    assert report.requests_made == 0
    found = codes(report)
    # Залежності: «погані звички».
    assert {
        "CODE-DEP-NO-LOCK", "CODE-DEP-UNPINNED", "CODE-DEP-NO-HASHES", "CODE-DEP-INTEGRITY-MISSING",
        "CODE-DEP-VCS-UNPINNED", "CODE-DEP-HTTP-REGISTRY", "CODE-DEP-EXTRA-INDEX", "CODE-DEP-TLS-OFF",
        "CODE-DEP-INSTALL-SCRIPTS", "CODE-DEP-OWN-SCRIPTS", "CODE-DEP-DEPRECATED",
    } <= found  # fmt: skip
    # go.mod без go.sum — одна знахідка (немає lock), а не дві.
    assert not [f for f in by_code(report, "CODE-DEP-INTEGRITY-MISSING") if "go.mod" in f.location]
    # Вразливості — зі знімка.
    vulns = {f.params["package"]: f for f in by_code(report, "CODE-VULN")}
    assert set(vulns) == {
        "Django", "requests", "PyYAML", "lodash", "minimist", "golang.org/x/text",
        "org.apache.logging.log4j:log4j-core",
    }  # fmt: skip
    assert "urllib3" not in vulns  # запис відкликано
    django = vulns["Django"]
    assert django.severity is Severity.CRITICAL and django.cvss is not None
    assert django.params["fix_version"] == "3.2.14"  # більша з двох мінімальних виправлених
    assert django.evidence_level is EvidenceLevel.CONFIRMED  # «==» + запис OSV
    assert vulns["PyYAML"].params["fix_version"] == "немає"
    assert vulns["lodash"].params["fix_version"] == "4.17.21"
    assert vulns["lodash"].params["command"] == "npm install lodash@4.17.21"
    assert 'pip install --upgrade "Django>=3.2.14"' in django.params["command"]
    # Maven офлайн — спрощене порівняння версій → лише «Виявлено».
    assert vulns["org.apache.logging.log4j:log4j-core"].evidence_level is EvidenceLevel.DETECTED
    # Секрети.
    assert {
        "SEC-GITHUB-TOKEN", "SEC-AWS-KEY", "SEC-STRIPE-TEST", "SEC-SLACK-WEBHOOK", "SEC-URL-PASSWORD",
        "SEC-PRIVATE-KEY", "SEC-GENERIC", "CODE-SECRET-FILE-TRACKED", "CODE-GITIGNORE-MISSING",
    } <= found  # fmt: skip
    gh = {
        f.location: f for f in by_code(report, "SEC-GITHUB-TOKEN") if f.location.startswith("shop/")
    }
    good = gh["shop/settings.py:6"]
    assert good.evidence_level is EvidenceLevel.CONFIRMED  # контрольна сума збіглася
    assert "Формат справжній, чи діє токен, не перевірялося." in good.summary
    # Зламана сума: не ховаємо, а показуємо як «Виявлено» з низькою впевненістю і приміткою.
    bad = gh["shop/settings.py:8"]
    assert bad.evidence_level is EvidenceLevel.DETECTED and bad.confidence is Confidence.LOW
    assert bad.severity is Severity.LOW and "Контрольна сума не збігається" in bad.summary
    assert "контрольна сума не збігається" in bad.evidence[0].summary
    generic = {f.location for f in by_code(report, "SEC-GENERIC")}
    assert "shop/settings.py:8" not in generic  # токен зі зламаною сумою не «перетік» в ентропійний
    # Відкинуті фільтрами збіги лишають слід у звіті (причина й місце, без значення).
    secrets_check = next(c for c in report.checks if c.check_id == "code.secrets")
    notes = " ".join(secrets_check.good + secrets_check.limits)
    assert "приклад із документації" in notes and "shop/settings.py:13" in notes
    assert "заглушка чи підстановка" in notes
    test_key = [f for f in by_code(report, "SEC-AWS-KEY") if f.location.startswith("tests/")]
    assert test_key and test_key[0].severity is Severity.LOW
    assert by_code(report, "SEC-STRIPE-TEST")[0].severity is Severity.LOW
    # Пастки не показані детектором секретів (SAST — окрема тема: див. нижче).
    locations = {f.location for f in report.all_findings() if f.check_id != "code.sast"}
    for line in (
        13,
        23,
        24,
        25,
        26,
        27,
        28,
    ):  # DOCS_KEY, os.environ, ${…}, приклад URL, UUID, changeme, ignore
        assert f"shop/settings.py:{line}" not in locations, line
    assert ".env.example" not in " ".join(locations)
    # Для SAST `SECRET_KEY = "changeme"` — не секрет, а відомий усім ключ Django в коді: це знахідка.
    assert "shop/settings.py:27" in {f.location for f in by_code(report, "SAST-PY-HARDCODED-KEY")}
    # Оцінка.
    assert report.overall.grade == "F"  # є Critical
    assert report.is_code and report.kinds == ["code"]
    assert any("OSV" in name for name in report.tool.databases)


@needs_git
async def test_lab_history_findings(settings: Settings, lab) -> None:  # type: ignore[no-untyped-def]
    root, _ = lab
    report = await run(settings, root, vulns="off")
    history = [f for f in by_code(report, "SEC-GITHUB-TOKEN") if "коміт" in f.location]
    assert history and "deploy/.env.production" in history[0].location
    assert "лишився в історії git" in history[0].params["history_note"]
    assert int(history[0].params["count"]) == 2  # .env.production і config.py
    assert by_code(report, "CODE-SECRET-FILE-HISTORY")
    # Ключі, що досі у файлі, — одне місце, хоч і є в історії.
    aws = [f for f in by_code(report, "SEC-AWS-KEY") if f.location == "shop/settings.py:10"]
    assert aws and aws[0].params["count"] == 1
    assert "видалення з файлу не досить" in aws[0].params["history_note"]


async def test_secret_values_never_leave_memory(settings: Settings, lab, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    root, values = lab
    build_snapshot(settings.osv_db, tmp_path / "zips")
    report = await run(settings, root, vulns="offline")
    files = report_files(report)
    assert {"report.json", "report.html", "audit-log.jsonl", "sbom.cdx.json"} <= set(files)
    for name, text in files.items():
        for value in secret_values(values):
            assert value not in text, f"{name}: знайдено фрагмент секрету"
    assert "Папку проєкту лише читали" in files["report.html"]
    sbom = json.loads(files["sbom.cdx.json"])
    assert sbom["bomFormat"] == "CycloneDX" and sbom["specVersion"] == "1.6"
    purls = {c["purl"] for c in sbom["components"]}
    assert {"pkg:pypi/django@3.2.0", "pkg:npm/lodash@4.17.4", "pkg:pypi/jinja2"} <= purls
    assert {v["id"] for v in sbom["vulnerabilities"]} >= {"LAB-2021-0001", "LAB-2022-0002"}
    assert report.artifacts == {"sbom": "sbom.cdx.json"}


async def test_project_folder_is_not_modified(settings: Settings, lab) -> None:  # type: ignore[no-untyped-def]
    root, _ = lab

    def snapshot() -> dict[str, tuple[int, bytes]]:
        return {
            str(p.relative_to(root)): (p.stat().st_mtime_ns, p.read_bytes())
            for p in sorted(root.rglob("*"))
            if p.is_file() and "objects" not in p.parts
        }

    before = snapshot()
    await run(settings, root, vulns="off")
    assert snapshot() == before


# --- онлайн: заглушка OSV + deps.dev ------------------------------------------------------------------------


async def test_lab_online_with_consent(settings: Settings, lab) -> None:  # type: ignore[no-untyped-def]
    root, values = lab
    store = ConsentStore(settings.data_dir)
    store.grant("osv", via="test")
    store.grant("depsdev", via="test")
    stub = ExternalStub()
    report = await run(settings, root, stub=stub, vulns="online")
    assert {r.url.host for r in stub.requests} == {"api.osv.dev", "api.deps.dev"}
    assert report.requests_made == len(stub.requests)
    sent = b"".join(r.content + str(r.url).encode() for r in stub.requests).decode()
    for value in secret_values(values):
        assert value not in sent
    for private in ("shop/settings.py", "code-project", str(root)):
        assert private not in sent  # ні шляхів, ні назви папки
    vulns = {f.params["package"] for f in by_code(report, "CODE-VULN")}
    assert {"Django", "lodash", "org.apache.logging.log4j:log4j-core"} <= vulns
    stale = {f.params["package"] for f in by_code(report, "CODE-DEP-STALE")}
    assert stale == {"PyYAML"}  # останній реліз 2021 — давно; Django і requests — свіжі
    log = (Path(report.report_dir or "") / "audit-log.jsonl").read_text(encoding="utf-8")
    external = [json.loads(line) for line in log.splitlines() if '"external"' in line]
    assert len(external) == len(stub.requests)


async def test_online_requested_without_consent_is_pending(settings: Settings, lab) -> None:  # type: ignore[no-untyped-def]
    root, _ = lab
    plan = plan_for(settings, root, vulns="online")
    assert plan.pending_consent == ["osv"]
    assert any("після згоди" in note for note in plan.notes)
    stub = ExternalStub()
    report = await run(settings, root, stub=stub, vulns="online")
    assert stub.requests == []  # без згоди — нічого
    skipped = [c for c in report.checks if c.check_id == "code.vulns"]
    assert skipped and skipped[0].status is CheckStatus.SKIPPED


async def test_malicious_package(settings: Settings, tmp_path: Path) -> None:
    project = tmp_path / "evil"
    project.mkdir()
    lock = {"lockfileVersion": 3, "packages": {"node_modules/evil-lab-pkg": {"version": "1.0.0"}}}
    (project / "package.json").write_text(
        '{"dependencies": {"evil-lab-pkg": "1.0.0"}}', encoding="utf-8"
    )
    (project / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    db = settings.osv_db
    from sec_auditor.code.inventory import Ecosystem
    from sec_auditor.code.osv_db import build_index

    build_index(db, Ecosystem.NPM, make_archive(tmp_path / "npm.zip", "npm"), source="test")
    report = await run(settings, project, vulns="offline")
    malicious = by_code(report, "CODE-VULN-MALICIOUS")
    assert malicious and malicious[0].severity is Severity.CRITICAL
    assert report.overall.grade == "F"


async def test_clean_project_gets_good_grade(settings: Settings, tmp_path: Path) -> None:
    project = tmp_path / "clean"
    project.mkdir()
    (project / "requirements.txt").write_text(
        "certifi==2026.1.1 --hash=sha256:" + "a" * 64 + "\n", encoding="utf-8"
    )
    (project / ".gitignore").write_text(".env\n", encoding="utf-8")
    build_snapshot(settings.osv_db, tmp_path / "zips", ["PyPI"])
    report = await run(settings, project, vulns="offline")
    problems = [f for f in report.all_findings() if f.severity is not Severity.INFO]
    assert problems == [], [f.code for f in problems]
    assert report.overall.grade == "A"


# --- планувальник --------------------------------------------------------------------------------------


def test_planner_code_settings(settings: Settings, tmp_path: Path) -> None:
    planner = Planner(settings)
    project = tmp_path / "project"  # не сам tmp_path: там теки звітів і даних цього тесту
    project.mkdir()
    request = ScanRequest(targets=[str(project)], kind=TargetKind.CODE)
    code, pending = planner.code_settings(request)
    assert code.vulns == "off" and "update-db" in code.vulns_reason and not pending
    build_snapshot(settings.osv_db, tmp_path / "zips", ["PyPI"])
    code, _ = planner.code_settings(request)
    assert code.vulns == "offline"
    ConsentStore(settings.data_dir).grant("osv", via="test")
    code, _ = planner.code_settings(request)
    assert code.vulns == "online"
    code, _ = planner.code_settings(request.model_copy(update={"vulns": "offline"}))
    assert code.vulns == "offline" and not code.freshness_online
    plan = planner.build(request.model_copy(update={"vulns": "off"}))
    assert "code.vulns" not in {c.id for t in plan.targets for c in t.checks}
    with pytest.raises(PlanError):
        planner.build(ScanRequest(targets=[str(tmp_path / "nope")], kind=TargetKind.CODE))
    text = planner.build(request).describe()
    assert "лише читання" in text and "значень не зберігаю" in text


# --- CLI -----------------------------------------------------------------------------------------------

cli = CliRunner()


def test_cli_code_offline(lab, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    root, values = lab
    data = tmp_path / "data"
    build_snapshot(data / "osv" / "osv.sqlite3", tmp_path / "zips", ["PyPI", "npm"])
    sbom = tmp_path / "out" / "bom.json"
    result = cli.invoke(
        app,
        [
            "code",
            str(root),
            "--offline",
            "--out",
            str(tmp_path / "reports"),
            "--data",
            str(data),
            "--sbom",
            str(sbom),
            "--fail-on",
            "high",
        ],
    )
    assert result.exit_code == 1, result.output  # є High і вище
    assert "Django 3.2.0" in result.output and "sbom.cdx.json" in result.output
    assert (
        sbom.is_file() and json.loads(sbom.read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"
    )
    for value in secret_values(values):
        assert value not in result.output


def test_cli_code_dry_run_and_errors(lab, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    root, _ = lab
    data = ["--data", str(tmp_path / "data"), "--out", str(tmp_path / "reports")]
    result = cli.invoke(app, ["code", str(root), "--online", "--dry-run", *data])
    assert result.exit_code == 0 and "після згоди" in result.output
    assert not (tmp_path / "reports").exists() or not any((tmp_path / "reports").iterdir())
    result = cli.invoke(app, ["code", str(root), "--online", "--offline", *data])
    assert result.exit_code == 2
    result = cli.invoke(app, ["code", str(tmp_path / "nope"), *data])
    assert result.exit_code == 2 and "не існує" in result.output


def test_cli_deps_consent_status_and_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = tmp_path / "data"
    result = cli.invoke(app, ["deps", "consent", "osv", "--data", str(data)])
    assert result.exit_code != 0 or not ConsentStore(data).granted(
        "osv"
    )  # без --yes і без терміналу — не даємо
    result = cli.invoke(app, ["deps", "consent", "osv", "--yes", "--data", str(data)])
    assert result.exit_code == 0 and "жодного коду і секретів" in result.output
    assert ConsentStore(data).granted("osv")
    result = cli.invoke(app, ["deps", "status", "--data", str(data)])
    assert result.exit_code == 0 and "OSV.dev" in result.output
    result = cli.invoke(app, ["deps", "consent", "osv", "--revoke", "--data", str(data)])
    assert result.exit_code == 0 and not ConsentStore(data).granted("osv")

    # update-db: без мережі — архів підкладає заглушка; без --yes у не-терміналі не завантажує.
    from sec_auditor.code import osv_db

    async def fake_size(eco, **_):  # type: ignore[no-untyped-def]
        return 1234

    async def fake_download(eco, dest_dir, **_):  # type: ignore[no-untyped-def]
        return make_archive(dest_dir / f"{eco.purl_type}.zip", eco.value)

    monkeypatch.setattr(osv_db, "remote_size", fake_size)
    monkeypatch.setattr(osv_db, "download", fake_download)
    result = cli.invoke(app, ["deps", "update-db", "-e", "PyPI", "--data", str(data)])
    assert result.exit_code == 2 and not (data / "osv" / "osv.sqlite3").exists()
    result = cli.invoke(app, ["deps", "update-db", "-e", "PyPI", "--yes", "--data", str(data)])
    assert result.exit_code == 0, result.output
    assert (data / "osv" / "osv.sqlite3").is_file()
    assert not list((data / "osv").glob("*.zip"))  # архів видалено після побудови індексу
    result = cli.invoke(app, ["deps", "remove-db", "-e", "PyPI", "--data", str(data)])
    assert result.exit_code == 0


# --- чат ------------------------------------------------------------------------------------------------


def test_chat_consent_flow(settings: Settings, lab) -> None:  # type: ignore[no-untyped-def]
    root, _ = lab
    conv = Conversation(Planner(settings))
    reply = conv.handle(f'перевір папку "{root}" онлайн')
    assert reply.plan is not None
    assert any(a.id == "consent:osv" for a in reply.actions)
    ask = conv.handle_action("consent:osv")
    assert "жодного коду і секретів" in ask.text
    assert not ConsentStore(settings.data_dir).granted("osv")  # самі лише показали текст
    done = conv.handle_action("consent_yes:osv")
    assert ConsentStore(settings.data_dir).granted("osv")
    assert done.plan is not None and not any(a.id == "consent:osv" for a in done.actions)


def test_chat_code_from_phone_is_refused(settings: Settings, lab) -> None:  # type: ignore[no-untyped-def]
    root, _ = lab
    conv = Conversation(Planner(settings))
    reply = conv.handle(f'перевір папку "{root}"', from_phone=True)
    assert reply.plan is None and "лише на самому комп'ютері" in reply.text
    assert (
        "лише на самому комп'ютері" in conv.handle_action("consent_yes:osv", from_phone=True).text
    )
    assert not ConsentStore(settings.data_dir).granted("osv")
