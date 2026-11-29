"""Етап 5: база вразливостей OSV (онлайн і офлайн), згода, deps.dev.

Мережі немає: замість api.osv.dev і api.deps.dev — `tests.osv_stub.ExternalStub`
(httpx.MockTransport), замість завантаженого all.zip — синтетичний архів.
Головне, що перевіряємо, крім правильності:
* без згоди не йде ЖОДЕН запит назовні;
* у запиті до OSV — лише назва, екосистема й версія пакета (без шляхів, коду, секретів);
* клієнт не надішле нічого поза білим списком адрес.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sec_auditor.code.consent import WARNING, ConsentStore, consent_text
from sec_auditor.code.freshness import DepsDevClient, PackageDates, dates_from_package, is_stale
from sec_auditor.code.inventory import Dependency, Ecosystem
from sec_auditor.code.online import ExternalClient, ExternalRefused
from sec_auditor.code.osv import OfflineOsv, OnlineOsv, advisory_for, affects
from sec_auditor.code.osv_db import SnapshotError, build_index, parse_ecosystem
from sec_auditor.core.auditlog import AuditLog
from sec_auditor.core.guard import CircuitBreaker, HostRateLimiter, RequestBudget, StopToken
from sec_auditor.core.permissions import PassiveOnlyPolicy
from sec_auditor.models import Severity
from sec_auditor.net.base import NetworkGuard
from tests.osv_stub import RECORDS, ExternalStub, build_snapshot, make_archive

PY, NPM, GO, MAVEN = Ecosystem.PYPI, Ecosystem.NPM, Ecosystem.GO, Ecosystem.MAVEN


def dep(
    eco: Ecosystem, name: str, version: str | None, manifest: str = "requirements.txt"
) -> Dependency:
    return Dependency(eco, name, version, manifest)


LAB_DEPS = [
    dep(PY, "Django", "3.2.0"),
    dep(PY, "requests", "2.19.0"),
    dep(PY, "PyYAML", "5.3"),
    dep(PY, "urllib3", "1.24.1"),
    dep(NPM, "lodash", "4.17.4", "package-lock.json"),
    dep(NPM, "minimist", "1.2.0", "package-lock.json"),
    dep(GO, "golang.org/x/text", "0.3.0", "go.mod"),
    dep(MAVEN, "org.apache.logging.log4j:log4j-core", "2.14.1", "pom.xml"),
]


def record(vid: str) -> dict:
    return next(r for r in RECORDS if r["id"] == vid)


def make_guard(tmp_path: Path, *, budget: int = 100) -> NetworkGuard:
    return NetworkGuard(
        stop=StopToken(),
        budget=RequestBudget(budget),
        breaker=CircuitBreaker(),
        limiter=HostRateLimiter(5, 4),
        audit=AuditLog(tmp_path / "audit.jsonl"),
        permissions=PassiveOnlyPolicy(),
    )


def audit_entries(tmp_path: Path) -> list[dict]:
    path = tmp_path / "audit.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


@pytest.fixture
def consent(tmp_path: Path) -> ConsentStore:
    store = ConsentStore(tmp_path / "data")
    store.grant("osv", via="test")
    store.grant("depsdev", via="test")
    return store


# --- зіставлення версії із записом OSV ------------------------------------------------------------


def test_affects_ranges_versions_and_withdrawn() -> None:
    assert affects(
        record("LAB-2021-0001"), dep(PY, "django", "3.2.0")
    )  # назва без урахування регістру
    assert not affects(record("LAB-2021-0001"), dep(PY, "Django", "3.2.1"))
    assert affects(record("LAB-2022-0002"), dep(PY, "Django", "3.2.13"))
    assert not affects(record("LAB-2022-0002"), dep(PY, "Django", "3.1.9"))  # до introduced
    assert affects(record("LAB-2018-0003"), dep(PY, "requests", "2.19.0"))  # явний перелік версій
    assert not affects(record("LAB-2018-0003"), dep(PY, "requests", "2.20.0"))
    assert not affects(record("LAB-2019-0005"), dep(PY, "urllib3", "1.24.1"))  # відкликаний запис
    assert affects(
        record("LAB-2021-0009"), dep(MAVEN, "org.apache.logging.log4j:log4j-core", "2.14.1")
    )
    assert not affects(
        record("LAB-2021-0009"), dep(MAVEN, "org.apache.logging.log4j:log4j-core", "2.15.0")
    )
    assert affects(
        record("LAB-2021-0008"), dep(GO, "golang.org/x/text", "v0.3.0")
    )  # «v» не заважає
    assert not affects(record("LAB-2019-0006"), dep(PY, "lodash", "4.17.4"))  # інша екосистема
    assert not affects(record("LAB-2019-0006"), dep(NPM, "lodash", None))  # без точної версії


def test_advisory_severity_sources() -> None:
    critical = advisory_for(record("LAB-2022-0002"), dep(PY, "Django", "3.2.0"))
    assert critical is not None
    assert critical.severity is Severity.CRITICAL and critical.cvss_vector
    assert critical.fixed == ["3.2.14"] and "LAB-2022-0002-ALIAS" in critical.aliases
    moderate = advisory_for(record("LAB-2018-0003"), dep(PY, "requests", "2.19.0"))
    assert (
        moderate is not None
        and moderate.severity is Severity.MEDIUM
        and moderate.cvss_vector is None
    )
    assert "MODERATE" in moderate.severity_source
    malicious = advisory_for(record("MAL-2024-0010"), dep(NPM, "evil-lab-pkg", "1.0.0"))
    assert malicious is not None and malicious.malicious and malicious.severity is Severity.CRITICAL
    bare = advisory_for(
        {"id": "LAB-1", "affected": [{"package": {"ecosystem": "PyPI", "name": "x"}}]},
        dep(PY, "x", "1"),
    )
    assert (
        bare is not None and bare.severity is Severity.MEDIUM
    )  # рівня в базі немає — типово Medium
    assert advisory_for({"id": "../etc/passwd", "affected": []}, dep(PY, "x", "1")) is None


# --- офлайн-знімок ---------------------------------------------------------------------------------


async def test_offline_snapshot_lookup(tmp_path: Path) -> None:
    db = build_snapshot(tmp_path / "osv.sqlite3", tmp_path)
    snapshots = OfflineOsv.snapshots(db)
    assert set(snapshots) == {"PyPI", "npm", "Go", "Maven"}
    # 5 записів PyPI (і відкликаний теж — його відсіює пошук); README.txt та інші екосистеми — ні.
    assert snapshots["PyPI"]["records"] == "5"
    source = OfflineOsv(db)
    assert all("офлайн-знімок" in v for v in source.database_info().values())
    result = await source.lookup(
        [*LAB_DEPS, dep(Ecosystem.CARGO, "smallvec", "1.6.0", "Cargo.lock")]
    )
    found = {
        key[1]: sorted(a.id for a in advisories) for key, advisories in result.advisories.items()
    }
    assert found["django"] == ["LAB-2021-0001", "LAB-2022-0002"]
    assert found["requests"] == ["LAB-2018-0003"]
    assert found["pyyaml"] == ["LAB-2020-0004"]
    assert "urllib3" not in found  # відкликаний
    assert found["lodash"] == ["LAB-2019-0006"]
    assert found["golang.org/x/text"] == ["LAB-2021-0008"]
    assert found["org.apache.logging.log4j:log4j-core"] == ["LAB-2021-0009"]
    assert "Maven" in result.approximate
    assert any("crates.io" in limit for limit in result.limits)  # екосистеми немає в знімку


def test_build_index_rejects_non_zip_and_replaces_old(tmp_path: Path) -> None:
    bad = tmp_path / "bad.zip"
    bad.write_bytes(b"not a zip at all")
    with pytest.raises(SnapshotError):
        build_index(tmp_path / "db.sqlite3", PY, bad, source="test")
    db = tmp_path / "db.sqlite3"
    build_index(db, PY, make_archive(tmp_path / "a.zip", "PyPI"), source="test")
    only_one = [r for r in RECORDS if r["id"] == "LAB-2020-0004"]
    assert (
        build_index(db, PY, make_archive(tmp_path / "b.zip", "PyPI", only_one), source="test") == 1
    )
    assert OfflineOsv.snapshots(db)["PyPI"]["records"] == "1"
    assert parse_ecosystem("pypi") is PY and parse_ecosystem("NPM") is NPM


# --- онлайн: згода, вміст запиту, білий список ---------------------------------------------------------


async def test_online_sends_only_names_and_versions(tmp_path: Path, consent: ConsentStore) -> None:
    stub = ExternalStub()
    guard = make_guard(tmp_path)
    source = OnlineOsv(guard, consent, cache_dir=tmp_path / "cache", transport=stub.transport)
    result = await source.lookup(LAB_DEPS)
    assert {key[1] for key in result.advisories} >= {"django", "lodash", "pyyaml"}
    batch = [b for r, b in zip(stub.requests, stub.bodies, strict=True) if r.method == "POST"]
    assert batch, "querybatch не надіслано"
    for body in batch:
        assert set(body) == {"queries"}
        for query in body["queries"]:
            assert set(query) == {"package", "version"}
            assert set(query["package"]) == {"name", "ecosystem"}
    sent = b"".join(r.content for r in stub.requests).decode()
    assert "requirements.txt" not in sent and "pom.xml" not in sent  # шляхів не надсилаємо
    assert {r.url.host for r in stub.requests} == {"api.osv.dev"}
    # Аудит-лог: кожен запит записано, тіла — лише хеш.
    entries = [e for e in audit_entries(tmp_path) if e.get("kind") == "external"]
    assert len(entries) == len(stub.requests)
    assert all(e.get("payload_sha256") or e["method"] == "GET" for e in entries)
    assert "Django" not in (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    # Опис записів кешується: удруге GET-ів немає.
    before = len([r for r in stub.requests if r.method == "GET"])
    await OnlineOsv(
        make_guard(tmp_path), consent, cache_dir=tmp_path / "cache", transport=stub.transport
    ).lookup(LAB_DEPS)
    assert len([r for r in stub.requests if r.method == "GET"]) == before


async def test_online_without_consent_sends_nothing(tmp_path: Path) -> None:
    stub = ExternalStub()
    store = ConsentStore(tmp_path / "data")
    source = OnlineOsv(make_guard(tmp_path), store, transport=stub.transport)
    with pytest.raises(ExternalRefused):
        await source.lookup(LAB_DEPS)
    assert stub.requests == []
    assert any(e.get("outcome") == "no_consent" for e in audit_entries(tmp_path))


async def test_external_client_allowlist(tmp_path: Path, consent: ConsentStore) -> None:
    stub = ExternalStub()
    async with ExternalClient(
        "osv", OnlineOsv.ALLOWED, make_guard(tmp_path), consent, transport=stub.transport
    ) as client:
        with pytest.raises(ExternalRefused):
            await client.request("POST", "/v1/query", body={}, why="тест")
        with pytest.raises(ExternalRefused):
            await client.request("GET", "/v1/vulns/../../admin", why="тест")
    assert stub.requests == []


async def test_online_budget_is_respected(tmp_path: Path, consent: ConsentStore) -> None:
    from sec_auditor.core.errors import BudgetExceeded

    stub = ExternalStub()
    source = OnlineOsv(make_guard(tmp_path, budget=1), consent, transport=stub.transport)
    with pytest.raises(BudgetExceeded):
        await source.lookup(LAB_DEPS)
    assert len(stub.requests) == 1


def test_consent_text_and_reconsent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    text = consent_text("osv")
    assert WARNING in text and "жодного коду і секретів" in text
    store = ConsentStore(tmp_path)
    assert not store.granted("osv")
    store.grant("osv", via="cli")
    assert store.granted("osv")
    # Текст згоди змінився (нова версія програми) — стара згода більше не діє.
    monkeypatch.setattr("sec_auditor.code.consent.text_sha256", lambda sid: "інший текст")
    assert not store.granted("osv")
    assert store.status()["osv"]["outdated"]
    monkeypatch.undo()
    store.revoke("osv")
    assert not store.granted("osv")
    with pytest.raises(ValueError):
        store.grant("evil", via="cli")


# --- deps.dev ------------------------------------------------------------------------------------------


async def test_depsdev_dates_and_paths(tmp_path: Path, consent: ConsentStore) -> None:
    stub = ExternalStub()
    client = DepsDevClient(make_guard(tmp_path), consent, transport=stub.transport)
    deps = [
        dep(PY, "Django", "3.2.0"),
        dep(PY, "PyYAML", "5.3"),
        dep(Ecosystem.PACKAGIST, "monolog/monolog", "1.0.0"),
    ]
    result = await client.lookup(deps)
    django = result.dates[deps[0].key]
    assert django.latest_version == "5.2.0" and django.used is not None
    assert is_stale(result.dates[deps[1].key])
    assert any("пропущено пакетів: 1" in limit for limit in result.limits)
    assert (
        DepsDevClient.path_for(dep(NPM, "@babel/core", "7.0.0"))
        == "/v3/systems/npm/packages/%40babel%2Fcore"
    )
    assert {r.url.host for r in stub.requests} == {"api.deps.dev"}
    assert all(r.method == "GET" and not r.content for r in stub.requests)


async def test_depsdev_without_consent(tmp_path: Path) -> None:
    stub = ExternalStub()
    client = DepsDevClient(
        make_guard(tmp_path), ConsentStore(tmp_path / "none"), transport=stub.transport
    )
    with pytest.raises(ExternalRefused):
        await client.lookup([dep(PY, "Django", "3.2.0")])
    assert stub.requests == []


def test_dates_from_package_and_staleness() -> None:
    data = {
        "versions": [
            {
                "versionKey": {"version": "1.0.0"},
                "publishedAt": "2019-01-01T00:00:00Z",
                "isDeprecated": True,
            },
            {"versionKey": {"version": "2.0.0"}, "publishedAt": "2020-06-01T00:00:00Z"},
            {"versionKey": {"version": "broken"}, "publishedAt": "не дата"},
        ]
    }
    dates = dates_from_package(data, "1.0.0")
    assert dates.latest_version == "2.0.0" and dates.deprecated
    now = datetime(2026, 11, 29, tzinfo=UTC)
    assert is_stale(dates, now)
    fresh = PackageDates(now - timedelta(days=30), "3.0", None)
    assert not is_stale(fresh, now)
