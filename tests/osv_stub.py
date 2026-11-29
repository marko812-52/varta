"""Заглушка OSV.dev і deps.dev для офлайн-тестів етапу 5.

* `RECORDS` — синтетичні записи у форматі OSV (схема https://ossf.github.io/osv-schema/).
  Ідентифікатори «LAB-…» вигадані: справжніх CVE тут немає, щоб тест не залежав від того,
  як OSV колись перепише опис.
* `make_archive` — zip як `all.zip` з бакета OSV: з нього будується офлайн-знімок.
* `ExternalStub` — `httpx.MockTransport`, що відповідає як api.osv.dev і api.deps.dev і
  записує КОЖЕН запит (щоб перевірити, що назовні йдуть лише назви й версії пакетів).
"""

from __future__ import annotations

import json
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import httpx

from sec_auditor.code.inventory import Dependency, Ecosystem
from sec_auditor.code.osv import affects

CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"  # 10.0
HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"  # 7.5
MEDIUM = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"  # 5.4


def _record(
    vid: str,
    ecosystem: str,
    name: str,
    *,
    fixed: str | None = None,
    introduced: str = "0",
    versions: list[str] | None = None,
    cvss: str | None = None,
    db_severity: str | None = None,
    summary: str = "",
    range_type: str = "ECOSYSTEM",
    withdrawn: str | None = None,
) -> dict[str, Any]:
    events: list[dict[str, str]] = [{"introduced": introduced}]
    if fixed:
        events.append({"fixed": fixed})
    affected: dict[str, Any] = {"package": {"ecosystem": ecosystem, "name": name}}
    if versions:
        affected["versions"] = versions  # явний перелік замість діапазону
    else:
        affected["ranges"] = [{"type": range_type, "events": events}]
    if db_severity:
        affected["database_specific"] = {"severity": db_severity}
    record: dict[str, Any] = {
        "id": vid,
        "modified": "2026-01-01T00:00:00Z",
        "published": "2021-01-01T00:00:00Z",
        "aliases": [f"{vid}-ALIAS"],  # явно вигаданий, щоб не збігся зі справжнім CVE
        "summary": summary or f"Синтетичний запис {vid} для тестів",
        "affected": [affected],
    }
    if cvss:
        record["severity"] = [{"type": "CVSS_V3", "score": cvss}]
    if withdrawn:
        record["withdrawn"] = withdrawn
    return record


RECORDS: list[dict[str, Any]] = [
    # Django 3.2.0: два записи, виправлення в різних версіях → рекомендувати більшу (3.2.14).
    _record("LAB-2021-0001", "PyPI", "Django", fixed="3.2.1", cvss=HIGH),
    _record("LAB-2022-0002", "PyPI", "django", fixed="3.2.14", introduced="3.2", cvss=CRITICAL),
    # requests: явний перелік версій замість діапазону.
    _record(
        "LAB-2018-0003", "PyPI", "requests", versions=["2.19.0", "2.19.1"], db_severity="MODERATE"
    ),
    # PyYAML: виправлення немає взагалі.
    _record("LAB-2020-0004", "PyPI", "PyYAML", cvss=CRITICAL),
    # Відкликаний запис — не показувати.
    _record(
        "LAB-2019-0005",
        "PyPI",
        "urllib3",
        fixed="1.24.2",
        cvss=HIGH,
        withdrawn="2020-01-01T00:00:00Z",
    ),
    _record("LAB-2019-0006", "npm", "lodash", fixed="4.17.21", cvss=HIGH),
    _record(
        "LAB-2020-0007",
        "npm",
        "minimist",
        fixed="1.2.6",
        introduced="1.0.0",
        range_type="SEMVER",
        cvss=MEDIUM,
    ),
    _record(
        "LAB-2021-0008",
        "Go",
        "golang.org/x/text",
        fixed="0.3.8",
        range_type="SEMVER",
        db_severity="HIGH",
    ),
    _record(
        "LAB-2021-0009",
        "Maven",
        "org.apache.logging.log4j:log4j-core",
        fixed="2.15.0",
        introduced="2.0-beta9",
        cvss=CRITICAL,
    ),
    # Шкідливий пакет (як записи MAL-… в OSV).
    _record("MAL-2024-0010", "npm", "evil-lab-pkg", summary="Шкідливий код у пакеті"),
]


def make_archive(path: Path, ecosystem: str, records: list[dict[str, Any]] | None = None) -> Path:
    """Zip-архів записів однієї екосистеми — як `<ecosystem>/all.zip` з бакета OSV."""
    records = RECORDS if records is None else records
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for record in records:
            if any(a["package"]["ecosystem"] == ecosystem for a in record["affected"]):
                zf.writestr(f"{record['id']}.json", json.dumps(record))
        zf.writestr("README.txt", "не JSON — має бути пропущено")
    return path


def build_snapshot(db_path: Path, tmp: Path, ecosystems: list[str] | None = None) -> Path:
    """Офлайн-знімок (sqlite) з синтетичних записів — тим самим кодом, що й `update-db`."""
    from sec_auditor.code.osv_db import build_index, parse_ecosystem

    for eco in ecosystems or ["PyPI", "npm", "Go", "Maven"]:
        archive = make_archive(tmp / f"{eco}-all.zip", eco)
        build_index(db_path, parse_ecosystem(eco), archive, source="test")
    return db_path


# --- deps.dev -------------------------------------------------------------------------------------

PACKAGE_DATES: dict[tuple[str, str], list[tuple[str, str]]] = {
    # (система, назва) → [(версія, дата випуску)]
    ("pypi", "django"): [("3.2.0", "2021-04-06T00:00:00Z"), ("5.2.0", "2026-04-01T00:00:00Z")],
    ("pypi", "requests"): [("2.19.0", "2018-06-12T00:00:00Z"), ("2.33.0", "2026-03-01T00:00:00Z")],
    # Давно покинутий пакет: останній реліз понад 2 роки тому.
    ("pypi", "pyyaml"): [("5.3", "2020-01-06T00:00:00Z"), ("5.4", "2021-01-20T00:00:00Z")],
}


@dataclass
class ExternalStub:
    """MockTransport для обох зовнішніх сервісів + журнал запитів."""

    records: list[dict[str, Any]] = field(default_factory=lambda: list(RECORDS))
    requests: list[httpx.Request] = field(default_factory=list)
    bodies: list[Any] = field(default_factory=list)
    fail_status: int | None = None

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        body = json.loads(request.content) if request.content else None
        self.bodies.append(body)
        if self.fail_status:
            return httpx.Response(self.fail_status)
        host, path = request.url.host, request.url.path
        if host == "api.osv.dev" and request.method == "POST" and path == "/v1/querybatch":
            assert isinstance(body, dict)
            return httpx.Response(200, json={"results": [self._query(q) for q in body["queries"]]})
        if host == "api.osv.dev" and request.method == "GET" and path.startswith("/v1/vulns/"):
            vid = unquote(path.rsplit("/", 1)[-1])
            for record in self.records:
                if record["id"] == vid:
                    return httpx.Response(200, json=record)
            return httpx.Response(404, json={})
        if host == "api.deps.dev" and request.method == "GET":
            # /v3/systems/<system>/packages/<name>
            parts = path.split("/")
            system, name = parts[3], unquote(parts[5]).lower()
            versions = PACKAGE_DATES.get((system, name))
            if versions is None:
                return httpx.Response(404, json={})
            return httpx.Response(
                200,
                json={
                    "packageKey": {"system": system.upper(), "name": name},
                    "versions": [
                        {
                            "versionKey": {"version": v},
                            "publishedAt": d,
                            "isDefault": i == len(versions) - 1,
                        }
                        for i, (v, d) in enumerate(versions)
                    ],
                },
            )
        return httpx.Response(404, json={})

    def _query(self, query: dict[str, Any]) -> dict[str, Any]:
        package = query["package"]
        dep = Dependency(
            ecosystem=Ecosystem(package["ecosystem"]),
            name=package["name"],
            version=query["version"],
            manifest="stub",
        )
        vulns = [
            {"id": r["id"], "modified": r["modified"]} for r in self.records if affects(r, dep)
        ]
        return {"vulns": vulns} if vulns else {}
