"""Офлайн-знімок бази OSV: завантаження й локальний індекс.

* Оновлюється лише окремою явною командою `audit deps update-db` (або кнопкою в інтерфейсі) —
  ніколи «сам» під час скану.
* Джерело — офіційні архіви OSV: `https://osv-vulnerabilities.storage.googleapis.com/<екосистема>/all.zip`
  (лише GET; на сервер не надсилається нічого про ваші проєкти).
* Архів читається в пам'яті запис за записом, без розпакування на диск: шляхи всередині архіву
  нічого не значать, а розмір кожного запису й загальний обсяг обмежено (захист від zip-бомб).
* Індекс — SQLite (`data/osv/osv.sqlite3`): записи зберігаються стиснутими, з індексом за
  (екосистема, назва пакета). Оновлення однієї екосистеми — одна транзакція: якщо його перервати,
  лишиться попередній знімок.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import zipfile
import zlib
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from sec_auditor import USER_AGENT
from sec_auditor.code.inventory import Ecosystem, normalize_name

SNAPSHOT_HOST = "osv-vulnerabilities.storage.googleapis.com"
SNAPSHOT_URL = "https://" + SNAPSHOT_HOST + "/{ecosystem}/all.zip"
MAX_ARCHIVE_BYTES = 2_000_000_000  # 2 ГБ — з великим запасом для npm
MAX_RECORD_BYTES = 10_000_000
MAX_TOTAL_UNCOMPRESSED = 8_000_000_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS vulns (ecosystem TEXT, id TEXT, modified TEXT, data BLOB,
                                  PRIMARY KEY (ecosystem, id));
CREATE TABLE IF NOT EXISTS affected (ecosystem TEXT, name TEXT, id TEXT);
CREATE INDEX IF NOT EXISTS ix_affected ON affected (ecosystem, name);
CREATE TABLE IF NOT EXISTS meta (ecosystem TEXT, key TEXT, value TEXT, PRIMARY KEY (ecosystem, key));
"""


class SnapshotError(Exception):
    """Помилка завантаження чи розбору знімка (повідомлення — людською мовою)."""


def parse_ecosystem(text: str) -> Ecosystem:
    lowered = text.strip().lower()
    for eco in Ecosystem:
        if lowered in (eco.value.lower(), eco.purl_type, eco.name.lower()):
            return eco
    names = ", ".join(e.value for e in Ecosystem)
    raise SnapshotError(f"Невідома екосистема «{text}». Доступні: {names}")


def build_index(
    db_path: Path,
    ecosystem: Ecosystem,
    archive: Path,
    *,
    source: str,
    progress: Callable[[int], None] | None = None,
) -> int:
    """Будує (замінює) індекс однієї екосистеми з архіву all.zip. Повертає кількість записів."""
    sha = hashlib.sha256()
    with archive.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            sha.update(chunk)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        zf = zipfile.ZipFile(archive)
    except zipfile.BadZipFile:
        raise SnapshotError(f"{archive.name}: це не zip-архів OSV") from None
    count = 0
    total = 0
    with zf, sqlite3.connect(db_path) as conn:
        conn.executescript(SCHEMA)
        conn.execute("DELETE FROM vulns WHERE ecosystem = ?", (ecosystem.value,))
        conn.execute("DELETE FROM affected WHERE ecosystem = ?", (ecosystem.value,))
        conn.execute("DELETE FROM meta WHERE ecosystem = ?", (ecosystem.value,))
        for info in zf.infolist():
            if info.is_dir() or not info.filename.endswith(".json"):
                continue
            if info.file_size > MAX_RECORD_BYTES:
                continue
            total += info.file_size
            if total > MAX_TOTAL_UNCOMPRESSED:
                raise SnapshotError(
                    "архів завеликий після розпакування — схоже на пошкоджений файл"
                )
            try:
                record = json.loads(zf.read(info))
            except (ValueError, zipfile.BadZipFile, zlib.error):
                continue
            if not isinstance(record, dict) or not isinstance(record.get("id"), str):
                continue
            names = _affected_names(record, ecosystem)
            if not names:
                continue
            vid = record["id"]
            blob = zlib.compress(json.dumps(record, separators=(",", ":")).encode("utf-8"))
            conn.execute(
                "INSERT OR REPLACE INTO vulns VALUES (?, ?, ?, ?)",
                (ecosystem.value, vid, str(record.get("modified", "")), blob),
            )
            conn.executemany(
                "INSERT INTO affected VALUES (?, ?, ?)",
                [(ecosystem.value, name, vid) for name in names],
            )
            count += 1
            if progress is not None and count % 2000 == 0:
                progress(count)
        meta = {
            "downloaded_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "records": str(count),
            "sha256": sha.hexdigest(),
            "source": source,
        }
        conn.executemany(
            "INSERT INTO meta VALUES (?, ?, ?)",
            [(ecosystem.value, key, value) for key, value in meta.items()],
        )
    return count


def _affected_names(record: dict[str, Any], ecosystem: Ecosystem) -> set[str]:
    names: set[str] = set()
    for affected in record.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package") or {}
        eco = str(package.get("ecosystem", "")).split(":", 1)[0]
        name = package.get("name")
        if eco == ecosystem.value and isinstance(name, str) and name:
            names.add(normalize_name(ecosystem, name))
    return names


async def download(
    ecosystem: Ecosystem,
    dest_dir: Path,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    progress: Callable[[int, int | None], None] | None = None,
) -> Path:
    """Завантажує all.zip у тимчасовий файл у `dest_dir` (GET, без жодних даних про вас)."""
    url = SNAPSHOT_URL.format(ecosystem=ecosystem.value)
    dest_dir.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(  # noqa: SIM115 — файл живе довше за цей блок
        dir=dest_dir, prefix=f"{ecosystem.purl_type}-", suffix=".zip", delete=False
    )
    path = Path(handle.name)
    received = 0
    try:
        async with (
            httpx.AsyncClient(
                transport=transport,
                timeout=httpx.Timeout(30.0, read=120.0),
                headers={"User-Agent": USER_AGENT},
                follow_redirects=False,
            ) as client,
            client.stream("GET", url) as response,
        ):
            if response.status_code != 200:
                raise SnapshotError(f"{url}: сервер відповів {response.status_code}")
            size = response.headers.get("content-length")
            expected = int(size) if size and size.isdigit() else None
            if expected and expected > MAX_ARCHIVE_BYTES:
                raise SnapshotError(f"{url}: архів більший за {MAX_ARCHIVE_BYTES // 10**9} ГБ")
            async for chunk in response.aiter_bytes():
                received += len(chunk)
                if received > MAX_ARCHIVE_BYTES:
                    raise SnapshotError(f"{url}: архів більший за допустимий розмір")
                handle.write(chunk)
                if progress is not None:
                    progress(received, expected)
    except httpx.HTTPError as exc:
        handle.close()
        path.unlink(missing_ok=True)
        raise SnapshotError(f"Не вдалося завантажити {url}: {type(exc).__name__}") from None
    except BaseException:
        handle.close()
        path.unlink(missing_ok=True)
        raise
    handle.close()
    return path


async def remote_size(
    ecosystem: Ecosystem, *, transport: httpx.AsyncBaseTransport | None = None
) -> int | None:
    """Розмір архіву (HEAD-запит) — щоб людина знала, скільки завантажиться, ще до згоди."""
    url = SNAPSHOT_URL.format(ecosystem=ecosystem.value)
    try:
        async with httpx.AsyncClient(
            transport=transport, timeout=20.0, headers={"User-Agent": USER_AGENT}
        ) as client:
            response = await client.head(url)
    except httpx.HTTPError:
        return None
    size = response.headers.get("content-length")
    return int(size) if response.status_code == 200 and size and size.isdigit() else None


def remove(db_path: Path, ecosystem: Ecosystem) -> None:
    if not db_path.is_file():
        return
    with sqlite3.connect(db_path) as conn:
        for table in ("vulns", "affected", "meta"):
            conn.execute(f"DELETE FROM {table} WHERE ecosystem = ?", (ecosystem.value,))  # noqa: S608 — назва таблиці з фіксованого списку; sec-auditor: ignore[SAST-PY-SQL] table — лише з фіксованого списку таблиць, значення йдуть параметрами
