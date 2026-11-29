"""`audit deps ...` — згода на онлайн-бази пакетів і офлайн-знімок OSV.

audit deps status                         → що дозволено і який знімок є
audit deps consent osv                    → показати, що буде надіслано, і спитати згоду
audit deps consent osv --revoke           → відкликати
audit deps update-db -e PyPI -e npm       → завантажити й проіндексувати знімок (явна команда)
audit deps remove-db -e npm               → прибрати екосистему зі знімка
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from sec_auditor.code import osv_db
from sec_auditor.code.consent import SERVICES, ConsentStore, consent_text
from sec_auditor.code.inventory import Ecosystem
from sec_auditor.code.osv import OfflineOsv
from sec_auditor.paths import DATA_DIR

EXIT_USAGE = 2

deps_app = typer.Typer(
    help="Бази пакетів: згода на OSV.dev / deps.dev і офлайн-знімок OSV.", no_args_is_help=True
)
console = Console()

DataDir = Annotated[
    Path, typer.Option("--data", help="Папка даних (згоди, знімок OSV, сіль відбитків)")
]


def _db_path(data: Path) -> Path:
    return data / "osv" / "osv.sqlite3"


def _human_size(size: int | None) -> str:
    if size is None:
        return "розмір невідомий"
    return f"{size / 1_000_000:.0f} МБ" if size >= 1_000_000 else f"{size / 1000:.0f} КБ"


def ask_consent(store: ConsentStore, service_id: str, *, assume_yes: bool = False) -> bool:
    """Показує текст згоди і питає «так/ні». Повертає True, якщо згоду дано (і записано)."""
    console.print(escape(consent_text(service_id)))
    if assume_yes:
        store.grant(service_id, via="cli")
        return True
    if not sys.stdin.isatty():
        console.print(
            "[yellow]Згоду не записано: потрібне підтвердження. Якщо згодні — повторіть із --yes.[/]"
        )
        return False
    if typer.confirm(f"Дозволити запити до {SERVICES[service_id].name}?", default=False):
        store.grant(service_id, via="cli")
        console.print(
            "[green]Згоду записано.[/] Відкликати: audit deps consent " + service_id + " --revoke"
        )
        return True
    console.print("Добре, без онлайн-запитів.")
    return False


@deps_app.command("status")
def status(data: DataDir = DATA_DIR) -> None:
    """Стан згод і офлайн-знімка."""
    table = Table(title="Онлайн-сервіси", header_style="bold")
    table.add_column("Сервіс")
    table.add_column("Хост")
    table.add_column("Згода")
    for sid, entry in ConsentStore(data).status().items():
        state = (
            f"[green]так[/] ({entry['granted_at']})"
            if entry["granted"]
            else ("[yellow]текст змінився — потрібна нова згода[/]" if entry["outdated"] else "ні")
        )
        table.add_row(f"{entry['name']} ({sid})", entry["host"], state)
    console.print(table)
    snapshots = OfflineOsv.snapshots(_db_path(data))
    if not snapshots:
        console.print("Офлайн-знімка OSV немає. Завантажити: audit deps update-db -e PyPI -e npm")
        return
    snap = Table(title="Офлайн-знімок OSV", header_style="bold")
    snap.add_column("Екосистема")
    snap.add_column("Завантажено")
    snap.add_column("Записів")
    snap.add_column("SHA-256 архіву")
    for eco, meta in sorted(snapshots.items()):
        snap.add_row(
            eco,
            meta.get("downloaded_at", "?"),
            meta.get("records", "?"),
            meta.get("sha256", "?")[:16] + "…",
        )
    console.print(snap)


@deps_app.command("consent")
def consent(
    service: Annotated[str, typer.Argument(help="osv | depsdev")],
    revoke: Annotated[bool, typer.Option("--revoke", help="Відкликати згоду")] = False,
    yes: Annotated[
        bool, typer.Option("--yes", help="Погоджуюсь (текст однаково буде показано)")
    ] = False,
    data: DataDir = DATA_DIR,
) -> None:
    """Дати або відкликати згоду на запити до OSV.dev (osv) чи deps.dev (depsdev)."""
    if service not in SERVICES:
        console.print(
            f"[red]Невідомий сервіс «{escape(service)}». Доступні: {', '.join(SERVICES)}[/]"
        )
        raise typer.Exit(EXIT_USAGE)
    store = ConsentStore(data)
    if revoke:
        store.revoke(service)
        console.print(
            f"Згоду на {SERVICES[service].name} відкликано — запитів туди більше не буде."
        )
        return
    if not ask_consent(store, service, assume_yes=yes):
        raise typer.Exit(EXIT_USAGE if not sys.stdin.isatty() and not yes else 0)


def _ecosystems(values: list[str] | None) -> list[Ecosystem]:
    if not values:
        names = ", ".join(e.value for e in Ecosystem)
        console.print(f"[red]Вкажіть екосистеми: -e PyPI -e npm … Доступні: {names}[/]")
        raise typer.Exit(EXIT_USAGE)
    try:
        return list(dict.fromkeys(osv_db.parse_ecosystem(v) for v in values))
    except osv_db.SnapshotError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(EXIT_USAGE) from None


@deps_app.command("update-db")
def update_db(
    ecosystem: Annotated[
        list[str] | None,
        typer.Option(
            "--ecosystem", "-e", help="PyPI, npm, Go, crates.io, Maven, RubyGems, Packagist"
        ),
    ] = None,
    yes: Annotated[bool, typer.Option("--yes", help="Не питати підтвердження")] = False,
    data: DataDir = DATA_DIR,
) -> None:
    """Завантажити свіжий знімок бази OSV для офлайн-режиму (лише GET публічних архівів)."""
    ecosystems = _ecosystems(ecosystem)
    sizes = {eco: asyncio.run(osv_db.remote_size(eco)) for eco in ecosystems}
    console.print("Завантажу публічні архіви бази OSV (про ваші проєкти нічого не надсилається):")
    for eco in ecosystems:
        url = osv_db.SNAPSHOT_URL.format(ecosystem=eco.value)
        console.print(f"  • {eco.value} — {_human_size(sizes[eco])}, {url}")
    if not yes:
        if not sys.stdin.isatty():
            console.print("[yellow]Потрібне підтвердження: повторіть із --yes.[/]")
            raise typer.Exit(EXIT_USAGE)
        if not typer.confirm("Завантажити?", default=False):
            raise typer.Exit(0)
    db_path = _db_path(data)
    for eco in ecosystems:
        with console.status(f"{eco.value}: завантажую…") as spinner:

            def on_bytes(received: int, total: int | None, eco: Ecosystem = eco) -> None:
                spinner.update(f"{eco.value}: {_human_size(received)} з {_human_size(total)}")

            try:
                archive = asyncio.run(osv_db.download(eco, data / "osv", progress=on_bytes))
            except osv_db.SnapshotError as exc:
                console.print(f"[red]{eco.value}: {exc}[/]")
                continue

            def on_records(count: int, eco: Ecosystem = eco) -> None:
                spinner.update(f"{eco.value}: записів {count}…")

            try:
                spinner.update(f"{eco.value}: будую індекс…")
                count = osv_db.build_index(
                    db_path,
                    eco,
                    archive,
                    source=osv_db.SNAPSHOT_URL.format(ecosystem=eco.value),
                    progress=on_records,
                )
            except osv_db.SnapshotError as exc:
                console.print(f"[red]{eco.value}: {exc}[/]")
                continue
            finally:
                archive.unlink(missing_ok=True)  # архів більше не потрібен: усе в індексі
        console.print(f"[green]{eco.value}: готово, записів {count}[/]")


@deps_app.command("remove-db")
def remove_db(
    ecosystem: Annotated[list[str] | None, typer.Option("--ecosystem", "-e")] = None,
    data: DataDir = DATA_DIR,
) -> None:
    """Прибрати екосистеми з офлайн-знімка."""
    for eco in _ecosystems(ecosystem):
        osv_db.remove(_db_path(data), eco)
        console.print(f"{eco.value}: прибрано зі знімка")
