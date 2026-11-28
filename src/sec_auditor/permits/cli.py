"""`audit permit ...` — майстер «Додати дозвіл» у терміналі.

audit permit letter example.com --name "Марко" --contact me@example.org   → лист-запит
audit permit add example.com --evidence reply.eml --grantor-name "Іван Петренко" ...
audit permit list | show ID | revoke ID
"""

from __future__ import annotations

import sys
from datetime import date, timedelta
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from sec_auditor.models import Intensity
from sec_auditor.paths import PERMITS_DIR
from sec_auditor.permits.evidence import EvidenceRejected
from sec_auditor.permits.letter import LetterRequest, render_letter
from sec_auditor.permits.model import (
    DEFAULT_DAYS,
    Authorization,
    EvidenceAssessment,
    Grantor,
    PermitDraft,
    PermitStatus,
)
from sec_auditor.permits.store import PermitNotFound, PermitStore

EXIT_USAGE = 2

permit_app = typer.Typer(
    help="Письмові дозволи власників на безпечні активні перевірки.", no_args_is_help=True
)
console = Console()

PermitsDir = Annotated[Path, typer.Option("--permits", help="Папка дозволів")]


def _validation_message(exc: ValidationError) -> str:
    return "; ".join(str(e.get("msg", "")).removeprefix("Value error, ") for e in exc.errors())


@permit_app.command("letter")
def letter(
    targets: Annotated[list[str], typer.Argument(help="Адреси, на які просите дозвіл")],
    name: Annotated[str, typer.Option("--name", help="Ваше ім'я (хто просить)")],
    contact: Annotated[str, typer.Option("--contact", help="Ваша пошта або телефон")],
    organization: Annotated[str, typer.Option("--org", help="Організація власника")] = "",
    days: Annotated[int, typer.Option(help="Скільки днів діятиме дозвіл")] = DEFAULT_DAYS,
    intensity: Annotated[
        Intensity, typer.Option("--intensity", "-i", help="deep | max")
    ] = Intensity.DEEP,
    emergency: Annotated[str, typer.Option(help="Контакт для екстреної зупинки")] = "",
    out: Annotated[Path | None, typer.Option("--out", "-o", help="Зберегти лист у файл")] = None,
) -> None:
    """Крок 1: скласти лист-запит українською й англійською."""
    try:
        req = LetterRequest(
            requester_name=name,
            requester_contact=contact,
            organization=organization,
            targets=targets,
            valid_to=date.today() + timedelta(days=days),
            max_intensity=intensity,
            emergency_contact=emergency,
        )
    except ValidationError as exc:
        console.print(f"[red]{_validation_message(exc)}[/]")
        raise typer.Exit(EXIT_USAGE) from None
    subject, body = render_letter(req)
    if out is not None:
        out.write_text(f"Subject: {subject}\n\n{body}", encoding="utf-8")
        console.print(f"Лист збережено: {out}")
    else:
        sys.stdout.write(f"Тема: {subject}\n\n{body}\n")
    console.print(
        f"[grey62]Код запиту {req.request_code}. Коли власник відповість, додайте відповідь: "
        f"audit permit add {' '.join(req.targets)} --evidence відповідь.eml ...[/]"
    )


@permit_app.command("add")
def add(
    targets: Annotated[list[str], typer.Argument(help="Адреси з дозволу")],
    grantor_name: Annotated[str, typer.Option("--grantor-name", help="Хто дозволив: ім'я")],
    emergency: Annotated[str, typer.Option(help="Контакт для екстреної зупинки")],
    by: Annotated[str, typer.Option("--by", help="Хто проводить перевірку (ви)")],
    evidence: Annotated[
        Path | None, typer.Option(help="Файл доказу: .eml, .txt, .pdf, .png, .jpg")
    ] = None,
    text: Annotated[
        str | None, typer.Option(help="Текст відповіді власника («-» — прочитати зі stdin)")
    ] = None,
    grantor_role: Annotated[str, typer.Option("--grantor-role", help="Посада")] = "",
    grantor_email: Annotated[str, typer.Option("--grantor-email", help="Пошта")] = "",
    organization: Annotated[str, typer.Option("--org", help="Організація")] = "",
    valid_from: Annotated[str | None, typer.Option("--from", help="Діє з (РРРР-ММ-ДД)")] = None,
    valid_to: Annotated[str | None, typer.Option("--to", help="Діє по (РРРР-ММ-ДД)")] = None,
    intensity: Annotated[
        Intensity, typer.Option("--intensity", "-i", help="Максимальна інтенсивність: deep | max")
    ] = Intensity.DEEP,
    exclude: Annotated[
        list[str] | None, typer.Option("--exclude", help="Виключення: /admin або shop.example.com")
    ] = None,
    attest: Annotated[
        bool,
        typer.Option(
            "--attest", help="Підтверджую, що отримав цей дозвіл від власника (без питання)"
        ),
    ] = False,
    permits: PermitsDir = PERMITS_DIR,
) -> None:
    """Кроки 2–3: додати відповідь власника як доказ і записати межі дозволу."""
    if (evidence is None) == (text is None):
        console.print("[red]Вкажіть рівно одне: --evidence ФАЙЛ або --text ТЕКСТ.[/]")
        raise typer.Exit(EXIT_USAGE)
    if evidence is not None:
        try:
            data, name = evidence.read_bytes(), evidence.name
        except OSError as exc:
            console.print(f"[red]Не вдалося прочитати {evidence}: {exc.strerror}[/]")
            raise typer.Exit(EXIT_USAGE) from None
    else:
        raw = sys.stdin.read() if text == "-" else (text or "")
        data, name = raw.encode("utf-8"), "reply.txt"

    store = PermitStore(permits)
    try:
        start = date.fromisoformat(valid_from) if valid_from else date.today()
        end = date.fromisoformat(valid_to) if valid_to else None
        draft_fields = {
            "requested_by": by,
            "grantor": Grantor(name=grantor_name, role=grantor_role, email=grantor_email),
            "organization": organization,
            "targets": targets,
            "valid_from": start,
            "valid_to": end,
            "max_intensity": intensity,
            "exclusions": exclude or [],
            "emergency_contact": emergency,
        }
        hosts = PermitDraft.model_validate({**draft_fields, "user_attested": True}).targets
        _, assessment = store.preview(data, name, hosts)
    except ValidationError as exc:
        console.print(f"[red]{_validation_message(exc)}[/]")
        raise typer.Exit(EXIT_USAGE) from None
    except (EvidenceRejected, ValueError) as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(EXIT_USAGE) from None

    print_assessment(assessment)
    if not attest:
        if not sys.stdin.isatty():
            console.print(
                "[red]Додайте --attest, щоб підтвердити, що дозвіл справді від власника.[/]"
            )
            raise typer.Exit(EXIT_USAGE)
        attest = typer.confirm(
            "Підтверджуєте, що отримали цей дозвіл від власника і маєте право ним користуватися?"
        )
        if not attest:
            console.print("Дозвіл не додано.")
            raise typer.Exit(EXIT_USAGE)
    auth = store.add(
        PermitDraft.model_validate({**draft_fields, "user_attested": True}), data, name
    )
    console.print(f"[green]Дозвіл {auth.id} додано[/] — діє {auth.valid_from} … {auth.valid_to}.")
    console.print(f"SHA-256 доказу: {auth.evidence.sha256}")


@permit_app.command("list")
def list_permits(permits: PermitsDir = PERMITS_DIR) -> None:
    """Усі дозволи та їхній стан."""
    store = PermitStore(permits)
    entries = store.entries()
    if not entries:
        console.print("Дозволів ще немає. Почніть з `audit permit letter`.")
        return
    table = Table(header_style="bold")
    # ID ніколи не обрізаємо: його копіюють у `audit permit show/revoke`.
    table.add_column("ID", no_wrap=True, min_width=len("p-00000000-000000"))
    for column in ("Цілі", "Хто дозволив", "Період", "Інтенсивність", "Доказ", "Стан"):
        table.add_column(column, overflow="fold")
    today = date.today()
    for auth, evidence_ok in entries:
        status = auth.status(today, evidence_ok=evidence_ok)
        table.add_row(
            auth.id,
            ", ".join(auth.targets),
            escape(auth.grantor.display()),
            f"{auth.valid_from} … {auth.valid_to}",
            auth.max_intensity.label,
            auth.evidence.assessment.strength_label,
            _status_markup(status),
        )
    console.print(table)


@permit_app.command("show")
def show(permit_id: str, permits: PermitsDir = PERMITS_DIR) -> None:
    """Подробиці дозволу: межі, доказ, підказки."""
    store = PermitStore(permits)
    auth = _get(store, permit_id)
    status = store.status(auth)
    console.print(f"[bold]{auth.id}[/] — {_status_markup(status)}")
    for label, value in _details(auth):
        console.print(f"  {label}: {escape(value)}")
    console.print(f"  Копія доказу: {escape(str(store.evidence_path(auth)))}")
    print_assessment(auth.evidence.assessment)


@permit_app.command("revoke")
def revoke(
    permit_id: str,
    reason: Annotated[str, typer.Option(help="Причина (необов'язково)")] = "",
    permits: PermitsDir = PERMITS_DIR,
) -> None:
    """Відкликати дозвіл. Діє миттєво, зокрема на вже запущений скан."""
    store = PermitStore(permits)
    _get(store, permit_id)
    auth = store.revoke(permit_id, reason)
    console.print(f"Дозвіл {auth.id} відкликано. Активні запити за ним більше не підуть.")


# --- допоміжне --------------------------------------------------------------------


def _get(store: PermitStore, permit_id: str) -> Authorization:
    try:
        return store.get(permit_id)
    except PermitNotFound:
        console.print(f"[red]Дозволу {permit_id} немає.[/]")
        raise typer.Exit(EXIT_USAGE) from None


def _status_markup(status: PermitStatus) -> str:
    color = (
        "green"
        if status is PermitStatus.ACTIVE
        else "red"
        if status in (PermitStatus.REVOKED, PermitStatus.TAMPERED)
        else "yellow"
    )
    return f"[{color}]{status.label}[/]"


def _details(auth: Authorization) -> list[tuple[str, str]]:
    excluded = auth.excluded_hosts + auth.excluded_paths
    rows = [
        ("Цілі", ", ".join(auth.targets)),
        (
            "Хто дозволив",
            auth.grantor.display() + (f", {auth.organization}" if auth.organization else ""),
        ),
        ("Хто перевіряє", auth.requested_by),
        ("Період", f"{auth.valid_from} … {auth.valid_to} (включно)"),
        ("Інтенсивність до", auth.max_intensity.label),
        ("Виключення", ", ".join(excluded) or "немає"),
        ("Екстрена зупинка", auth.emergency_contact),
        ("SHA-256 доказу", auth.evidence.sha256),
        ("SHA-256 запису", auth.record_sha256),
    ]
    if auth.revoked_at is not None:
        rows.append(
            (
                "Відкликано",
                f"{auth.revoked_at:%Y-%m-%d %H:%M} UTC {auth.revoke_reason or ''}".strip(),
            )
        )
    return rows


def print_assessment(assessment: EvidenceAssessment) -> None:
    color = "green" if assessment.strength == "strong" else "yellow"
    console.print(
        f"Оцінка доказу: [{color}]{assessment.strength_label}[/] (це підказка, а не гарантія)"
    )
    # Підказки містять дані з доказу (адреси, домени) — екрануємо, щоб «[...]» не став розміткою.
    for hint in assessment.hints:
        console.print(f"  [green]+[/] {escape(hint)}")
    for warning in assessment.warnings:
        console.print(f"  [yellow]![/] {escape(warning)}")
