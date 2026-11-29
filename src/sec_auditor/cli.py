"""Командний рядок.

    uv run audit                      → локальний веб-інтерфейс (головний спосіб роботи)
    uv run audit scan example.com     → скан з терміналу (для скриптів і CI)
    uv run audit chat                 → розмовний режим у терміналі
    uv run audit scan example.com --dry-run   → показати всі заплановані запити без відправки
    uv run audit code D:/work/shop            → залежності, секрети, SAST та IaC у папці проєкту (лише читання)
    uv run audit deps status                  → згоди на OSV.dev/deps.dev і офлайн-знімок бази

Коди виходу стабільні (для CI): 0 — гаразд; 1 — є знахідки ≥ --fail-on; 2 — помилка запиту;
3 — скан зупинено або неповний; 130 — перервано Ctrl+C.
"""

from __future__ import annotations

import ipaddress
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table

from sec_auditor import __version__
from sec_auditor.code.cli import deps_app
from sec_auditor.config import MAX_RATE_PER_HOST, Settings
from sec_auditor.engine.planner import PlanError, Planner, ScanPlan, ScanRequest
from sec_auditor.models import Category, CheckStatus, Intensity, ScanReport, Severity
from sec_auditor.paths import DATA_DIR, PERMITS_DIR, REPORTS_DIR
from sec_auditor.permits.cli import permit_app
from sec_auditor.targets import TargetKind, looks_like_path
from sec_auditor.termui import markdownish, run_with_progress

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3
EXIT_INTERRUPTED = 130

DnsOption = Annotated[
    str | None,
    typer.Option(
        "--dns",
        help="Свої DNS-резолвери через кому: IP або IP:порт (стенд lab/: 127.0.0.1:15353)",
    ),
]
ConfirmDnsOption = Annotated[
    str | None,
    typer.Option(
        "--confirm-dns",
        help="Резолвери для другого спостереження (типово 1.1.1.1,9.9.9.9; з --dns — вимкнено)",
    ),
]
LabSmtpOption = Annotated[
    int | None,
    typer.Option(
        "--lab-smtp-port",
        help="Порт SMTP лише для адрес цього комп'ютера (lab/: 2525); до серверів в інтернеті — 25",
    ),
]

app = typer.Typer(
    name="audit",
    help="sec-auditor — відкритий аудитор безпеки: сайти, код, домен, пошта і комп'ютери. Знаходить і пояснює вразливості, не атакує.",
    invoke_without_command=True,
    add_completion=False,
    rich_markup_mode="rich",
)
console = Console()
app.add_typer(permit_app, name="permit")
app.add_typer(deps_app, name="deps")


@app.callback()
def _root(
    ctx: typer.Context,
    version: Annotated[bool, typer.Option("--version", help="Показати версію")] = False,
) -> None:
    if version:
        console.print(f"sec-auditor {__version__}")
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        ui()  # без аргументів — відкриваємо веб-інтерфейс


@app.command()
def ui(
    port: Annotated[int, typer.Option(help="Порт (0 — вибрати вільний)")] = 0,
    no_browser: Annotated[bool, typer.Option("--no-browser", help="Не відкривати браузер")] = False,
    reports: Annotated[Path, typer.Option(help="Папка звітів")] = REPORTS_DIR,
    permits: Annotated[Path, typer.Option("--permits", help="Папка дозволів")] = PERMITS_DIR,
    container: Annotated[
        bool,
        typer.Option(
            "--container",
            help="Лише для Docker-образу: слухати всередині контейнера (назовні — 127.0.0.1)",
        ),
    ] = False,
    dns: DnsOption = None,
    confirm_dns: ConfirmDnsOption = None,
    lab_smtp_port: LabSmtpOption = None,
) -> None:
    """Локальний веб-інтерфейс на 127.0.0.1 (лише цей комп'ютер)."""
    from sec_auditor.ui.server import in_container, serve

    if container and not in_container():
        # Поза контейнером 0.0.0.0 відкрив би інтерфейс усій мережі — цього не робимо ніколи.
        console.print(
            "[red]--container працює лише всередині Docker/Podman.[/] "
            "На звичайному комп'ютері інтерфейс слухає тільки 127.0.0.1."
        )
        raise typer.Exit(2)
    serve(
        Settings(
            reports_dir=reports,
            permits_dir=permits,
            **_network_settings(dns, confirm_dns, lab_smtp_port),
        ),
        port=port,
        open_browser=not no_browser,
        container=container,
    )


@app.command()
def scan(
    targets: Annotated[
        list[str], typer.Argument(help="Домени або адреси: example.com https://shop.example.com")
    ],
    intensity: Annotated[
        Intensity, typer.Option("--intensity", "-i", help="quick | standard | deep | max")
    ] = Intensity.STANDARD,
    only: Annotated[str | None, typer.Option(help="Лише групи через кому: web,tls,mail")] = None,
    mail_only: Annotated[
        bool, typer.Option("--mail", help="Лише пошта і DNS (до сайту не звертаюсь)")
    ] = False,
    passive: Annotated[bool, typer.Option(help="Лише пасивні перевірки")] = False,
    out: Annotated[Path, typer.Option("--out", "-o", help="Папка звітів")] = REPORTS_DIR,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Показати заплановані запити, нічого не надсилаючи")
    ] = False,
    fail_on: Annotated[
        Severity | None,
        typer.Option("--fail-on", help="Код виходу 1, якщо є знахідки цього рівня або вище"),
    ] = None,
    rate: Annotated[
        float, typer.Option(help=f"Запитів на секунду на хост (не більше {MAX_RATE_PER_HOST:g})")
    ] = MAX_RATE_PER_HOST,
    show_info: Annotated[
        bool, typer.Option("--show-info", help="Показати й примітки (Info)")
    ] = False,
    permits: Annotated[Path, typer.Option("--permits", help="Папка дозволів")] = PERMITS_DIR,
    private_ok: Annotated[
        bool,
        typer.Option(
            "--private-ok",
            help="Підтверджую: адреси приватної мережі серед цілей — мої (запишеться в аудит-лог)",
        ),
    ] = False,
    dns: DnsOption = None,
    confirm_dns: ConfirmDnsOption = None,
    lab_smtp_port: LabSmtpOption = None,
    dkim_selectors: Annotated[
        str | None,
        typer.Option("--dkim-selectors", help="Свої DKIM-селектори через кому (замість типових)"),
    ] = None,
) -> None:
    """Скан сайту/домену з терміналу (або папки проєкту — як `audit code`)."""
    if targets and all(looks_like_path(t) for t in targets):
        # «audit scan D:\work\shop» — це папка, а не сайт: перевіряємо як код.
        _run_code(
            targets, intensity, out=out, fail_on=fail_on, show_info=show_info, dry_run=dry_run
        )
        return
    network = _network_settings(dns, confirm_dns, lab_smtp_port, dkim_selectors)
    try:
        settings = Settings(reports_dir=out, rate=rate, permits_dir=permits, **network)
    except ValueError:
        console.print(
            f"[red]Ліміт швидкості має бути в межах 0–{MAX_RATE_PER_HOST:g} запитів на секунду.[/]"
        )
        raise typer.Exit(EXIT_USAGE) from None
    categories = _parse_categories(only)
    request = ScanRequest(
        targets=targets,
        kind=TargetKind.MAIL_DOMAIN if mail_only else TargetKind.WEB,
        intensity=intensity,
        categories=categories,
        passive_only=passive,
    )
    planner = Planner(settings)
    try:
        plan = planner.build(request)
        if plan.pending_private and (private_ok or _confirm_private(plan.pending_private, dry_run)):
            # «Одне коротке підтвердження» для приватної мережі — і воно потрапить в аудит-лог.
            request = request.model_copy(update={"confirmed_private": plan.pending_private})
            plan = planner.build(request)
    except PlanError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(EXIT_USAGE) from None

    console.print(markdownish(plan.describe()))
    if dry_run:
        _print_dry_run(plan)
        raise typer.Exit(EXIT_OK)

    try:
        report = run_with_progress(settings, plan, console)
    except KeyboardInterrupt:
        console.print("[red]Перервано.[/]")
        raise typer.Exit(EXIT_INTERRUPTED) from None
    from sec_auditor.report.terminal import print_report

    console.print()
    print_report(report, console, show_info=show_info)
    raise typer.Exit(_exit_code(report, fail_on))


@app.command()
def code(
    paths: Annotated[list[Path], typer.Argument(help="Папка проєкту (повний шлях), можна кілька")],
    intensity: Annotated[
        Intensity, typer.Option("--intensity", "-i", help="quick | standard | deep | max")
    ] = Intensity.STANDARD,
    online: Annotated[
        bool,
        typer.Option("--online", help="Вразливості з OSV.dev (якщо згоди ще немає — спитаю)"),
    ] = False,
    offline: Annotated[
        bool, typer.Option("--offline", help="Жодного запиту в мережу: лише локальний знімок OSV")
    ] = False,
    no_vulns: Annotated[
        bool, typer.Option("--no-vulns", help="Не шукати відомі вразливості пакетів")
    ] = False,
    no_history: Annotated[
        bool, typer.Option("--no-history", help="Не переглядати історію git")
    ] = False,
    sbom: Annotated[
        Path | None, typer.Option("--sbom", help="Зберегти SBOM (CycloneDX JSON) ще й у цей файл")
    ] = None,
    out: Annotated[Path, typer.Option("--out", "-o", help="Папка звітів")] = REPORTS_DIR,
    data: Annotated[
        Path, typer.Option("--data", help="Папка даних (згоди, знімок OSV)")
    ] = DATA_DIR,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Показати план, нічого не запускаючи")
    ] = False,
    fail_on: Annotated[
        Severity | None,
        typer.Option("--fail-on", help="Код виходу 1, якщо є знахідки цього рівня або вище"),
    ] = None,
    show_info: Annotated[
        bool, typer.Option("--show-info", help="Показати й примітки (Info)")
    ] = False,
    sast: Annotated[
        bool,
        typer.Option("--sast/--no-sast", help="Аналіз коду: ін'єкції, слабка криптографія тощо"),
    ] = True,
    iac: Annotated[
        bool,
        typer.Option(
            "--iac/--no-iac", help="Dockerfile, compose, Kubernetes, Terraform, Actions, nginx"
        ),
    ] = True,
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline", help="Файл відомих знахідок (типово — .sec-auditor-baseline.json у папці)"
        ),
    ] = None,
    write_baseline: Annotated[
        Path | None,
        typer.Option(
            "--write-baseline",
            help="Записати знайдене SAST/IaC як baseline у цей файл (поза папкою)",
        ),
    ] = None,
) -> None:
    """Залежності, вразливості, секрети, аналіз коду й IaC у папці проєкту — лише читання."""
    if sum([online, offline, no_vulns]) > 1:
        console.print("[red]Оберіть щось одне: --online, --offline або --no-vulns.[/]")
        raise typer.Exit(EXIT_USAGE)
    vulns = "online" if online else "offline" if offline else "off" if no_vulns else "auto"
    _run_code(
        [str(p) for p in paths],
        intensity,
        out=out,
        data=data,
        vulns=vulns,
        history=not no_history,
        sbom=sbom,
        fail_on=fail_on,
        show_info=show_info,
        dry_run=dry_run,
        sast=sast,
        iac=iac,
        baseline=baseline,
        write_baseline=write_baseline,
    )


@app.command()
def chat(
    reports: Annotated[Path, typer.Option(help="Папка звітів")] = REPORTS_DIR,
    permits: Annotated[Path, typer.Option("--permits", help="Папка дозволів")] = PERMITS_DIR,
    dns: DnsOption = None,
    confirm_dns: ConfirmDnsOption = None,
    lab_smtp_port: LabSmtpOption = None,
) -> None:
    """Розмовний режим у терміналі: «перевір мій сайт example.com глибоко»."""
    from sec_auditor.nlp.terminal_chat import run_chat

    network = _network_settings(dns, confirm_dns, lab_smtp_port)
    run_chat(Settings(reports_dir=reports, permits_dir=permits, **network), console)


@app.command()
def stop(
    reports: Annotated[Path, typer.Option(help="Папка звітів")] = REPORTS_DIR,
) -> None:
    """Зупинити всі запущені скани (створює stop-файл)."""
    settings = Settings(reports_dir=reports)
    stamp = f"stop requested at {datetime.now(UTC).isoformat()}\n"
    # Обидва файли: у теці звітів (як і раніше) і спільний у профілі — його бачать усі скани,
    # навіть запущені з іншою текою звітів (-o).
    for path in (settings.stop_file, settings.global_stop_file):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(stamp, encoding="utf-8")
    console.print(
        f"Створено {settings.stop_file} і {settings.global_stop_file} — "
        "усі скани зупиняться на наступному запиті."
    )


@app.command()
def schema() -> None:
    """Вивести JSON Schema звіту."""
    from sec_auditor.report.json_out import schema_text

    sys.stdout.write(schema_text() + "\n")


# --- допоміжне ------------------------------------------------------------------


def _split(value: str | None) -> list[str]:
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def _network_settings(
    dns: str | None,
    confirm_dns: str | None,
    lab_smtp_port: int | None,
    dkim_selectors: str | None = None,
) -> dict[str, Any]:
    """Налаштування DNS/SMTP з прапорців. Нестандартні порти — лише для 127.0.0.1 (lab/)."""
    from sec_auditor.net.dns import parse_server

    kwargs: dict[str, Any] = {}
    ports: dict[str, int] = {}
    servers = _split(dns)
    try:
        if servers:
            kwargs["dns_servers"] = servers
            # Із власним DNS (lab/, корпоративний) не питаємо про ці імена 1.1.1.1 і 9.9.9.9.
            kwargs["confirm_nameservers"] = []
            for server in servers:
                ip, port = parse_server(server)
                if ipaddress.ip_address(ip).is_loopback and port != 53:
                    ports["dns"] = port  # той самий порт — і для прямих запитів до NS стенду
        if confirm_dns is not None:
            kwargs["confirm_nameservers"] = _split(confirm_dns)
            for server in kwargs["confirm_nameservers"]:
                parse_server(server)
    except ValueError as exc:
        console.print(f"[red]Некоректна адреса DNS-сервера: {exc}[/]")
        raise typer.Exit(EXIT_USAGE) from None
    if lab_smtp_port is not None:
        if not 1 <= lab_smtp_port <= 65535:
            console.print("[red]Порт SMTP має бути від 1 до 65535.[/]")
            raise typer.Exit(EXIT_USAGE)
        ports["smtp"] = lab_smtp_port
    if ports:
        kwargs["loopback_ports"] = ports
    if dkim_selectors:
        kwargs["dkim_selectors"] = _split(dkim_selectors)
    return kwargs


def _run_code(
    paths: list[str],
    intensity: Intensity,
    *,
    out: Path,
    data: Path = DATA_DIR,
    vulns: str = "auto",
    history: bool = True,
    sbom: Path | None = None,
    fail_on: Severity | None = None,
    show_info: bool = False,
    dry_run: bool = False,
    sast: bool = True,
    iac: bool = True,
    baseline: Path | None = None,
    write_baseline: Path | None = None,
) -> None:
    from rich.markup import escape

    from sec_auditor.code.cli import ask_consent
    from sec_auditor.code.consent import ConsentStore
    from sec_auditor.code.outputs import is_inside, relocated
    from sec_auditor.targets import parse_code_target

    settings = Settings(reports_dir=out, data_dir=data)
    # Типові теки (`./reports`, `./data`) при запуску з теки проєкту опинилися б усередині неї —
    # переносимо їх у профіль користувача. Явно вказані --out/--data не чіпаємо: якщо вони
    # всередині, планувальник чесно відмовить.
    roots = []
    for raw in paths:
        try:
            roots.append(Path(parse_code_target(raw).path or raw))
        except ValueError:
            continue  # про неіснуючу папку скаже планувальник
    explicit = {
        name
        for name, value, default in (
            ("reports_dir", out, REPORTS_DIR),
            ("data_dir", data, DATA_DIR),
        )
        if value != default
    }
    settings, moved = relocated(settings, roots, explicit=explicit)
    if sbom is not None and any(is_inside(sbom.expanduser().resolve(), r.resolve()) for r in roots):
        console.print(
            "[red]--sbom вказує всередину папки, яку перевіряю: перевірка — лише читання, тож туди нічого не пишу.[/]"
        )
        raise typer.Exit(EXIT_USAGE)
    if write_baseline is not None and any(
        is_inside(write_baseline.expanduser().resolve(), r.resolve()) for r in roots
    ):
        console.print(
            "[red]--write-baseline вказує всередину папки, яку перевіряю: туди нічого не пишу. "
            "Запишіть файл деінде, а в проєкт скопіюйте самі (як .sec-auditor-baseline.json).[/]"
        )
        raise typer.Exit(EXIT_USAGE)
    if baseline is not None and not baseline.is_file():
        console.print(f"[red]Файл baseline не знайдено: {escape(str(baseline))}[/]")
        raise typer.Exit(EXIT_USAGE)
    for note in moved:
        console.print(f"[gold3]Пишу поза папкою проєкту —[/] {escape(note)}")
    request = ScanRequest(
        targets=paths,
        kind=TargetKind.CODE,
        intensity=intensity,
        vulns=vulns,  # перевірено вище: auto|online|offline|off
        git_history=history,
        sast=sast,
        iac=iac,
        baseline=str(baseline.expanduser().resolve()) if baseline is not None else None,
    )
    planner = Planner(settings)
    try:
        plan = planner.build(request)
        if plan.pending_consent and not dry_run:
            # Онлайн попросили явно, але згоди ще немає: показуємо, що саме піде назовні.
            store = ConsentStore(settings.data_dir)
            if all(ask_consent(store, sid) for sid in plan.pending_consent):
                plan = planner.build(request)
    except PlanError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(EXIT_USAGE) from None
    console.print(markdownish(plan.describe()))
    if dry_run:
        raise typer.Exit(EXIT_OK)
    try:
        report = run_with_progress(settings, plan, console)
    except KeyboardInterrupt:
        console.print("[red]Перервано.[/]")
        raise typer.Exit(EXIT_INTERRUPTED) from None
    from sec_auditor.report.terminal import print_report

    console.print()
    print_report(report, console, show_info=show_info)
    if sbom is not None and report.report_dir and "sbom" in report.artifacts:
        source = Path(report.report_dir) / report.artifacts["sbom"]
        sbom.parent.mkdir(parents=True, exist_ok=True)
        sbom.write_bytes(source.read_bytes())
        console.print(f"SBOM (CycloneDX 1.6): {sbom}")
    if write_baseline is not None:
        from sec_auditor.sast import baseline as baseline_mod

        ids = sorted(
            {
                str(f.params["stable_id"])
                for result in report.checks
                if result.check_id in ("code.sast", "code.iac")
                for f in result.findings
                if f.params.get("stable_id")
            }
        )
        write_baseline.parent.mkdir(parents=True, exist_ok=True)
        write_baseline.write_text(baseline_mod.dump(ids), encoding="utf-8")
        console.print(
            f"Baseline ({len(ids)} знахідок SAST/IaC, без коду й секретів): {write_baseline}"
        )
    raise typer.Exit(_exit_code(report, fail_on))


def _parse_categories(only: str | None) -> list[Category] | None:
    if not only:
        return None
    result = []
    for item in only.split(","):
        try:
            result.append(Category(item.strip().lower()))
        except ValueError:
            console.print(f"[red]Невідома група «{item}». Доступні: web, tls, mail, code.[/]")
            raise typer.Exit(EXIT_USAGE) from None
    return result


def _confirm_private(hosts: list[str], dry_run: bool) -> bool:
    if dry_run or not sys.stdin.isatty():
        console.print(
            f"[yellow]{', '.join(hosts)} — приватна мережа. Для активних перевірок підтвердіть, "
            "що вона ваша: додайте --private-ok.[/]"
        )
        return False
    return typer.confirm(
        f"{', '.join(hosts)} — адреса приватної мережі. Це ваша мережа (або ви маєте право її перевіряти)?"
    )


def _print_dry_run(plan: ScanPlan) -> None:
    table = Table(title="Dry-run: заплановані запити (нічого не надіслано)", header_style="bold")
    table.add_column("Перевірка")
    table.add_column("Тип")
    table.add_column("Запит")
    table.add_column("Навіщо")
    for check_id, planned in plan.planned_requests():
        table.add_row(check_id, planned.kind.upper(), planned.what, planned.why)
    console.print(table)
    console.print(
        "[grey62]Перевірки заголовків і cookies використовують уже завантажену головну сторінку — окремих запитів не роблять.[/]"
    )


def _exit_code(report: ScanReport, fail_on: Severity | None) -> int:
    if fail_on is not None and any(f.severity.rank >= fail_on.rank for f in report.all_findings()):
        return EXIT_FINDINGS
    if report.stopped_early or any(c.status is CheckStatus.ERROR for c in report.checks):
        return EXIT_INCOMPLETE
    return EXIT_OK


def main() -> None:
    use_utf8_streams()
    app()


def use_utf8_streams() -> None:
    """Коли вивід перенаправлено у файл/канал, Windows може обрати однобайтове кодування —
    тоді українські літери й значки ламаються. Перемикаємося на UTF-8."""
    # Перевіряємо саме кодування, а не isatty(): на Windows NUL (`> NUL`) — символьний пристрій,
    # isatty() для нього True, а кодування cp125x — і значок спінера валив програму до запису звіту.
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if encoding != "utf8" and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
