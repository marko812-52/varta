"""Спільні частини термінального інтерфейсу: показ плану і запуск скану з прогресом."""

from __future__ import annotations

import asyncio
import signal
import threading
from types import FrameType

from rich.console import Console
from rich.markup import escape

from sec_auditor.config import Settings
from sec_auditor.core.guard import StopToken
from sec_auditor.core.text import printable
from sec_auditor.engine.events import EventLog, ScanEvent
from sec_auditor.engine.planner import ScanPlan
from sec_auditor.engine.runner import Scanner
from sec_auditor.models import ScanReport

_STATUS_ICON = {"passed": "[green3]✓[/]", "failed": "[gold3]![/]", "error": "[red]×[/]"}


def markdownish(text: str) -> str:
    """Перетворює **жирний** на розмітку rich; решту тексту екранує (це дані, не розмітка)."""
    parts = printable(text).split("**")
    return "".join(f"[bold]{escape(p)}[/bold]" if i % 2 else escape(p) for i, p in enumerate(parts))


def run_with_progress(settings: Settings, plan: ScanPlan, console: Console) -> ScanReport:
    """Запускає скан і показує хід. Перший Ctrl+C — акуратна зупинка, другий — KeyboardInterrupt."""
    events = EventLog()
    stop_token = StopToken(stop_file=settings.stop_file, global_stop_file=settings.global_stop_file)

    def on_sigint(signum: int, frame: FrameType | None) -> None:
        if stop_token.stopped:
            raise KeyboardInterrupt
        stop_token.request_stop("натиснуто Ctrl+C")
        console.print("[gold3]Зупиняю скан… (ще раз Ctrl+C — негайний вихід)[/]")

    # Обробник сигналу можна ставити лише з головного потоку (інакше — звичайний Ctrl+C).
    in_main = threading.current_thread() is threading.main_thread()
    previous = signal.signal(signal.SIGINT, on_sigint) if in_main else None
    try:
        with console.status("Готуюсь…") as status:

            def on_event(event: ScanEvent) -> None:
                if event.kind == "step":
                    status.update(event.message)
                elif event.kind == "check_finished":
                    icon = _STATUS_ICON.get(str(event.data.get("status")), "[grey62]–[/]")
                    console.print(f"  {icon} {markdownish(event.message)}")

            events.subscribe(on_event)
            return asyncio.run(Scanner(settings, events=events).run(plan, stop_token))
    finally:
        if in_main:
            signal.signal(signal.SIGINT, previous)
