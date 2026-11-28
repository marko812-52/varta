"""Розмовний режим у терміналі: той самий `Conversation`, що й у веб-інтерфейсі."""

from __future__ import annotations

from rich.console import Console

from sec_auditor.config import Settings
from sec_auditor.engine.planner import Planner
from sec_auditor.nlp.dialog import _T, Conversation, Reply
from sec_auditor.report.terminal import print_report
from sec_auditor.termui import markdownish, run_with_progress

_EXIT_WORDS = {"вихід", "вийти", "exit", "quit", "q", "бувай", "до побачення"}


def _wizard_hint(targets: str) -> str:
    """У терміналі кнопок немає — майстер «Додати дозвіл» показуємо як дві команди."""
    return _T["wizard_terminal"][0].format(targets=targets)


def _show(reply: Reply, console: Console) -> None:
    if reply.text:
        console.print(markdownish(reply.text))
    if reply.open_screen == "permit_wizard":
        console.print(markdownish(_wizard_hint(" ".join(reply.wizard_targets) or "example.com")))
    hints = " · ".join(
        a.label for a in reply.actions if not a.id.startswith("open:") and a.id != "wizard"
    )
    if hints:
        console.print(f"[grey62]Можна відповісти: {hints}[/]")
    console.print()


def run_chat(settings: Settings, console: Console) -> None:
    conversation = Conversation(Planner(settings))
    console.print("[bold]sec-auditor[/] — розмовний режим. Вихід: «вихід» або Ctrl+D.\n")
    _show(conversation.greet(), console)
    while True:
        try:
            text = console.input("[bold cyan]ви ›[/] ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print()
            return
        if not text:
            continue
        if text.lower() in _EXIT_WORDS:
            return
        reply = conversation.handle(text)
        _show(reply, console)
        plan = conversation.take_confirmed_plan() if reply.start_scan else None
        if plan is not None:
            conversation.scan_started()
            try:
                report = run_with_progress(settings, plan, console)
            except KeyboardInterrupt:
                conversation.scan_finished(None, "Перевірку перервано.")
                console.print("[red]Перервано.[/]\n")
                continue
            console.print()
            print_report(report, console)
            console.print()
            _show(conversation.scan_finished(report), console)
