"""`uv run python -m lab` — навчальний стенд: сайт http://127.0.0.1:8088/ і пошта/DNS lab.localhost.

Усі адреси жорстко 127.0.0.1: навмисно вразливі служби не повинні бути доступні з мережі.

* сайт — http://127.0.0.1:8088/ (етапи 1–2);
* DNS зони lab.localhost — 127.0.0.1:15353 (UDP+TCP), друга «незалежна» копія — :15354
  (імітує другий резолвер для рівня «Підтверджено»). Не 5353: на Windows і macOS той порт
  зайнятий mDNS браузера чи системи;
* SMTP mail.lab.localhost — 127.0.0.1:2525 (банер із версією, без STARTTLS).
"""

from __future__ import annotations

import argparse
import asyncio
import sys

import uvicorn

from lab.app import app
from lab.dns_server import LabDns, LabDnsServer, lab_records
from lab.smtp_server import LabSmtpServer


def mail_command(dns_port: int, confirm_port: int, smtp_port: int) -> str:
    return (
        f"uv run audit scan lab.localhost --mail -i deep --dns 127.0.0.1:{dns_port} "
        f"--confirm-dns 127.0.0.1:{confirm_port} --lab-smtp-port {smtp_port}"
    )


async def _serve(args: argparse.Namespace) -> None:
    servers: list[LabDnsServer | LabSmtpServer] = []
    if not args.no_mail:
        records = lab_records()  # один DKIM-ключ на обидві копії DNS
        for port in (args.dns_port, args.dns_confirm_port):
            dns_server = LabDnsServer(LabDns(records), port=port)
            await dns_server.start()
            servers.append(dns_server)
        smtp = LabSmtpServer(port=args.smtp_port, hits=app.state.hits)
        await smtp.start()
        servers.append(smtp)
    config = uvicorn.Config(app, host="127.0.0.1", port=args.port, log_level="warning")
    try:
        await uvicorn.Server(config).serve()
    finally:
        for server in servers:
            await server.close()


def main() -> None:
    # Консоль Windows може мати однобайтове кодування (cp1251) — тоді ⚠️ і «·» не друкуються.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Навчальний вразливий стенд для sec-auditor")
    parser.add_argument("--port", type=int, default=8088, help="порт сайту")
    parser.add_argument("--dns-port", type=int, default=15353)
    parser.add_argument("--dns-confirm-port", type=int, default=15354)
    parser.add_argument("--smtp-port", type=int, default=2525)
    parser.add_argument("--no-mail", action="store_true", help="без DNS і SMTP стенду")
    args = parser.parse_args()
    print("⚠️  Навмисно вразливий стенд. Лише для локальних тестів, не відкривайте його в мережу.")
    print(
        f"   сайт: http://127.0.0.1:{args.port}/   ·   перевірка: "
        f"uv run audit scan http://127.0.0.1:{args.port} -i deep"
    )
    if not args.no_mail:
        print(
            f"   пошта і DNS lab.localhost: DNS 127.0.0.1:{args.dns_port} "
            f"(+{args.dns_confirm_port}), SMTP 127.0.0.1:{args.smtp_port}"
        )
        print(f"   перевірка: {mail_command(args.dns_port, args.dns_confirm_port, args.smtp_port)}")
    asyncio.run(_serve(args))


if __name__ == "__main__":
    main()
