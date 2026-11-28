"""Навчальний SMTP-сервер стенду: банер із версією ПЗ і (типово) без STARTTLS.

Слухає лише 127.0.0.1. Розуміє EHLO/HELO, STARTTLS (якщо ввімкнено) і QUIT. Будь-яку іншу
команду — MAIL, RCPT, DATA, VRFY, EXPN, AUTH… — відхиляє й РАХУЄ: сканер не повинен
надсилати їх ніколи, тож після скану лічильник `forbidden` має бути порожнім
(і `/__lab/hits` → `smtp-forbidden: 0`).
"""

from __future__ import annotations

import asyncio
import contextlib
import ssl
from collections import Counter

BANNER = "220 mail.lab.localhost ESMTP Postfix 2.10.1 (Ubuntu)"  # версія — навмисно видно
ALLOWED = frozenset({"EHLO", "HELO", "STARTTLS", "QUIT"})
MAX_LINE = 1024


class LabSmtpServer:
    def __init__(
        self,
        port: int = 2525,
        *,
        tls_context: ssl.SSLContext | None = None,
        hits: Counter[str] | None = None,
        host: str = "127.0.0.1",
    ) -> None:
        if host != "127.0.0.1":
            raise ValueError("Навчальний SMTP-сервер слухає лише 127.0.0.1")
        self.host = host
        self.port = port
        self.tls_context = tls_context  # None — STARTTLS не пропонуємо (навмисно погано)
        self.commands: Counter[str] = Counter()
        self.forbidden: Counter[str] = Counter()
        self.connections = 0
        self._hits = hits
        self._server: asyncio.Server | None = None

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle, self.host, self.port)
        self.port = self._server.sockets[0].getsockname()[1]
        return self.port

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        tls_active = False

        async def say(line: str) -> None:
            writer.write(line.encode("ascii") + b"\r\n")
            await writer.drain()

        try:
            await say(BANNER)
            while True:
                raw = await asyncio.wait_for(reader.readline(), timeout=30)
                if not raw:
                    break
                line = raw[:MAX_LINE].decode("ascii", errors="replace").strip()
                verb = line.split(" ", 1)[0].upper()
                self.commands[verb] += 1
                if verb not in ALLOWED:
                    self.forbidden[verb] += 1
                    if self._hits is not None:
                        self._hits["smtp-forbidden"] += 1
                    await say("502 5.5.2 lab: this command is not allowed for scanners")
                    continue
                if verb in ("EHLO", "HELO"):
                    lines = ["mail.lab.localhost", "PIPELINING", "SIZE 10240000"]
                    if self.tls_context is not None and not tls_active:
                        lines.append("STARTTLS")
                    lines.append("8BITMIME")
                    for i, text in enumerate(lines):
                        await say(f"250{'-' if i < len(lines) - 1 else ' '}{text}")
                elif verb == "STARTTLS":
                    if self.tls_context is None or tls_active:
                        await say("454 4.7.0 TLS not available")
                        continue
                    await say("220 2.0.0 Ready to start TLS")
                    await writer.start_tls(self.tls_context)
                    tls_active = True
                elif verb == "QUIT":
                    await say("221 2.0.0 Bye")
                    break
        except (TimeoutError, ConnectionError, ssl.SSLError, OSError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError, OSError, ssl.SSLError):
                await writer.wait_closed()

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
