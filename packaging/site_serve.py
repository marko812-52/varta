"""Локальний перегляд site/ з тими самими заголовками, що задає site/_headers для Cloudflare Pages.

    uv run python packaging/site_serve.py            # http://127.0.0.1:8090/

Навіщо: звичайний `python -m http.server` не віддає CSP, тож помилку на кшталт вбудованого стилю
видно лише після деплою. Тут CSP діє вже локально (консоль браузера покаже порушення).

Підтримано рівно те, що використовує наш _headers: шаблони шляхів із «*» у кінці, рядки
«Назва: значення» і «! Назва» (зняти заголовок, заданий попереднім правилом). Слухає лише
127.0.0.1. HSTS і upgrade-insecure-requests на локальному HTTP не мають сенсу — їх пропускаємо.
"""

from __future__ import annotations

import functools
import http.server
from pathlib import Path

SITE = Path(__file__).resolve().parent.parent / "site"
PORT = 8090


def parse_headers(text: str) -> list[tuple[str, list[tuple[str, str | None]]]]:
    """[(шаблон шляху, [(назва, значення або None = зняти)])] у порядку файлу."""
    rules: list[tuple[str, list[tuple[str, str | None]]]] = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not raw[0].isspace():  # рядок без відступу — новий шаблон шляху
            rules.append((line.strip(), []))
        elif line.strip().startswith("!"):
            rules[-1][1].append((line.strip()[1:].strip(), None))
        else:
            name, _, value = line.strip().partition(":")
            rules[-1][1].append((name.strip(), value.strip()))
    return rules


def matches(pattern: str, path: str) -> bool:
    if pattern.endswith("*"):
        return path.startswith(pattern[:-1])
    return path == pattern


def headers_for(path: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for pattern, items in parse_headers((SITE / "_headers").read_text(encoding="utf-8")):
        if not matches(pattern, path):
            continue
        for name, value in items:
            if value is None:
                result.pop(name, None)
            else:
                result[name] = value
    result.pop("Strict-Transport-Security", None)
    if "Content-Security-Policy" in result:
        csp = result["Content-Security-Policy"].replace("; upgrade-insecure-requests", "")
        result["Content-Security-Policy"] = csp
    return result


class Handler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self) -> None:
        path = self.path.split("?", 1)[0]
        for name, value in headers_for(path).items():
            self.send_header(name, value)
        self.send_header("Cache-Control", "no-store")  # при розробці завжди свіжі файли
        super().end_headers()

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        # Як Cloudflare Pages: для неіснуючої адреси — наша 404.html.
        if code == 404 and (SITE / "404.html").exists():
            body = (SITE / "404.html").read_bytes()
            self.send_response(404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().send_error(code, message, explain)


def main() -> None:
    handler = functools.partial(Handler, directory=str(SITE))
    with http.server.ThreadingHTTPServer(("127.0.0.1", PORT), handler) as server:
        print(f"site/ на http://127.0.0.1:{PORT}/ (Ctrl+C — зупинити)")
        server.serve_forever()


if __name__ == "__main__":
    main()
