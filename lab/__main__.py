"""`uv run python -m lab` — запуск навчального стенду на http://127.0.0.1:8088/.

Адреса жорстко 127.0.0.1: навмисно вразливий сайт не повинен бути доступний з мережі.
"""

from __future__ import annotations

import argparse
import sys

import uvicorn

from lab.app import app


def main() -> None:
    # Консоль Windows може мати однобайтове кодування (cp1251) — тоді ⚠️ і «·» не друкуються.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Навчальний вразливий сайт для sec-auditor")
    parser.add_argument("--port", type=int, default=8088)
    args = parser.parse_args()
    print("⚠️  Навмисно вразливий сайт. Лише для локальних тестів, не відкривайте його в мережу.")
    print(
        f"   http://127.0.0.1:{args.port}/   ·   перевірка: uv run audit scan http://127.0.0.1:{args.port} -i deep"
    )
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
