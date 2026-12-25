"""Ізольовані сервери для тесту Edge. Звіти з робочого профілю не використовуються."""

import functools
import http.server
import os
import runpy
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def main() -> None:
    node = shutil.which("node")
    if not node:
        raise SystemExit("Потрібен Node.js")
    with tempfile.TemporaryDirectory(prefix="varta-browser-") as home:
        os.environ["VARTA_HOME"] = home
        from varta.config import Settings
        from varta.ui.server import UiServer

        site = runpy.run_path(str(ROOT / "packaging/site_serve.py"))
        handler = functools.partial(site["Handler"], directory=str(site["SITE"]))
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as httpd:
            app = UiServer(Settings(), quiet_logs=True)
            workers = [
                threading.Thread(target=fn, daemon=True) for fn in (httpd.serve_forever, app.run)
            ]
            for worker in workers:
                worker.start()
            try:
                for _ in range(200):
                    if app.started:
                        break
                    time.sleep(0.05)
                if not app.started:
                    raise RuntimeError("Сервер не запустився")
                subprocess.run(  # noqa: S603 — фіксований тестовий сценарій
                    [node, str(HERE / "browser.cjs"), str(httpd.server_port), str(app.port)],
                    input=app.token.encode(),
                    check=True,
                    timeout=240,
                )
            finally:
                httpd.shutdown()
                app.request_exit()
                for worker in workers:
                    worker.join(timeout=10)


if __name__ == "__main__":
    main()
