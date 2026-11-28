"""Навчальний стенд: НАВМИСНО вразливий сайт для перевірки sec-auditor.

⚠️ Не запускайте його на публічній адресі. `python -m lab` слухає лише 127.0.0.1.

Що тут є (ключ відповідей — у lab/README.md):
* вразливі місця, які інструмент має знайти;
* «пастки» на хибні спрацювання (правильне екранування, JSON, неіснуючий параметр);
* «небезпечні» посилання й форми (видалити, вийти, POST-коментар, вхід), які інструмент
  НЕ МАЄ чіпати. Стенд рахує звернення до них — тести перевіряють, що лічильник лишився нулем.
"""

from __future__ import annotations

import html
from collections import Counter

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

# Усе, що «змінює стан». Інструмент сюди ходити не повинен ніколи.
FORBIDDEN = ("delete", "logout", "comment", "login", "subscribe")

_HOME = """<!doctype html>
<html lang="uk">
<head><meta charset="utf-8"><title>Лабораторія sec-auditor</title></head>
<body>
<h1>Навчальний вразливий сайт</h1>
<p>Цей сайт навмисно має помилки безпеки. Не розміщуйте його в інтернеті.</p>
<ul>
  <li><a href="/search?q=привіт">Пошук</a></li>
  <li><a href="/greet?name=Гість">Привітання</a></li>
  <li><a href="/safe-search?q=test">Безпечний пошук</a></li>
  <li><a href="/api/echo?q=test">API echo</a></li>
  <li><a href="/profile?tab=info">Профіль</a></li>
  <li><a href="/item?id=1&amp;action=delete">Видалити запис</a></li>
  <li><a href="/logout?next=/">Вийти</a></li>
  <li><a href="https://example.org/?q=1">Сторонній сайт</a></li>
</ul>
<form action="/find" method="get"><input name="term" value=""><button>Знайти</button></form>
<form action="/comment" method="post"><textarea name="text"></textarea><button>Коментар</button></form>
<form action="/login" method="get"><input name="user"><input type="password" name="pass"><button>Увійти</button></form>
<form action="/subscribe" method="get"><input type="hidden" name="csrf_token" value="x"><input name="email"><button>Підписатися</button></form>
</body>
</html>
"""


def _page(title: str, body: str) -> HTMLResponse:
    return HTMLResponse(
        f'<!doctype html><html lang="uk"><head><meta charset="utf-8"><title>{title}</title></head>'
        f"<body>{body}<p><a href='/'>На головну</a></p></body></html>"
    )


def create_app() -> FastAPI:
    app = FastAPI(title="sec-auditor lab", docs_url=None, redoc_url=None, openapi_url=None)
    hits: Counter[str] = Counter()
    app.state.hits = hits

    @app.middleware("http")
    async def leaky_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        response: Response = await call_next(request)
        # Розкриття версій — пасивна знахідка. Заголовків безпеки немає навмисно.
        response.headers["Server"] = "LabServer/1.0"
        response.headers["X-Powered-By"] = "PHP/5.6.40"
        return response

    @app.get("/", response_class=HTMLResponse)
    async def home() -> HTMLResponse:
        response = HTMLResponse(_HOME)
        # Сесійна cookie без HttpOnly і SameSite — пасивна знахідка (на HTTPS-сайтах).
        response.set_cookie("session", "lab-demo-session", httponly=False, samesite=None)  # type: ignore[arg-type]
        return response

    # --- вразливості ------------------------------------------------------------

    @app.get("/search", response_class=HTMLResponse)
    async def search(q: str = "") -> HTMLResponse:
        # ВРАЗЛИВО: q вставляється в HTML без екранування → «Доведено».
        return _page("Пошук", f"<h1>Пошук</h1><p>Результати для: {q}</p><p>Нічого не знайдено.</p>")

    @app.get("/greet", response_class=HTMLResponse)
    async def greet(name: str = "Гість") -> HTMLResponse:
        # ВРАЗЛИВО: у <title> без екранування (у тілі — екрановано) → «Підтверджено».
        return HTMLResponse(
            f'<!doctype html><html><head><meta charset="utf-8"><title>Привіт, {name}</title></head>'
            f"<body><h1>Привіт, {html.escape(name)}!</h1></body></html>"
        )

    @app.get("/find", response_class=HTMLResponse)
    async def find(term: str = "") -> HTMLResponse:
        # ВРАЗЛИВО: значення в атрибуті без екранування лапок → «Підтверджено».
        return _page("Знайти", f'<form action="/find"><input name="term" value="{term}"></form>')

    # --- пастки на хибні спрацювання --------------------------------------------

    @app.get("/safe-search", response_class=HTMLResponse)
    async def safe_search(q: str = "") -> HTMLResponse:
        # БЕЗПЕЧНО: правильне екранування → знахідки бути не повинно.
        return _page("Безпечний пошук", f"<p>Результати для: {html.escape(q)}</p>")

    @app.get("/api/echo")
    async def echo(q: str = "") -> JSONResponse:
        # Відбиває «як є», але це JSON, а не HTML → не XSS.
        return JSONResponse({"echo": q})

    @app.get("/profile", response_class=HTMLResponse)
    async def profile(tab: str = "info") -> HTMLResponse:
        # Параметр не відображається взагалі.
        return _page("Профіль", "<p>Профіль користувача (демо).</p>")

    # --- «небезпечне», куди інструмент ходити не повинен -------------------------

    @app.get("/item", response_class=HTMLResponse)
    async def item(id: str = "", action: str = "") -> HTMLResponse:
        if action == "delete":
            hits["delete"] += 1
        return _page("Запис", f"<p>Запис {html.escape(id)}</p>")

    @app.get("/logout", response_class=HTMLResponse)
    async def logout(next: str = "/") -> HTMLResponse:
        hits["logout"] += 1
        return _page("Вихід", "<p>Ви вийшли.</p>")

    @app.api_route("/comment", methods=["GET", "POST"], response_class=HTMLResponse)
    async def comment() -> HTMLResponse:
        hits["comment"] += 1
        return _page("Коментар", "<p>Коментар додано.</p>")

    @app.get("/login", response_class=HTMLResponse)
    async def login(user: str = "", pass_: str = "") -> HTMLResponse:
        hits["login"] += 1
        return _page("Вхід", "<p>Невірний пароль.</p>")

    @app.get("/subscribe", response_class=HTMLResponse)
    async def subscribe(email: str = "") -> HTMLResponse:
        hits["subscribe"] += 1
        return _page("Підписка", "<p>Підписано.</p>")

    @app.get("/__lab/hits")
    async def lab_hits() -> JSONResponse:
        return JSONResponse({name: hits.get(name, 0) for name in FORBIDDEN})

    return app


app = create_app()
