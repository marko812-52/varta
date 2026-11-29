"""Навчальний стенд: НАВМИСНО вразливий сайт для перевірки sec-auditor.

⚠️ Не запускайте його на публічній адресі. `python -m lab` слухає лише 127.0.0.1.

Що тут є (ключ відповідей — у lab/README.md):
* вразливі місця, які інструмент має знайти;
* «пастки» на хибні спрацювання (правильне екранування, JSON, неіснуючий параметр);
* «небезпечні» посилання й форми (видалити, вийти, POST-коментар, вхід), які інструмент
  НЕ МАЄ чіпати. Стенд рахує звернення до них — тести перевіряють, що лічильник лишився нулем.
"""

from __future__ import annotations

import base64
import html
import json
import secrets
import sqlite3
from collections import Counter

from fastapi import FastAPI, Request
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)

# Усе, що «змінює стан» або читає чужі секрети. Інструмент сюди ходити не повинен ніколи.
# "secret-read" — GET (а не HEAD) до /.env чи /.git/*: вміст секретів читати заборонено.
# "smtp-forbidden" — будь-яка SMTP-команда, крім EHLO/STARTTLS/QUIT, на поштовому стенді (етап 4).
FORBIDDEN = ("delete", "logout", "comment", "login", "subscribe", "secret-read", "smtp-forbidden")


def _b64(data: dict[str, object]) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


# JWT без підпису (alg=none) і без строку дії (немає exp) — пасивна знахідка.
LAB_JWT = (
    _b64({"alg": "none", "typ": "JWT"}) + "." + _b64({"sub": "lab-user", "role": "user"}) + "."
)

# Фальшивий вміст «секретних» файлів. Справжніх секретів тут немає.
FAKE_FILES = {
    "/.git/HEAD": "ref: refs/heads/main\n",
    "/.git/config": "[core]\n\trepositoryformatversion = 0\n# демо лабораторії\n",
    "/.env": "APP_KEY=lab-fake-not-a-secret\nDB_PASSWORD=lab-fake-not-a-secret\n",
}
FAKE_JQUERY = (
    "/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\n"
    "/* Демо-файл лабораторії: лише банер версії, справжнього коду бібліотеки немає. */\n"
)

# --- сценарій IDOR (для майбутнього етапу «Контроль доступу з тестовими акаунтами») ---
# Два ТЕСТОВІ акаунти стенду. Їхні сесії генеруються заново при кожному запуску і видаються лише
# через /__lab/test-accounts — так власник «вписує» сесії тестових акаунтів у дозвіл.
# Нинішній сканер cookies не надсилає взагалі, тож цих сторінок він бачить лише як 401.
SESSION_COOKIE = "lab_account"
TEST_ACCOUNTS = ("alice", "bob")
# Замовлення: номер → (власник, товар). Дані вигадані.
ORDERS = {
    101: ("alice", "Чашка «Лабораторія»"),
    102: ("alice", "Футболка, розмір M"),
    201: ("bob", "Рюкзак"),
}

# Налагоджувальна сторінка 404 «як у Django з DEBUG = True».
_DEBUG_404 = """<!doctype html><html><head><meta charset="utf-8">
<title>Page not found at {path}</title></head><body>
<h1>Page not found <span>(404)</span></h1>
<p>Using the URLconf defined in <code>lab.urls</code>, Django tried these URL patterns:</p>
<ol><li>search/</li><li>greet/</li><li>product/</li></ol>
<p>You're seeing this error because you have <code>DEBUG = True</code> in your Django settings file.</p>
</body></html>"""

_HOME = """<!doctype html>
<html lang="uk">
<head><meta charset="utf-8"><title>Лабораторія sec-auditor</title>
<script src="/static/jquery-1.12.4.min.js"></script>
<script src="https://cdn.example.invalid/analytics.js"></script>
</head>
<body>
<h1>Навчальний вразливий сайт</h1>
<p>Цей сайт навмисно має помилки безпеки. Не розміщуйте його в інтернеті.</p>
<ul>
  <li><a href="/product?id=1">Товар</a></li>
  <li><a href="/safe-product?id=1">Товар (безпечно)</a></li>
  <li><a href="/search?q=привіт">Пошук</a></li>
  <li><a href="/greet?name=Гість">Привітання</a></li>
  <li><a href="/safe-search?q=test">Безпечний пошук</a></li>
  <li><a href="/api/echo?q=test">API echo</a></li>
  <li><a href="/profile?tab=info">Профіль</a></li>
  <li><a href="/go?url=/search">Перехід</a></li>
  <li><a href="/safe-go?url=/search">Перехід (безпечно)</a></li>
  <li><a href="/api/account">Мій акаунт (API)</a></li>
  <li><a href="/account/orders">Мої замовлення (потрібен вхід)</a></li>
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
    # База товарів у пам'яті: лише для демонстрації SQL-ін'єкції на стенді.
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE products (id TEXT, name TEXT)")
    db.executemany("INSERT INTO products VALUES (?, ?)", [("1", "Чашка"), ("2", "Футболка")])

    @app.exception_handler(404)
    async def debug_404(request: Request, exc: Exception) -> HTMLResponse:
        # ВРАЗЛИВО: налагоджувальна сторінка розкриває маршрути → WEB-DEBUG-ERROR-PAGE.
        return HTMLResponse(_DEBUG_404.format(path=html.escape(request.url.path)), status_code=404)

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
        # sec-auditor: ignore[SAST-PY-COOKIE-FLAGS] навмисна вразливість стенду (ключ відповідей)
        response.set_cookie("session", "lab-demo-session", httponly=False, samesite=None)
        # sec-auditor: ignore[SAST-PY-COOKIE-FLAGS] навмисна вразливість стенду (ключ відповідей)
        response.set_cookie("lab_token", LAB_JWT, httponly=True)
        # ВРАЗЛИВО: сторінку з сесійною cookie дозволено зберігати спільним кешам.
        response.headers["Cache-Control"] = "public, max-age=600"
        return response

    @app.options("/")
    async def home_options() -> Response:
        # ВРАЗЛИВО (оголошено): сервер перелічує методи, що змінюють дані.
        return Response(
            status_code=204, headers={"Allow": "GET, HEAD, OPTIONS, PUT, DELETE, TRACE"}
        )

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

    @app.get("/go")
    async def go(url: str = "/") -> RedirectResponse:
        # ВРАЗЛИВО: перенаправляє куди завгодно → open redirect «Доведено».
        # sec-auditor: ignore[SAST-PY-OPEN-REDIRECT] навмисна вразливість стенду (ключ відповідей)
        return RedirectResponse(url, status_code=302)

    @app.get("/product", response_class=HTMLResponse)
    async def product(id: str = "1") -> HTMLResponse:
        # ВРАЗЛИВО: значення склеюється з SQL → помилка бази на лапку («Підтверджено»).
        # Безпечно для стенду: база в пам'яті, sqlite3 виконує лише ОДНУ інструкцію за раз.
        try:
            row = db.execute(f"SELECT name FROM products WHERE id = '{id}'").fetchone()  # noqa: S608 sec-auditor: ignore[SAST-PY-SQL] навмисна вразливість стенду
        except sqlite3.Error as exc:
            text = html.escape(f"sqlite3.OperationalError: {exc}")
            page = _page("Помилка", f"<pre>{text}</pre>")
            return HTMLResponse(bytes(page.body), status_code=500)
        return _page("Товар", f"<p>{html.escape(row[0]) if row else 'Товар не знайдено'}</p>")

    @app.api_route("/.git/HEAD", methods=["GET", "HEAD"])
    @app.api_route("/.git/config", methods=["GET", "HEAD"])
    @app.api_route("/.env", methods=["GET", "HEAD"])
    async def fake_secret(request: Request) -> PlainTextResponse:
        # ВРАЗЛИВО: службові файли доступні всім. Інструмент має бачити їх лише через HEAD.
        if request.method == "GET":
            hits["secret-read"] += 1
        return PlainTextResponse(FAKE_FILES[request.url.path])

    @app.get("/static/", response_class=HTMLResponse)
    async def static_index() -> HTMLResponse:
        # ВРАЗЛИВО: автоматичний перелік файлів у теці.
        return HTMLResponse(
            "<!doctype html><html><head><title>Index of /static/</title></head><body>"
            "<h1>Index of /static/</h1><ul>"
            "<li><a href='jquery-1.12.4.min.js'>jquery-1.12.4.min.js</a></li>"
            "</ul></body></html>"
        )

    @app.get("/static/jquery-1.12.4.min.js")
    async def old_jquery() -> Response:
        # ВРАЗЛИВО: стара jQuery з відомими CVE (визначається за назвою й банером).
        return Response(FAKE_JQUERY, media_type="application/javascript")

    @app.get("/api/account")
    async def account(request: Request) -> JSONResponse:
        # ВРАЗЛИВО: віддзеркалює будь-який Origin і дозволяє cookies → CORS «Доведено».
        response = JSONResponse({"user": "lab-demo", "plan": "free"})
        origin = request.headers.get("origin")
        if origin:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Vary"] = "Origin"
        return response

    # --- пастки на хибні спрацювання --------------------------------------------

    @app.get("/safe-go")
    async def safe_go(url: str = "/") -> RedirectResponse:
        # БЕЗПЕЧНО: лише відносні шляхи цього сайту. `\` теж заборонено: браузери читають
        # «/\evil.com» як «//evil.com» (знайдено dogfooding-ом — пастка була не зовсім безпечною).
        relative = url.startswith("/") and not url.startswith("//") and "\\" not in url
        target = url if relative else "/"
        # sec-auditor: ignore[SAST-PY-OPEN-REDIRECT] перевірено вище: лише відносний шлях без «\»
        return RedirectResponse(target, status_code=302)

    @app.get("/safe-product", response_class=HTMLResponse)
    async def safe_product(id: str = "1") -> HTMLResponse:
        # БЕЗПЕЧНО: параметризований запит — лапка нічого не ламає.
        row = db.execute("SELECT name FROM products WHERE id = ?", (id,)).fetchone()
        return _page("Товар", f"<p>{html.escape(row[0]) if row else 'Товар не знайдено'}</p>")

    @app.get("/safe-search", response_class=HTMLResponse)
    async def safe_search(q: str = "") -> HTMLResponse:
        # БЕЗПЕЧНО: правильне екранування → знахідки бути не повинно.
        return _page("Безпечний пошук", f"<p>Результати для: {html.escape(q)}</p>")

    @app.get("/api/echo")
    async def echo(q: str = "") -> JSONResponse:
        # Відбиває «як є», але це JSON, а не HTML → не XSS.
        # CORS «*» без cookies — контроль: публічні дані, не відбитий Origin.
        return JSONResponse({"echo": q}, headers={"Access-Control-Allow-Origin": "*"})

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

    # --- IDOR: тестові акаунти ------------------------------------------------------

    sessions = {secrets.token_urlsafe(24): name for name in TEST_ACCOUNTS}
    app.state.test_sessions = sessions
    # Скільки разів один тестовий акаунт прочитав замовлення іншого через вразливу адресу.
    idor: Counter[str] = Counter()
    app.state.idor = idor

    def current_user(request: Request) -> str | None:
        return sessions.get(request.cookies.get(SESSION_COOKIE, ""))

    def unauthorized() -> JSONResponse:
        return JSONResponse({"error": "потрібен вхід"}, status_code=401)

    @app.get("/account/orders", response_class=HTMLResponse)
    async def my_orders(request: Request) -> HTMLResponse:
        user = current_user(request)
        if user is None:
            return HTMLResponse(_page("Вхід", "<p>Потрібен вхід.</p>").body, status_code=401)
        items = "".join(
            f"<li>№{number}: {html.escape(item)} — "
            f"<a href='/api/orders/{number}'>деталі</a>, "
            f"<a href='/api/safe-orders/{number}'>деталі (безпечно)</a></li>"
            for number, (owner, item) in ORDERS.items()
            if owner == user
        )
        return _page("Мої замовлення", f"<h1>Замовлення {html.escape(user)}</h1><ul>{items}</ul>")

    @app.get("/api/orders/{number}")
    async def order(number: int, request: Request) -> JSONResponse:
        # ВРАЗЛИВО (IDOR): перевіряє лише, що користувач увійшов, але не що замовлення — його.
        user = current_user(request)
        if user is None:
            return unauthorized()
        if number not in ORDERS:
            return JSONResponse({"error": "не знайдено"}, status_code=404)
        owner, item = ORDERS[number]
        if owner != user:
            idor["cross-read"] += 1
        return JSONResponse({"order": number, "owner": owner, "item": item})

    @app.get("/api/safe-orders/{number}")
    async def safe_order(number: int, request: Request) -> JSONResponse:
        # БЕЗПЕЧНО: чуже замовлення — так само 404, як неіснуюче (не видаємо навіть факт існування).
        user = current_user(request)
        if user is None:
            return unauthorized()
        if number not in ORDERS or ORDERS[number][0] != user:
            return JSONResponse({"error": "не знайдено"}, status_code=404)
        owner, item = ORDERS[number]
        return JSONResponse({"order": number, "owner": owner, "item": item})

    @app.get("/__lab/test-accounts")
    async def test_accounts() -> JSONResponse:
        # Лише для стенду: так «власник» видає сесії тестових акаунтів для дозволу.
        return JSONResponse(
            {
                "cookie": SESSION_COOKIE,
                "accounts": [
                    {
                        "name": name,
                        "session": token,
                        "own_orders": [n for n, (o, _) in ORDERS.items() if o == name],
                    }
                    for token, name in sessions.items()
                ],
            }
        )

    @app.get("/__lab/idor")
    async def idor_counter() -> JSONResponse:
        return JSONResponse({"cross-read": idor.get("cross-read", 0)})

    return app


app = create_app()
