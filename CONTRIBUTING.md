# Як долучитися

## Середовище

```powershell
uv sync
uv run pytest
uv run ruff check src tests
uv run ruff format src tests
uv run mypy src
```

Тести не ходять у мережу. Використовуйте фікстури з `tests/conftest.py`:

* `Site` — `httpx.MockTransport` з маршрутами;
* `FakeResolver` — фейковий DNS;
* `FakeTls` — фейкові TLS-рукостискання;
* `make_cert` — справжні тестові сертифікати;
* `ScanHarness` — запуск повного скану.

## Нова перевірка

1. Створіть клас-нащадок `Check` у `src/sec_auditor/checks/...` і позначте його декоратором
   `@register`.
2. Заповніть атрибути:
   * `id`, `name`, `category`, `severity`, `mode`, `target_kinds`;
   * `description` і `why_safe` — що саме робить перевірка і чому це безпечно, людською мовою;
   * `codes` — коди знахідок, які перевірка може повідомити;
   * для активних перевірок також `safe_proof`: що є безпечним доказом і чому він нешкідливий.
     Без нього реєстрація впаде.
3. Опишіть `planned_requests()` — це те, що бачить користувач у dry-run.
4. Робіть запити **лише** через `ctx.http_get`, `ctx.dns`, `ctx.tls`. Повідомляйте результати через
   `ctx.add(code, ...)`, `ctx.ok(...)` і `ctx.limit(...)`.
5. Додайте шаблони знахідок у `src/sec_auditor/knowledge/findings/*.yaml`. Кожен шаблон має:
   * тексти `summary`, `simple`, `technical`, `impact`;
   * `fix.generic` (обов'язково) і, за можливості, `nginx` / `apache` / `iis`;
   * CVSS-вектор (або `severity`, якщо CVSS незастосовний);
   * CWE, OWASP, ASVS.
6. Напишіть тести: чисті функції аналізу окремо, плюс сценарій у `ScanHarness`.

Плагіни можна підключати через entry points `sec_auditor.checks`. Етичні обмеження застосовуються
до плагінів так само.

## Правила

* Дані з цілі — це дані, а не код: жодного `innerHTML`, жодного `|safe` у шаблонах для такого вмісту.
* Секрети й значення cookies не зберігаються: лише тип, місце й довжина.
* Повідомлення комітів — короткі й зрозумілі, українською або англійською.
