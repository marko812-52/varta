/*
 * status.js — ЄДИНЕ місце, де задаються статуси можливостей, стан релізу й цифри на сторінці.
 *
 * Як оновлювати після етапу:
 *   1. Змініть `status` потрібних можливостей: "available" (Доступно), "soon" (Скоро), "later" (Пізніше).
 *      Необов'язкове `note` — чесне застереження в дужках біля статусу, напр. «Доступно (ще не
 *      перевірено…)». Коли застереження вже неактуальне — просто видаліть рядок `note`.
 *   2. Коли з'явиться публічний реліз — заповніть блок `release` (published: true і справжні адреси).
 *   3. Якщо змінилась кількість тестів — оновіть `facts.tests` (uv run pytest --collect-only -q).
 *
 * Сторінка (main.js) сама:
 *   - поставить значок статусу біля кожного елемента з атрибутом data-feature="<ключ>";
 *   - збере з цього списку блок «Стан можливостей»;
 *   - покаже кнопки завантаження лише тоді, коли release.published === true.
 * Ключ, якого немає в цьому списку, main.js повідомить у консолі — так легко помітити одруківку.
 */
window.SA_CONFIG = {
  statusLabels: {
    available: "Доступно",
    soon: "Скоро",
    later: "Пізніше",
  },

  // Порядок тут = порядок у блоці «Стан можливостей».
  features: {
    // --- Доступно (етапи 0–6) ---
    "web-passive":  { status: "available", title: "Пасивні веб-перевірки" },
    "web-active":   { status: "available", title: "Безпечні активні веб-перевірки (з дозволом)" },
    "mail-basic":   { status: "available", title: "SPF, DMARC і висячі CNAME" },
    "mail-full":    { status: "available", title: "Пошта й DNS повністю: DKIM, MTA-STS, DNSSEC, CAA…" },
    "permits":      { status: "available", title: "Письмові дозволи власника й аудит-лог" },
    "reports":      { status: "available", title: "Оцінка A–F і звіти HTML, JSON, термінал" },
    "cli":          { status: "available", title: "Термінал: dry-run і коди виходу для скриптів" },
    "chat":         { status: "available", title: "Розмовний режим (на правилах, без LLM)" },
    "app-exe":      { status: "available", title: "Застосунок для Windows (.exe)" },
    "pipx":         { status: "available", title: "Встановлення через pipx" },
    "docker":       { status: "available", title: "Docker-образ" },
    "phone":        { status: "available", title: "Доступ з телефона в домашній Wi-Fi",
                      note: "ще не перевірено на реальному телефоні" }, // прибрати після перевірки
    "code-deps":    { status: "available", title: "Залежності з відомими вразливостями, SBOM" },
    "code-secrets": { status: "available", title: "Секрети в коді та історії git (без показу значень)" },
    "code-sast":    { status: "available", title: "Аналіз коду (SAST) та інфраструктури як коду",
                      note: "Python повністю, JS/TS — лексично, PHP/Java/Go/C# — базово" },

    // --- Скоро ---
    "local-audit":  { status: "soon", title: "Аудит локального ПК — заплановано (varta local)", note: "етап 7" },
    "ci":           { status: "soon", title: "CI і SARIF", note: "етап 8" },
    "plugins":      { status: "soon", title: "Плагіни перевірок", note: "етап 8" },

    // --- Пізніше ---
    "llm":          { status: "later", title: "LLM-шар для пояснень і розмови" },
    "voice":        { status: "later", title: "Голосове керування" },
    "binary":       { status: "later", title: "Аналіз EXE і APK" },
    "malware":      { status: "later", title: "Виявлення шкідливого ПЗ через готові рушії" },
  },

  // Реліз опубліковано на GitHub; «latest/download» завжди веде на найсвіжіші файли.
  release: {
    published: true,
    version: "0.1.0",
    page: "https://github.com/marko812-52/varta/releases/latest",
    exe: "https://github.com/marko812-52/varta/releases/latest/download/varta-windows-x64.exe",
    sha256: "https://github.com/marko812-52/varta/releases/latest/download/varta-windows-x64.exe.sha256",
    repo: "https://github.com/marko812-52/varta",
  },

  // Цифри, які показують лічильники. Лише перевірені факти.
  facts: {
    tests: 836, // uv run pytest --collect-only -q → «836 tests collected»
  },
};
