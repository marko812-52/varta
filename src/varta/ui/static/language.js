/* Local UI translations. Bind only the original static template before user content is mounted. */
(() => {
  "use strict";
  const strings = new Map(Object.entries({
  "Швидкий пошук": "Quick search",
  "Зразок звіту · навчальний стенд": "Sample report · training lab",
  "Закрити": "Close",
  "Відкритий аудитор безпеки: сайти, код, домен і пошта": "Open security auditor for websites, code, domains and email",
  "Розділи": "Sections",
  "Огляд": "Overview",
  "Розмова": "Chat",
  "Інструменти": "Tools",
  "Хід перевірки": "Progress",
  "Результат": "Results",
  "Дозволи": "Permissions",
  "Історія": "History",
  "Налаштування": "Settings",
  "Телефон просить доступ": "Phone access requested",
  "Локальний інтерфейс": "Local interface",
  "Режим і межі кожної перевірки вказано в плані. Доступ із телефона вмикається в налаштуваннях.": "Review scope and mode in the audit plan. Enable phone access in Settings.",
  "Огляд безпеки": "Security overview",
  "Що перевіримо?": "What would you like to check?",
  "Windows, діагностика VPN, моніторинг витоків": "Windows, VPN diagnostics and breach monitoring",
  "Сайт": "Website",
  "HTTPS, сертифікат, заголовки, cookies": "HTTPS, certificate, headers and cookies",
  "Мій проєкт": "My project",
  "залежності, вразливості пакетів, секрети — лише читання": "Dependencies, vulnerable packages and secrets · read only",
  "Аудит Windows": "Windows audit",
  "захист Windows, оновлення, брандмауер, BitLocker": "Windows security, updates, firewall and BitLocker",
  "Пошта і домен": "Email and domain",
  "SPF, DKIM, DMARC, MX, DNSSEC — чи можна підробити ваш лист": "SPF, DKIM, DMARC, MX, DNSSEC and email spoofing",
  "Зразок звіту": "Sample report",
  "Наприклад:": "Try",
  "перевір мій сайт google.com": "check my website google.com",
  "перевір пошту lpnu.ua швидко": "check email lpnu.ua quickly",
  "що ти вмієш?": "what can you do?",
  "Повідомлення": "Message",
  "Напишіть, що перевірити — напр., «перевір мій сайт example.com глибоко»": "Describe the task, e.g. “check my website example.com”",
  "Надіслати": "Send",
  "Зараз нічого не перевіряється": "No audit in progress",
  "Почніть у розмові: напишіть адресу сайту чи домен — я покажу план і запущу перевірку після вашого «так».": "Enter your website or domain in Chat. Review the plan and confirm before starting.",
  "Зупинити": "Stop",
  "Перевірки": "Checks",
  "Мережеві запити (бюджет)": "Network request budget",
  "Що я роблю і чому це безпечно": "What Varta is checking and why",
  "Журнал подій": "Event log",
  "Результатів ще немає": "No results yet",
  "Запустіть перевірку в розмові або відкрийте попередню з «Історії».": "Start an audit in Chat or open a previous audit from History.",
  "Відкрити HTML-звіт": "Open HTML report",
  "Завантажити JSON": "Download JSON",
  "Склад залежностей у форматі CycloneDX — для Dependency-Track, Grype, Trivy": "CycloneDX software bill of materials for code audits",
  "Завантажити SARIF": "Download SARIF",
  "Додати відносні шляхи й номери рядків до SARIF": "Include relative file paths and line numbers in SARIF",
  "Що виправити першим": "What to fix first",
  "Рівень:": "Severity",
  "Доказ:": "Evidence",
  "Пояснення:": "Explanation",
  "Що вже добре": "What looks good",
  "Що не вдалося перевірити": "What could not be checked",
  "Безпечні активні перевірки чужих сайтів — лише за записаним дозволом власника.": "Active checks on third-party sites require recorded permission from the owner.",
  "Додати дозвіл": "Add permission",
  "Лист-запит": "Request letter",
  "Відповідь власника": "Owner’s response",
  "Межі дозволу": "Scope",
  "Закрити майстер": "Close wizard",
  "Складу лист українською й англійською: що буде і чого не буде зроблено, контакт для екстреної зупинки. Власнику достатньо відповісти «Дозволяю». Лист нікуди не надсилається — скопіюйте його у свою пошту.": "Draft a request in Ukrainian and English with a scope and an emergency contact. The owner can reply with their approval. Copy it to your email app to send it yourself.",
  "Ваше ім'я": "Your name",
  "Ваш контакт (пошта або телефон)": "Your email or phone",
  "Організація власника": "Owner’s organization",
  "Контакт для екстреної зупинки": "Emergency stop contact",
  "типово — ваш контакт": "defaults to your contact",
  "Цілі — кожна з нового рядка": "Targets, one per line",
  "Строк, днів": "Duration in days",
  "Інтенсивність": "Intensity",
  "глибоко": "deep",
  "максимально": "maximum",
  "Скласти лист": "Draft letter",
  "Вже маю відповідь власника": "I already have the owner’s reply",
  "Тема": "Subject",
  "Текст листа": "Letter",
  "Копіювати лист": "Copy letter",
  "Далі: відповідь власника": "Next · Owner’s response",
  "Вставте текст відповіді або додайте файл (.eml, .txt, .pdf, скриншот). Копію буде збережено в папці": "Paste the reply or attach a file (.eml, .txt, .pdf or screenshot). A copy will be saved in",
  "разом з її SHA-256.": "with its SHA-256 digest.",
  "Текст відповіді власника": "Owner’s response",
  "Наприклад: «Дозволяю» разом із цитатою вашого листа": "For example, “I approve” with the original request quoted",
  "або файл": "or file",
  "Назад": "Back",
  "Перевірити доказ": "Check evidence",
  "Далі: межі дозволу": "Next · Scope",
  "Хто дозволив: ім'я": "Name of approver",
  "Посада": "Job title",
  "Пошта": "Email",
  "Організація": "Organization",
  "Цілі — лише ці адреси, без масок": "Exact targets, no wildcards",
  "Діє з": "Valid from",
  "Діє по (включно)": "Valid through",
  "Максимальна інтенсивність": "Maximum intensity",
  "Виключення — не чіпати взагалі (по одному в рядку:": "Exclusions to avoid entirely, one per line (e.g.",
  "Хто проводить перевірку": "Auditor",
  "Підтверджую, що отримав цей дозвіл від власника і відповідаю за його правдивість. Програма не може перевірити справжність листа.": "I confirm that I received this permission from the owner and take responsibility for its authenticity. Varta cannot verify the authenticity of the letter.",
  "Зберегти дозвіл": "Save permission",
  "Без дозволу": "Without recorded permission",
  "Пасивні перевірки будь-якого публічного сайту — так, як бачить звичайний відвідувач.": "Passive checks of public sites as seen by a regular visitor.",
  "Цей комп'ютер:": "This computer",
  "і навчальний стенд": "and the training lab",
  "Приватна мережа (192.168.x.x, 10.x.x.x) — після одного короткого підтвердження «це моя мережа», яке записується в журнал.": "Private networks (192.168.x.x, 10.x.x.x) require a separate recorded confirmation that you own the network.",
  "Усна згода без запису не зараховується. Дозвіл діє лише на вказані адреси, дати й інтенсивність і не переноситься на інші цілі.": "Verbal consent alone is insufficient. Permission applies only to the specified targets, dates and intensity.",
  "Історія перевірок": "Audit history",
  "Порівнюємо з попереднім звітом для тих самих цілей. Якщо умову не перевірено повторно або бракує доказів, виправлення лишається непідтвердженим.": "Each report is compared with the previous report for the same targets. A fix stays unconfirmed if the condition was not checked again or evidence is missing.",
  "Світла, темна або як у системі.": "Light, dark or system theme.",
  "як у системі": "system",
  "світла": "light",
  "темна": "dark",
  "Мова": "Language",
  "Мова навігації, діагностики й роботи зі звітами. Вміст звіту та окремі інструменти залишаються українською.": "Navigation, diagnostics and report controls. Original report content and some tools remain in Ukrainian.",
  "Мова інтерфейсу": "Interface language",
  "Швидкість запитів": "Request rate",
  "Не більше": "Up to",
  "запитів на секунду на один сайт — це жорсткий ліміт у коді.": "requests per second per website. This limit is enforced by the application.",
  "Папка звітів": "Reports folder",
  "Закрити програму": "Quit application",
  "Зупиняє перевірки й вимикає інтерфейс. Те саме робить «Вийти» в іконці в треї.": "Stop checks and close the interface. You can also quit from the system tray.",
  "Онлайн-бази пакетів": "Online package databases",
  "Для перевірки папки проєкту. Без згоди програма не звертається туди взагалі: працює офлайн-знімок бази OSV (": "For project folders. Without consent Varta uses the local OSV snapshot (",
  ") або перевірка вразливостей пропускається. Надсилаються лише назви й версії пакетів — жодного коду і секретів.": ") or skips vulnerability checks. Only package names and versions are sent. Code and secrets stay local.",
  "Доступ з телефона": "Phone access",
  "Відкрити цей інтерфейс на телефоні в домашній Wi-Fi. Типово вимкнено; сканер однаково працює лише на цьому комп'ютері.": "Use this interface over your home Wi-Fi. Off by default. Checks run on this computer.",
  "Увімкнути": "Enable",
  "Під час першого ввімкнення Windows може запитати дозвіл у брандмауері — дозвольте лише для приватних (домашніх) мереж.": "Windows may request firewall access on first use. Allow access on private home networks only.",
  "На телефоні в тій самій Wi-Fi відкрийте": "On your phone, connect to the same Wi-Fi and open",
  "Введіть код": "Enter code",
  "Новий код": "New code",
  "Підтвердіть пристрій тут, звіривши контрольне число на обох екранах.": "Match the numbers on both screens and approve the device here.",
  "Підключені пристрої": "Connected devices",
  "Запобіжники": "Safety limits",
  "Потрібне посилання з терміналу": "Open the link from your terminal",
  "Інтерфейс захищено одноразовим токеном сесії. Запустіть": "This interface requires a session token. Run",
  "і відкрийте посилання, яке з'явиться в терміналі.": "and open the link shown in the terminal."
}));
  let lang = "uk";
  const bindings = [];
  function bind(value, put, element) {
    const key = value.trim().replace(/\s+/gu, " ");
    if (!strings.has(key)) return;
    const translation = element?.querySelector('#wz-subject')
      ? "Subject" : key === "Тема" ? "Theme" : strings.get(key);
    const en = value.replace(value.trim(), () => translation);
    bindings.push(() => put(lang === "en" ? en : value));
  }
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const node = walker.currentNode;
    bind(node.data, v => {node.data = v;}, node.parentElement);
  }
  for (const attr of ["aria-label","title","placeholder","data-label","data-example"]) {
    for (const el of document.querySelectorAll("[" + attr + "]")) {
      bind(el.getAttribute(attr), value => el.setAttribute(attr, value), el);
    }
  }
  function apply(next) {
    lang = next === "en" ? "en" : "uk";
    document.documentElement.lang = lang;
    document.getElementById("lang-select").value = lang;
    for (const update of bindings) update();
    for (const b of document.querySelectorAll(".nav nav button")) b.title = b.textContent.trim();
  }
  window.VartaLocale = {
    get lang() { return lang; }, apply,
    t:(uk,en) => lang === "en" ? en : uk,
  };
})();
