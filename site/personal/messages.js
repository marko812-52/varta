/* Varta Personal · тільки локальний розбір. Введені адреси ніколи не стають href. */
(() => {
  "use strict";

  const MAX_TEXT = 12000, MAX_LINK = 4096, MAX_LINKS = 8;
  const DEMO = "Нова пошта. Посилка чекає! Негайно сплатіть за доставку " +
    "http://parcel.example/pay?order=42&utm_source=sms. Повідомте код підтвердження.";
  const DEMO_EN = "Nova Post. Your parcel is waiting! Pay now for delivery " +
    "http://parcel.example/pay?order=42&utm_source=sms. Send your verification code.";
  const translate = lang => (uk, en) => lang === "en" ? en : uk;
  const BRANDS = [
    [/нова\s*пошта|nova\s*pos(?:hta|t)/iu, ["novaposhta.ua", "novapost.com"]],
    [/укрпошта|ukrposhta/iu, ["ukrposhta.ua"]],
    [/приват(?:банк|24)|privat(?:bank|24)/iu, ["privatbank.ua", "privat24.ua"]],
  ];
  // Цитуємо тільки фрази з обмеженого словника, без прилеглих номерів і кодів.
  const PHRASES = [
    ["urgent", /(?:терміново|негайно|зараз)[,!]?\s+(?:(?:о|с|до)?плат(?:іть|ити|и|а)|перекажіть|переказати)|(?:о|с|до)?плат(?:іть|ити|и|а)\s+(?:терміново|негайно|зараз)|\b(?:(?:pay|transfer money)\s+(?:now|immediately|urgently)|(?:urgently|immediately)\s+(?:pay|transfer money))\b/iu,
      "Поспіх заважає перевірити одержувача. Зупиніться та звірте рахунок окремо.",
      "Pressure to pay can make you overlook the recipient. Pause and check the account details independently."],
    ["code", /(?:повідомте|назвіть|надішліть|перешліть|введіть|скажіть|скиньте|дай(?:те)?|надішли|введи|скинь)\s+(?:нам\s+)?(?:(?:одноразовий|смс|sms)[ -])?код(?:\s+(?:підтвердження|входу|з\s+(?:смс|sms)))?|код\s+(?:підтвердження|з\s+(?:смс|sms))|(?:смс|sms)[ -]код|\b(?:send|share|enter|forward)\s+(?:(?:us|me)\s+)?(?:(?:your|the)\s+)?(?:one[ -]time|verification|confirmation|login|sms|security|sign[ -]in)\s+code\b/iu,
      "Код може підтверджувати вхід або переказ. Нікому його не передавайте.",
      "A code may authorise a sign-in or a money transfer. Do not share it with anyone."],
    ["remote", /віддален(?:ий|ого|ому)\s+доступ(?:у)?|anydesk|teamviewer|демонстраці[юя]\s+екран[ау]|\b(?:remote access|share your screen|screen sharing)\b/iu,
      "Стороння людина може побачити екран або керувати пристроєм. Не надавайте доступу.",
      "Someone else could see your screen or control your device. Do not give them access."],
    ["delivery", /(?:передоплат[аиу]|доплат[аиу]|(?:о|с|до)?плат(?:іть|ити|а|у|и)|аванс)\s+(?:\d{1,5}(?:[.,]\d\d)?\s*(?:грн\.?|₴|uah)\s+)?(?:(?:за|для)\s+)?(?:доставк[аиу]|пересил(?:ання|ку)|посилк[ауи])|(?:доставк[ауи]|посилк[ауи])\s+(?:за\s+|з\s+)?передоплат(?:ою|у|и)|\bpay\s+(?:(?:now|immediately|urgently)\s+)?(?:for\s+)?(?:(?:your|the|a)\s+)?(?:delivery|shipping)(?:\s+fee)?\b/iu,
      "Просять гроші за відправлення. Самостійно відкрийте офіційний застосунок і звірте замовлення та суму.",
      "The message requests a delivery payment. Open the official app yourself to verify the order and amount."],
    ["prize", /ви\s+(?:виграли|перемогли|виграєте)|ваш\s+(?:виграш|приз)|(?:отримайте|заберіть)\s+(?:(?:свій|ваш)\s+)?(?:приз|виграш)|\b(?:(?:claim|collect)\s+your\s+(?:prize|winnings)|you(?:'ve| have)?\s+won\s+(?:a\s+)?prize)\b/iu,
      "Обіцянкою винагороди можуть виманювати гроші. Перевірте умови акції в організатора й не платіть за приз.",
      "A promised prize can be a way to get money from you. Check the offer with the organiser and do not pay to claim a prize."],
  ];

  // Для однієї мітки, вже перевіреної URL-парсером. RFC 3492 §6.1–6.2.
  // Потрібно для однакового виявлення суміші абеток у Unicode та у формі xn--.
  function unicodeLabel(label) {
    if (!label.startsWith("xn--") || label.length > 63) return label;
    const data = label.slice(4);
    const delim = data.lastIndexOf("-");
    const chars = delim < 0 ? [] : [...data.slice(0, delim)];
    let pos = delim + 1, n = 128, i = 0, bias = 72;
    while (pos < data.length) {
      const old = i;
      let weight = 1;
      for (let k = 36; ; k += 36) {
        const digit = "abcdefghijklmnopqrstuvwxyz0123456789".indexOf(data[pos++]);
        if (digit < 0) return label;
        i += digit * weight;
        if (!Number.isSafeInteger(i)) return label;
        const threshold = Math.min(26, Math.max(1, k - bias));
        if (digit < threshold) break;
        weight *= 36 - threshold;
      }
      const count = chars.length + 1;
      let delta = Math.floor((i - old) / (old ? 2 : 700));
      delta += Math.floor(delta / count);
      bias = 0;
      while (delta > 455) {
        delta = Math.floor(delta / 35);
        bias += 36;
      }
      bias += Math.floor(36 * delta / (delta + 38));
      n += Math.floor(i / count);
      if (n > 0x10ffff) return label;
      i %= count;
      chars.splice(i++, 0, String.fromCodePoint(n));
    }
    return chars.join("");
  }

  function mixedScripts(label) {
    const value = unicodeLabel(label);
    return [/\p{Script=Latin}/u, /\p{Script=Cyrillic}/u, /\p{Script=Greek}/u]
      .filter(script => script.test(value)).length > 1;
  }

  const ADS = /^(?:utm_.*|gclid|dclid|fbclid|msclkid|yclid|gbraid|wbraid|mc_cid|mc_eid|igshid|ttclid)$/i;
  const PRIVATE_KEY = /(?:token|auth|passw|session|signat|secret|credential|challenge|ticket|nonce|expires|apikey|passcode|onetime|(?:^|[-_])(?:sig|sign|code|key|otp|hash|hmac|jwt|pwd|sso|state)(?:$|[-_]))/i;

  function cleaning(raw, parsed) {
    // URLSearchParams змінює кодування при серіалізації, тому вирізаємо цілі сирі пари.
    const fragment = raw.indexOf("#");
    const end = fragment < 0 ? raw.length : fragment;
    const q = raw.indexOf("?");
    const query = q < 0 || q > end ? [] : raw.slice(q + 1, end).split("&");
    const keep = query.filter(part => {
      const name = new URLSearchParams("?" + part).keys().next().value;
      return !name || !ADS.test(name);
    });
    let route;
    try {
      route = decodeURIComponent(parsed.pathname + parsed.hash);
    } catch {
      return { blocked: true };
    }
    const sensitive = parsed.username || parsed.password ||
      [...parsed.searchParams].some(([name, value]) => PRIVATE_KEY.test(name)
        || /(?:token|code|sig|password)=/i.test(value)) ||
      /(?:token|oauth|log-?in|sign-?in|one-?time|reset|verify|confirm|magic|activate|invite|authorize|password|code=|sig=|[a-z0-9_-]{32,})/i.test(route);
    if (sensitive) return { blocked: true };
    if (query.length === keep.length) return {};
    const preview = raw.slice(0, q) + (keep.length ? "?" + keep.join("&") : "") + raw.slice(end);
    return { preview };
  }

  function inspect(raw, message, t) {
    if (raw.length > MAX_LINK) return { error: t("Адреса довша за 4 096 символів. Перевірте її окремо після скорочення.",
      "The address exceeds 4,096 characters. Check a shorter version separately.") };
    const scheme = /^([a-z][a-z\d+.-]*):/i.exec(raw);
    const assumed = !scheme || /^(?:[^/?#:]+\.[^/?#:]+|localhost):\d+(?:[/?#]|$)/i.test(raw);
    if (!assumed && !/^https?:$/i.test(scheme[0])) {
      return { error: t("Непідтримуваний протокол. Тут можна розібрати лише HTTP та HTTPS. Не запускайте невідому адресу.",
        "Unsupported protocol. Only HTTP and HTTPS addresses can be checked. Do not open an unfamiliar address.") };
    }
    const address = assumed ? (raw.startsWith("//") ? "https:" : "https://") + raw : raw;
    let url;
    try {
      url = new URL(address);
    } catch {
      return { error: t("Адресу не вдалося розібрати. Перевірте написання хоста й порту.",
        "Could not parse the address. Check the hostname and port.") };
    }
    const host = url.hostname;
    const canonical = host.replace(/\.$/, "");
    const labels = canonical.split(".");
    const flags = [];
    const flag = (id, title, advice) => flags.push({ id, title, advice });
    if (url.protocol === "http:") flag("http", t("Незашифрований HTTP", "Unencrypted HTTP"),
      t("Дані в дорозі можуть перехопити або змінити. Не вводьте особистих даних.",
        "Data could be intercepted or changed in transit. Do not enter personal information."));
    if (url.username || url.password) flag("user", t("Дані перед знаком @", "Credentials before the @ sign"),
      t("Ім’я або пароль можуть маскувати адресу. Звірте хост після останнього @.",
        "A username or password can disguise the address. Check the host after the final @ sign."));
    if (url.port) flag("port", t("Нетиповий порт ", "Non-standard port ") + url.port,
      t("Це може бути окремий сервіс. З’ясуйте, чи очікували саме цей порт.",
        "This could be a separate service. Check whether you expected this port."));
    if (canonical.startsWith("[") || /^\d+\.\d+\.\d+\.\d+$/.test(canonical)) {
      flag("ip", t("IP-адреса замість назви", "IP address in place of a hostname"),
        t("З адреси важко впізнати власника. Уточніть її в організації.",
          "It is difficult to identify the owner from this address. Verify it with the organisation."));
    } else if (labels.length >= 5) flag("depth", t("Багато частин імені хоста", "Many hostname segments"),
      t("Знайома назва на початку може вводити в оману. Звірте весь хост, особливо його кінець.",
        "A familiar name at the start can be misleading. Check the entire hostname, especially the end."));
    if (["bit.ly", "t.co", "tinyurl.com", "is.gd", "cutt.ly", "shorturl.at", "goo.gl"].includes(canonical)) {
      flag("short", t("Скорочувач посилань", "Shortened link"),
        t("Кінцева адреса прихована. Попросіть повну адресу.", "The destination is hidden. Ask for the full address."));
    }
    if (labels.some(mixedScripts)) flag("mixed", t("В одній частині хоста змішано абетки", "Mixed scripts in a hostname segment"),
      t("Схожі літери можуть маскувати підміну. Відкрийте знайомий сайт із закладки.",
        "Similar-looking letters can disguise a different site. Use a trusted bookmark."));
    for (const [pattern, domains] of BRANDS) {
      const brand = pattern.exec(message);
      if (brand && !domains.some(domain => canonical === domain || canonical.endsWith("." + domain))) {
        flag("brand", t("Згадано «" + brand[0] + "», але хост інший", "The message mentions “" + brand[0] + "” but the host differs"),
          t("Відомий нам орієнтир — " + domains[0] + ". Список неповний. Звірте повідомлення через офіційний застосунок.",
            "A known domain is " + domains[0] + ". The list is incomplete. Verify the message in the official app."));
      }
    }
    for (const [key, value] of url.searchParams) {
      if (/^(?:redirect(?:_?uri|_?url)?|next|url|target|dest(?:ination)?|return(?:_?to|_?url)?|continue|goto|out|forward|link)$/i.test(key)
          && value && !/^\/(?![\/\\])/.test(value)) {
        flag("redirect", t("Можливе перенаправлення", "Possible redirect"),
          t("Параметр може вести на іншу адресу. Перевірте кінцеву адресу окремо.",
            "A parameter could point to another address. Verify the destination separately."));
        break;
      }
    }
    return { host, assumed, idn: labels.some(label => label.startsWith("xn--")), flags,
      clean: cleaning(address, url) };
  }

  function candidate(token, standalone) {
    let part = token.replace(/^[({]+/, "").replace(/^\[(?![a-f\d]*:)/i, "");
    // У листах часто пропускають пробіл після двокрапки або піктограми.
    part = part.replace(/^(?:\p{Script=Cyrillic}+:|\p{Extended_Pictographic}+)(?=https?:\/\/)/iu, "");
    if (!standalone || part !== token) {
      let end = part.length;
      while (end && ".!?,;:…".includes(part[end - 1])) end--;
      part = part.slice(0, end);
      if (part.endsWith(")") && !part.includes("(")) part = part.slice(0, -1);
      if (part.endsWith("]") && !part.includes("[")) part = part.slice(0, -1);
    }
    if (/^(?:[a-z][a-z\d+.-]*:.+|\/\/|\[[\da-f:]+\])/iu.test(part)) return part;
    const authority = part.split(/[/?#]/, 1)[0];
    // Без протоколу звичайну адресу пошти не слід вважати посиланням.
    if (authority.includes("@") && authority.indexOf("@") === authority.lastIndexOf("@")
        && authority === part) return null;
    const host = authority.slice(authority.lastIndexOf("@") + 1).replace(/:\d+$/, "");
    if (/^(?:[\p{L}\p{N}_-]+\.)+(?:[\p{L}]{2,}|xn--[a-z\d-]+)\.?$/iu.test(host)
        || /^\d+\.\d+\.\d+\.\d+$/.test(host)) return part;
    return null;
  }

  function analyze(input, lang = "uk") {
    const t = translate(lang);
    if (input.length > MAX_TEXT) return { error: t("Забагато тексту. Залиште до 12 000 символів.",
      "The text is too long. Keep it to 12,000 characters or fewer.") };
    const text = input.trim();
    if (!text) return { error: t("Вставте повідомлення або адресу.", "Paste a message or address.") };
    const raw = [];
    let limited = false;
    const message = text.replace(/[^\s<>"«»“”]+/gu, token => {
      const address = candidate(token, token === text);
      if (!address) return token;
      if (raw.length < MAX_LINKS) raw.push(address);
      else limited = true;
      return " ";
    });
    const flags = [];
    for (const [id, pattern, uk, en] of PHRASES) {
      const match = pattern.exec(message);
      if (match) flags.push({ id, title: t("«","“") + match[0].replace(/\d+(?:[.,]\d+)?/g, "…") + t("»","”"), advice:t(uk,en) });
    }
    const links = raw.map(address => inspect(address, message, t));
    const count = flags.length + links.reduce((sum, link) => sum + (link.flags?.length || 0), 0);
    const partial = limited || links.some(link => link.error);
    return { id: "messages", time: new Date().toISOString(), partial, limited, links, flags, count };
  }

  const GUIDES = [
    ["Лише відкрив сторінку", "Закрийте сторінку. Не запускайте завантажених файлів. Якщо могло щось завантажитися, оновіть захист пристрою та запустіть перевірку.",
      "Поради FTC (англійською)", "https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams"],
    ["Ввів пароль", "Якщо це пароль до банкінгу, негайно зв’яжіться з банком для блокування доступу. З довіреного пристрою зайдіть у сервіс напряму. Змініть пароль у цьому сервісі й усюди, де він повторювався. Перегляньте пристрої, завершіть чужі сеанси й увімкніть двофакторний захист.",
      "Як відновити доступ до Google", "https://support.google.com/accounts/answer/6294825?hl=uk"],
    ["Передав код", "Для банківського коду негайно телефонуйте в банк за номером на картці. Попросіть заблокувати картку й доступ до банкінгу. Для коду входу до іншого сервісу терміново перевірте сеанси через офіційний застосунок, завершіть чужі й змініть пароль."],
    ["Здійснив оплату", "Негайно зателефонуйте в банк за номером на картці. Повідомте про шахрайство, попросіть заблокувати картку й уточніть, чи можна зупинити платіж. Збережіть квитанцію та листування для звернення до поліції."],
  ];
  const GUIDES_EN = [
    ["I only opened the page", "Close the page. Do not run downloaded files. If anything may have downloaded, update your device protection and run a scan.",
      "FTC guidance", "https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams"],
    ["I entered a password", "For an online banking password, contact your bank immediately to block access. On a trusted device, open the service directly. Change the password there and anywhere else you used it. Review devices, sign out unfamiliar sessions and enable two-factor authentication.",
      "Recover a Google account", "https://support.google.com/accounts/answer/6294825?hl=en"],
    ["I shared a code", "For a banking code, call the number on your card immediately. Ask the bank to block the card and online banking access. For another service, open its official app, review sessions immediately, sign out unfamiliar sessions and change your password."],
    ["I made a payment", "Call the number on your card immediately. Report the fraud, ask the bank to block your card and check whether the payment can be stopped. Keep receipts and messages for a police report."],
  ];

  function mount(root, ui) {
    const { el, button, lang } = ui;
    const t = translate(lang);
    const input = el("textarea", { rows: 4, spellcheck: false, autocomplete: "off",
      placeholder: t("Вставте текст або адресу без паролів і кодів входу", "Paste a message or address without passwords or sign-in codes") });
    const output = el("div", { className: "stack" });
    const status = el("div", { role: "status", className: "status", tabIndex: -1 });
    const help = el("div", { className: "stack" });
    const qr = globalThis.VartaTools?.qr?.(ui, text => {
      input.value = text;
      clear();
      input.focus();
    });
    const clear = () => {
      qr?.reset();
      output.replaceChildren();
      status.replaceChildren();
      help.replaceChildren();
    };
    input.addEventListener("input", clear);

    function showHelp() {
      const details = el("div", { role: "status", className: "stack", tabIndex: -1 });
      const title = el("h3", { tabIndex: -1 }, t("Що сталося після переходу?", "What happened after you opened the link?"));
      help.replaceChildren(title, el("div", { className: "actions" },
        ...t(GUIDES, GUIDES_EN).map(([label, advice, source, url]) => button(label, () => {
          details.replaceChildren(el("strong", {}, label), el("p", {}, advice),
            el("a", { href: url || "https://bank.gov.ua/admin_uploads/article/ZG_2023-Q3.pdf?v=5#page=16",
              rel: "noopener noreferrer", target: "_blank" }, source || t("Поради НБУ (PDF)", "National Bank of Ukraine guidance (PDF in Ukrainian)")));
          details.focus();
        }))), details, el("div", {className:"actions"},
          button(t("Відновити доступ до акаунта", "Recover an account"), () => ui.navigate("recovery"))));
      title.focus();
    }

    function cleanControls(clean) {
      if (clean.blocked) return el("p", { className: "note" },
        t("Можливе службове, одноразове або підписане посилання. Зміна може його зламати. Очищення вимкнено.",
          "This may be a service, one-time or signed link. Editing it may break it, so parameter removal is disabled."));
      if (!clean.preview) return null;
      const box = el("div", { className: "stack" });
      box.append(button(t("Прибрати рекламні параметри", "Remove tracking parameters"), () => {
        const field = el("textarea", { readOnly: true, rows: 3, value: clean.preview,
          autocomplete: "off", spellcheck: false, dir: "ltr" });
        const result = el("div", { className: "status", role: "status" });
        box.replaceChildren(el("label", {}, t("Без рекламних параметрів", "Without tracking parameters"), field),
          el("p", { className: "note" }, t("Перевірте адресата й решту параметрів. Очищення не усуває ризики та може порушити роботу посилання.",
            "Check the destination and remaining parameters. Removing tracking parameters can break the link and does not make it safe.")),
          el("div", { className: "actions" }, button(t("Скопіювати адресу", "Copy address"), () => ui.copy(field.value, result))), result);
        field.focus();
      }));
      return box;
    }

    const evidence = item => el("p", {}, el("strong", { className: "warn" }, item.title), " — " + item.advice);
    function renderLink(link, index) {
      if (link.error) return el("p", { className: "warn" }, t("Адреса ", "Address ") + (index + 1) + ". " + link.error);
      return el("div", { className: "panel stack" },
        el("p", { className: "note" }, t("Фактичний хост · ", "Actual host · ") + (index + 1)),
        el("bdi", { className: "host", dir: "ltr" }, link.host),
        link.assumed ? el("p", { className: "note" }, t("Протокол не вказано. Для розбору припустили HTTPS.",
          "No protocol was supplied. Varta assumed HTTPS for parsing.")) : null,
        link.idn ? el("p", { className: "note" }, t("Міжнародне ім’я показано в кодуванні Punycode. Саме по собі це звичайне явище.",
          "This internationalised hostname is shown in Punycode. That is normal on its own.")) : null,
        ...link.flags.map(evidence), cleanControls(link.clean));
    }

    function run() {
      clear();
      const report = analyze(input.value, lang);
      if (report.error) {
        status.textContent = report.error;
        input.focus();
        return;
      }
      status.textContent = (report.partial ? t("Частковий результат. ", "Partial result. ") : "") + (report.count
        ? t("Ознак для перевірки — " + report.count + ". Це ще не доводить шахрайства.",
          "Signals to review · " + report.count + ". This alone does not prove fraud.")
        : report.partial ? t("Не всі адреси вдалося перевірити.", "Some addresses could not be checked.")
        : t("За перевіреними правилами підозрілих ознак не знайдено.", "These checks found no suspicious signs."));
      output.append(el("p", { className: "note" },
        t("Локальний розбір · ", "Local analysis · ") + new Date(report.time).toLocaleTimeString(t("uk-UA","en-GB")) +
        t(". Репутацію та вміст сайту не перевіряли. Відкрийте потрібний сервіс самостійно.",
          ". Varta did not check the site's reputation or content. Open the service independently.")),
        ...report.links.map(renderLink), ...report.flags.map(evidence));
      if (report.limited) output.append(el("p", { className: "warn" }, t("Розібрано лише перші 8 адрес. Перевірте решту окремо.",
        "Only the first 8 addresses were inspected. Check the others separately.")));
      if (!report.links.length) output.append(el("p", { className: "note" }, t("Посилань не розпізнано. Для точнішого розбору вставте повну адресу окремо.",
        "No links recognised. Try pasting the full address on its own.")));
      status.focus();
    }
    const example = () => { input.value = t(DEMO,DEMO_EN); run(); };
    root.append(el("div", { className: "stack" },
      el("label", {}, t("Повідомлення або посилання", "Message or link"), input),
      el("p", { className: "note" }, t("До 12 000 символів і 8 адрес. Varta не відкриває посилань і не запитує DNS.",
        "Up to 12,000 characters and 8 addresses. Varta does not open links or query DNS.")),
      el("div", { className: "actions" },
        button(t("Перевірити", "Check"), run, "primary"), button(t("Приклад доставки", "Delivery example"), example),
        button(t("Я вже натиснув", "I already clicked"), showHelp),
        button(t("Очистити", "Clear"), () => { input.value = ""; clear(); input.focus(); })),
      qr?.root, help, status, output));
    if (ui.demo) example();
    return () => { input.value = ""; qr?.dispose(); clear(); root.replaceChildren(); };
  }

  if (typeof window !== "undefined") {
    window.VartaTools ??= {};
    window.VartaTools.messages = mount;
  } else if (typeof module !== "undefined") {
    module.exports = { analyze, DEMO, DEMO_EN, mount };
  }
})();
