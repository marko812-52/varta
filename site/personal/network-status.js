/* Зведення на вимогу. У файлі й порівнянні лише відомі позначення та лічильники. */
(() => {
  "use strict";
  const known = (labels, key) => typeof key === "string" && Object.hasOwn(labels, key);
  const valid = n => Number.isInteger(n) && n >= 0 && n <= 65535;
  const bounded = (n, total) => valid(n) && (!valid(total) || n > total) ? "unknown" : n;

  window.VartaTools.networkStatus = (root, {el, button, api, lang}) => {
    if (typeof api !== "function") return () => {};
    const t = (uk, en) => lang === "en" ? en : uk;
    const errors = {
      busy:t("Перевірка вже триває. Повторіть за кілька секунд.",
        "A check is already in progress. Try again in a few seconds."),
      denied:t("Windows заборонила доступ до мережевих показників.",
        "Windows denied access to network information."),
      timeout:t("Windows не відповіла за 12 секунд. Спробуйте ще раз.",
        "Windows did not respond within 12 seconds. Try again."),
      unsupported:t("Перевірка доступна на ПК з Windows 10 або 11.",
        "This check is available on PCs running Windows 10 or 11."),
      version:t("Для цієї версії Windows перевірка недоступна.",
        "This check is unavailable on this version of Windows."),
      unknown:t("Не вдалося прочитати мережеві показники. Спробуйте ще раз.",
        "Could not read network information. Try again."),
    };
    const states = {
      unknown:t("невідомо", "unknown"), denied:t("немає доступу", "access denied"),
      timeout:t("час вичерпано", "timed out"), unsupported:t("недоступно", "unavailable"),
    };
    const routes = {
      ethernet:"Ethernet", wifi:"Wi-Fi", ppp:"PPP", tunnel:t("Тунель", "Tunnel"),
      other:t("Інший тип", "Other type"), tie:t("Однакові мінімальні метрики", "Tied lowest metrics"),
      none:t("Немає маршруту за замовчуванням", "No default route"),
    };
    const auth = {
      none:t("без автентифікації", "no authentication"), open:"Open", shared:"Shared Key",
      wpa:"WPA", wpa_psk:"WPA-PSK", wpa_none:"WPA-None", rsna:"RSNA", rsna_psk:"RSNA-PSK",
      wpa3_192:"WPA3 Enterprise 192", sae:"WPA3 SAE", owe:"OWE", wpa3:"WPA3 Enterprise",
    };
    const cipher = {
      none:t("без шифрування", "no encryption"), wep:"WEP", tkip:"TKIP", ccmp:"CCMP", gcmp:"GCMP",
      gcmp256:"GCMP-256", group:t("груповий ключ", "group key"),
    };
    const label = (labels, key) => known(labels, key) ? labels[key] :
      known(states, key) ? states[key] : states.unknown;
    const count = n => valid(n) ? String(n) : label(states, n);
    function routeKind(kind, total) {
      if (!valid(total)) return known(states, kind) ? kind : "unknown";
      if (!total) return kind === "none" ? kind : "unknown";
      if (kind === "none" || (kind === "tie" && total < 2)) return "unknown";
      return kind;
    }
    function route(kind, total) {
      const value = label(routes, kind);
      return valid(total) && total > 0 ? value + t(" · маршрутів ", " · routes ") + total : value;
    }
    function proxy(flags) {
      if (!valid(flags) || flags > 7) return label(states, flags);
      return [t("автовиявлення", "auto-detection"), t("сценарій PAC", "PAC script"),
        t("ручне налаштування", "manual configuration")]
        .filter((_, i) => flags & (1 << i)).join(", ") || t("не задано", "not configured");
    }
    function summarize(d) {
      const wifi = d.wifi_auth === "not_wifi" && d.wifi_cipher === "not_wifi" ?
        t("Основне з’єднання іншого типу", "The primary connection is not Wi-Fi") :
        [...new Set([label(auth, d.wifi_auth), label(cipher, d.wifi_cipher)])].join(" · ");
      const active = bounded(d.vpn_active, d.vpn_total);
      const split = bounded(d.vpn_split, active);
      const v4 = routeKind(d.route4, d.route4_count);
      const v6 = routeKind(d.route6, d.route6_count);
      const rows = [
        [t("Підключено VPN", "Connected VPN profiles"), count(active)],
        [t("Налаштовано VPN", "Configured VPN profiles"), count(d.vpn_total)],
        [t("Активні VPN з розділеним тунелюванням", "Connected profiles using split tunneling"), count(split)],
        [t("Активні інтерфейси типу Tunnel", "Active Tunnel interfaces"), count(bounded(d.tunnel_up, d.dns_total))],
        ["IPv4", route(v4, d.route4_count)],
        ["IPv6", route(v6, d.route6_count)],
        [t("Інтерфейси з DNS", "Interfaces with DNS"), valid(d.dns_total) ?
          count(bounded(d.dns_configured, d.dns_total)) + t(" із ", " of ") + count(d.dns_total) : label(states, d.dns_total)],
        [t("Проксі користувача", "User proxy settings"), proxy(d.proxy)],
        [t("Захист Wi-Fi", "Wi-Fi security"), wifi],
      ];
      const notes = [];
      if (valid(split) && split > 0) notes.push(t(
        "Є активний VPN з розділеним тунелюванням. Перевірте, які мережі має охоплювати його політика.",
        "A connected VPN profile uses split tunneling. Check which networks its policy should cover."));
      const types = ["wifi", "ethernet", "ppp", "tunnel"];
      if (types.includes(v4) && types.includes(v6) && v4 !== v6) notes.push(t(
        "IPv4 та IPv6 мають різні типи основного маршруту. Якщо очікуєте повний тунель, перевірте підтримку обох протоколів у клієнті VPN.",
        "IPv4 and IPv6 use different default interface types. If you expect a full tunnel, check that your VPN app supports both protocols."));
      if (["none", "wep", "tkip"].includes(d.wifi_cipher)) notes.push(t(
        "Windows повідомляє про відсутнє або застаріле шифрування Wi-Fi. За можливості перейдіть на довірену мережу з WPA2 (AES) або WPA3.",
        "Windows reports missing or outdated Wi-Fi encryption. If possible, switch to a trusted network using WPA2 (AES) or WPA3."));
      return {rows, notes};
    }

    const heading = t("Стан мережі Windows", "Windows network status");
    const scope = t("Спільні профілі та сторонні клієнти можуть не враховуватися. Інтерфейси Tunnel використовують різні технології, зокрема й без VPN.",
      "Shared profiles and third-party VPN apps may be missing. A Tunnel interface can also be used without a VPN.");
    const routing = t("Показано тип інтерфейсу з найменшою сумою метрик для /0. Конкретний застосунок може використовувати інший маршрут, зокрема через точніші правила.",
      "The default route uses the lowest combined /0 route and interface metrics. An app can use a different path, for example through a more specific route.");
    const dns = t("DNS враховано на активних інтерфейсах, крім loopback. Застосунки можуть ігнорувати налаштування проксі WinINet. Захист Wi-Fi доступний лише для основного з’єднання Windows.",
      "DNS counts cover active interfaces except loopback. Apps may ignore WinINet proxy settings. Wi-Fi security is available only for the primary Windows connection.");
    const limits = t("Цей знімок не перевіряє витоки IP чи DNS і не підтверджує захист усього трафіку.",
      "This snapshot cannot detect IP or DNS leaks or confirm that the VPN covers all traffic.");
    const unchanged = t("Показники без змін", "No changes in reported values");
    const changesNote = t("Порівнюються також зміни доступності даних. Невідомий стан не означає нуль.",
      "The comparison includes data availability. An unknown value does not mean zero.");
    let disposed = false, previous = null;
    const note = text => el("p", {className:"note"}, text);
    const status = el("p", {className:"status", role:"status"});
    const output = el("div", {className:"stack", hidden:true});
    const check = button(t("Перевірити мережу Windows", "Check Windows network"), run, "primary");
    const panel = el("section", {className:"panel stack network-status"},
      el("h3", {}, heading),
      note(t("Порівняйте показники до й після підключення VPN. Локальне читання без зовнішніх запитів. Історія зникає, коли ви закриваєте інструмент.",
        "Compare the network before and after connecting your VPN. Varta reads local settings without external requests. Closing this tool clears its history.")),
      el("div", {className:"actions"}, check), status, output);
    root.append(panel);

    function download(rows, notes, changes) {
      if (disposed || check.disabled || output.hidden) return;
      const lines = ["Varta · " + heading];
      if (changes) {
        lines.push("", t("Попередній вимір → поточний", "Previous check → current check"),
          ...(changes.length ? changes : [unchanged]), changesNote);
      }
      lines.push("", t("Поточні показники", "Current values"), ...rows.map(pair => pair.join(" · ")));
      if (notes.length) lines.push("", t("Варто перевірити", "What to review"), ...notes);
      lines.push("", t("Межі перевірки", "Limitations"), limits, scope, routing, dns);
      try {
        const href = URL.createObjectURL(new Blob([lines.join("\r\n") + "\r\n"], {type:"text/plain;charset=utf-8"}));
        try { el("a", {href, download:"varta-network.txt"}).click(); }
        finally { setTimeout(() => URL.revokeObjectURL(href), 5000); }
      } catch {
        status.textContent = t("Не вдалося підготувати файл. Спробуйте ще раз.",
          "Could not prepare the file. Try again.");
      }
    }

    function render(data) {
      const {rows, notes} = summarize(data);
      const cell = ([title, value]) => el("div", {}, note(title), el("strong", {}, value));
      const changes = previous && rows.flatMap(([title, value], index) => {
        const before = previous.rows[index][1];
        return before !== value ? [title + " · " + before + " → " + value] : [];
      });
      const time = new Date().toLocaleTimeString(t("uk-UA", "en-GB"));
      output.replaceChildren(
        el("div", {className:"actions"},
          button(t("Завантажити TXT", "Download TXT"), () => download(rows, notes, changes))),
        note(t("Файл містить показники й зміни без адрес, імен та часу. Перевірте його перед передаванням.",
          "The file lists values and changes without addresses, names or timestamps. Review it before sharing.")),
        changes && el("div", {className:"stack"},
          el("strong", {}, (changes.length ? t("Зміни від ", "Changes since ") : unchanged + t(" від ", " since ")) + previous.time),
          changes.length ? el("ul", {}, changes.map(text => el("li", {}, text))) : null,
          note(changesNote)),
        ...notes.map(text => el("p", {className:"warn"}, text)),
        el("h4", {}, t("VPN Windows · поточний користувач", "Windows VPN · current user")),
        el("div", {className:"columns"}, rows.slice(0, 4).map(cell)),
        note(scope),
        el("h4", {}, t("Маршрути за замовчуванням", "Default routes")),
        el("div", {className:"columns"}, rows.slice(4, 6).map(cell)),
        note(routing),
        el("details", {}, el("summary", {}, t("DNS, проксі та Wi-Fi", "DNS, proxy and Wi-Fi")),
          el("div", {className:"columns"}, rows.slice(6).map(cell)),
          note(dns)),
        note(limits));
      output.hidden = false;
      previous = {time, rows};
      status.textContent = t("Оновлено о ", "Updated at ") + time;
      check.textContent = t("Перевірити ще раз", "Check again");
    }

    async function run() {
      if (disposed || check.disabled) return;
      check.disabled = true;
      output.hidden = true;
      output.replaceChildren();
      status.textContent = t("Читаємо параметри Windows…", "Reading Windows settings…");
      let data;
      try { data = await api("/api/personal/network-status", {method:"POST"}); }
      catch { data = null; }
      if (disposed) return;
      check.disabled = false;
      if (data?.system !== "windows" ||
          !["vpn_total", "dns_total", "route4", "route6", "wifi_auth", "proxy"].some(key => Object.hasOwn(data, key))) {
        status.textContent = known(errors, data?.system) ? errors[data.system] : errors.unknown;
        return;
      }
      render(data);
    }

    return () => {
      disposed = true;
      previous = null;
      check.onclick = null;
      output.replaceChildren();
      panel.remove();
    };
  };
})();
