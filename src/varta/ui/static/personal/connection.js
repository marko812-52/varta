(() => {
  "use strict";
  window.VartaTools.connection = (root, {el, button, api, lang}) => {
    const t = (uk, en) => lang === "en" ? en : uk;
    const now = () => new Date().toLocaleTimeString(t("uk-UA", "en-GB"));
    const unknown = t("Невідомо", "Unknown");
    const info = el("div", {className:"stack", role:"status"});
    const system = el("div", {className:"stack", role:"status"});
    let active = true;
    function row(label, value, note) {
      return el("div", {className:"panel"}, el("strong", {}, label + " · " + value),
        el("p", {className:"note"}, note));
    }
    function update() {
      if (!active) return;
      const protocol = location.protocol;
      const host = location.hostname.replace(/\.$/, "");
      const local = /^(localhost|127(?:\.\d+){3}|\[::1\])$/i.test(host) || host.endsWith(".localhost");
      const context = window.isSecureContext;
      const online = navigator.onLine;
      const embedded = window !== window.top || !!window.chrome?.webview;
      const page = protocol === "file:" ? t("Локальний файл", "Local file") :
        (protocol.slice(0,-1).toUpperCase() || unknown) + (local ? t(" · цей пристрій", " · this device") : "");
      const security = protocol === "https:" ? t(
        "Сторінку відкрито через HTTPS. Це не оцінка Wi-Fi чи надійності сайту.",
        "This page uses HTTPS. This does not assess Wi-Fi security or the site's trustworthiness.") :
        local || protocol === "file:" ? t(
          "Відкрито локально. Захист інтернет-з’єднання тут не видно.",
          "Opened locally. This view cannot assess your internet connection's security.") :
          t("HTTPS не підтверджено. Не вводьте чутливі дані.",
            "HTTPS could not be confirmed. Avoid entering sensitive information.");
      info.replaceChildren(
        el("strong", {}, t("Дані браузера · ", "Browser status · ") + now()),
        row(t("Сторінка", "Page"), page, (embedded ? t("Вбудований перегляд. ", "Embedded view. ") : "") + security),
        row(t("Захищений контекст", "Secure context"),
          context === undefined ? unknown : context ? t("Так", "Yes") : t("Ні", "No"),
          t("Браузер може дозволити захищені функції навіть локально без HTTPS.",
            "The browser may allow secure features on local pages even without HTTPS.")),
        row(t("Мережа", "Network"), online === undefined ? unknown :
          online ? t("Ймовірно доступна", "Likely online") : t("Офлайн", "Offline"),
          t("Це стан за даними браузера. Varta не перевіряє доступ до інтернету зовнішнім запитом.",
            "The browser reports this status. Varta sends no external request to check internet access.")));
    }
    update();
    root.append(el("div", {className:"actions"}, button(t("Оновити", "Refresh"), update)), info);
    if (typeof api === "function") {
      const kinds = {ethernet:"Ethernet", wifi:"Wi-Fi", virtual:t("Віртуальний адаптер", "Virtual adapter")};
      const categories = {Private:t("Приватний", "Private"), Public:t("Загальнодоступний", "Public"),
        Domain:t("Доменний", "Domain")};
      const firewall = {True:t("увімкнено", "on"), False:t("вимкнено", "off")};
      const name = (map, value) => typeof value === "string" && Object.hasOwn(map, value) ?
        map[value] : t("невідомо", "unknown");
      const read = button(t("Перевірити Windows", "Check Windows"), async () => {
        if (!active || read.disabled) return;
        read.disabled = true;
        system.textContent = t("Читаємо профілі Windows…", "Reading Windows profiles…");
        let profiles;
        try { profiles = await api("/api/personal/network", {method:"POST"}); }
        catch { profiles = []; }
        if (!active) return;
        read.disabled = false;
        system.replaceChildren(el("strong", {}, "Windows · " + now()));
        if (!Array.isArray(profiles) || !profiles.length || profiles.length > 64 ||
            !profiles.every(p => p && typeof p === "object" && !Array.isArray(p))) {
          system.append(t(
            "Невідомо. Потрібна Windows із доступними мережевими профілями та правами на їх читання. Спробуйте ще раз.",
            "Unknown. Windows network profiles and permission to read them are required. Try again."));
          return;
        }
        for (const [i, p] of profiles.entries()) {
          const state = typeof p.profile === "string" && Object.hasOwn(categories, p.profile) ?
            p.firewall : "unknown";
          system.append(row(t("Підключення ", "Connection ") + (i + 1), name(kinds, p.kind),
            t("Профіль — ", "Profile — ") + name(categories, p.profile) +
            t(". Брандмауер Microsoft Defender — ", ". Microsoft Defender Firewall — ") + name(firewall, state) + "." +
            (state === "False" ? t(" Перевірте захист у розділі «Безпека у Windows» або з адміністратором.",
              " Review protection in Windows Security or contact your administrator.") : "")));
        }
      });
      root.append(el("h3", {}, t("Профілі мережі та брандмауер", "Network profiles and firewall")),
        t("Лише читання на цьому ПК. Профіль не показує, яким маршрутом іде ваш трафік.",
          "This read-only check runs on this PC. A network profile does not show which route your traffic takes."),
        el("div", {className:"actions"}, read), system);
    } else {
      root.append(row(t("Профіль і брандмауер", "Profile and firewall"),
        t("Потрібна настільна версія", "Desktop app required"),
        t("Перевірку можна запустити на ПК з Windows.", "Run this check on a Windows PC.")));
    }
    root.append(el("p", {className:"note"}, t(
      "У готелі чи кафе уточніть назву Wi-Fi у персоналу, вимкніть спільний доступ до файлів. Для важливих операцій оберіть власну мережу. Вдома перегляньте доступ до маршрутизатора й оновлення.",
      "At a hotel or café, confirm the Wi-Fi name with staff and turn off file sharing. Use your own network for sensitive tasks. At home, review router access and updates.")));
    for (const type of ["online", "offline", "pageshow"]) addEventListener(type, update);
    return () => {
      active = false;
      for (const type of ["online", "offline", "pageshow"]) removeEventListener(type, update);
    };
  };

  window.VartaTools.plan = (root, {el, button, api, session, lang}) => {
    const files = window.VartaPlanFiles;
    const {localDate} = files;
    const tasks = files.tasksFor(lang);
    const t = (uk, en) => lang === "en" ? en : uk;
    const downloadError = t("Не вдалося підготувати файл. Спробуйте ще раз.",
      "Could not prepare the file. Try again.");
    let items = session.items ||= {};
    let active = true;
    const summary = el("div", {className:"panel", role:"status"});
    const rows = el("div", {className:"stack"});
    const status = el("p", {role:"status"});
    function progress() {
      const done = Object.values(items).filter(item => item.status === "done").length;
      const next = Object.keys(tasks).find(id => !items[id]);
      summary.replaceChildren(el("strong", {}, t("Виконано ", "Completed ") + done +
          t(" із ", " of ") + Object.keys(tasks).length),
        el("p", {}, next ? t("Далі — ", "Next — ") + tasks[next] :
          t("Усі пункти переглянуто.", "You have reviewed all items.")),
        el("span", {className:"note"}, t("Це прогрес за вашими позначками. Пропущено — ",
          "Progress reflects your own selections. Skipped — ") +
          (Object.keys(items).length - done) + "."));
    }
    function draw() {
      rows.replaceChildren();
      for (const [id, task] of Object.entries(tasks)) {
        const select = el("select", {}, ...[["",t("Ще зробити", "To do")],
          ["done",t("Виконано", "Done")],["skip",t("Не стосується мене", "Not applicable")]]
          .map(([value,title]) => el("option", {value}, title)));
        select.value = items[id]?.status || "";
        select.onchange = () => {
          if (select.value) items[id] = {status:select.value, date:localDate()};
          else delete items[id];
          transferStatus.textContent = "";
          status.textContent = t("Зміни лише в цьому сеансі.", "Changes apply to this session only.");
          progress();
        };
        rows.append(el("label", {className:"task"}, task, select));
      }
      progress();
    }
    function replace(data) {
      session.items = items = data;
      draw();
    }
    function load(data, source, output) {
      if (!active) return;
      const incoming = files.validate(data);
      const count = Object.keys(incoming).length;
      if (!count) {
        output.textContent = t("Збережених позначок немає. Поточний план залишився без змін.",
          "No saved selections. Your current plan is unchanged.");
        return;
      }
      if (Object.keys(items).length && !confirm(t("Замінити поточні позначки й дати на дані " + source +
          "? Кількість нових позначок — " + count + ". Незбережені зміни буде втрачено.",
          "Replace your selections and dates with data " + source + "? Incoming selections — " +
          count + ". You will lose unsaved changes."))) {
        output.textContent = t("Скасовано. Поточний план залишився без змін.",
          "Canceled. Your current plan is unchanged.");
        return;
      }
      replace(incoming);
      status.textContent = transferStatus.textContent = "";
      output.textContent = t("Завантажено " + source + ". Позначки оновлено лише в цьому сеансі.",
        "Loaded " + source + ". Changes apply to this session only.");
    }
    function download(name, type, text) {
      const href = URL.createObjectURL(new Blob([text], {type}));
      try { el("a", {href, download:name}).click(); }
      finally { setTimeout(() => URL.revokeObjectURL(href), 1000); }
    }
    const transferStatus = el("p", {className:"status", role:"status"});
    const picker = el("input", {type:"file", accept:".json,application/json", hidden:true});
    picker.onchange = async () => {
      const file = picker.files[0];
      picker.value = "";
      if (!file || !active) return;
      root.inert = true;
      try { load(await files.decode(file), t("з файлу","from the file"), transferStatus); }
      catch { transferStatus.textContent = t("Файл не підходить. Виберіть JSON плану Varta версії 1 до 4 КіБ.",
        "Invalid file. Choose a Varta plan JSON file in version 1 format, up to 4 KiB."); }
      finally { root.inert = false; }
    };
    const transfer = el("details", {}, el("summary", {}, t("Перенести план на інший пристрій", "Transfer your plan to another device")),
      el("div", {className:"stack"},
        el("p", {}, t("Файл JSON містить лише ID позначених пунктів, статуси, дати й версію формату. Він не зашифрований. Зберігайте його в приватній папці.",
          "The JSON file only contains selected item IDs, statuses, dates and the format version. Keep this unencrypted file in a private folder.")),
        el("div", {className:"actions"}, picker,
          button(t("Зберегти JSON","Save JSON"), () => {
            if (!Object.keys(items).length) {
              transferStatus.textContent = t("Спочатку позначте хоча б один пункт.", "Select a status for at least one item first.");
              return;
            }
            try {
              download("varta-plan.json", "application/json", files.encode(items));
              transferStatus.textContent = t("Перевірте завантаження браузера. На іншому пристрої відкрийте план і виберіть «Імпортувати JSON».",
                "Check your browser downloads. On the other device, open the plan and choose “Import JSON”.");
            } catch { transferStatus.textContent = downloadError; }
          }),
          button(t("Імпортувати JSON", "Import JSON"), () => picker.click())), transferStatus));
    const day = el("input", {type:"date", min:localDate(), max:"9999-12-31"});
    const reminderStatus = el("p", {className:"status", role:"status"});
    day.oninput = () => { reminderStatus.textContent = ""; };
    const reminder = el("details", {}, el("summary", {}, t("Нагадати перевірити план", "Set a plan reminder")),
      el("div", {className:"stack"},
        el("p", {}, t("Файл ICS містить одну подію «Перевірити особистий план» без позначок. Відкрийте його у своєму календарі. Сповіщення о 09:00 залежить від налаштувань календаря.",
          "Open the ICS file in your calendar to add a single “Review personal security plan” event. It contains no selections. The 09:00 alert depends on calendar settings.")),
        el("p", {className:"warn"}, t("Обраний календар може синхронізувати подію з хмарою або показати її іншим учасникам.",
          "Your calendar may sync this event to the cloud or show it to others.")),
        el("label", {className:"task"}, t("Дата перевірки", "Review date"), day),
        el("div", {className:"actions"}, button(t("Зберегти ICS", "Save ICS"), () => {
          day.min = localDate();
          if (!day.value || !day.validity.valid) {
            reminderStatus.textContent = t("Оберіть сьогоднішню або пізнішу дату.", "Choose today or a later date.");
            day.focus();
            return;
          }
          try {
            download("varta-reminder.ics", "text/calendar;charset=utf-8", files.calendar(day.value, new Date(), lang));
            reminderStatus.textContent = t("Перевірте завантаження браузера. Додайте подію з файлу до календаря.",
              "Check your browser downloads. Open the file to add the event to your calendar.");
          } catch { reminderStatus.textContent = downloadError; }
        })), reminderStatus));
    draw();
    const controls = el("div", {className:"actions"}, button(t("Скинути позначки", "Reset selections"), () => {
      replace({});
      transferStatus.textContent = "";
      status.textContent = t("Скинуто лише в цьому сеансі.", "Reset for this session only.");
    }));
    root.append(summary, rows, controls, status);
    if (api) root.append(el("p", {className:"note"}, t("На ПК можна окремо зберегти лише ID пунктів, статуси й дати.",
      "Saving on this PC stores only item IDs, statuses and dates.")));
    root.append(transfer, reminder);
    const cleanup = () => { active = false; picker.value = day.value = ""; };
    if (!api) return cleanup;
    const path = "/api/personal/plan";
    function operation(label, fn) {
      controls.append(button(label, async () => {
        root.inert = true;
        try { await fn(); }
        catch { status.textContent = t("Дія не вдалася. Перевірте доступ до локального профілю.",
          "Could not complete the action. Check access to your local profile."); }
        finally { root.inert = false; }
      }));
    }
    operation(t("Зберегти на ПК", "Save on this PC"), async () => {
      await api(path, {method:"POST", body:{items}});
      status.textContent = t("Збережено на ПК. Подальші зміни треба зберігати окремо.",
        "Saved on this PC. Save again after making further changes.");
    });
    operation(t("Завантажити з ПК", "Load from this PC"), async () => {
      const data = await api(path);
      load(data.items, t("з ПК","from this PC"), status);
    });
    operation(t("Видалити з ПК", "Delete from this PC"), async () => {
      if (!confirm(t("Видалити з ПК усі збережені позначки плану разом із датами?",
        "Delete all saved plan selections and dates from this PC?"))) return;
      await api(path, {method:"DELETE"});
      status.textContent = t("Збережену копію видалено. На екрані лишаються поточні позначки.",
        "Saved copy deleted. The current selections remain on screen.");
    });
    return cleanup;
  };
})();
