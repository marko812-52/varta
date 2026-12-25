/* Перевірка відбувається лише за командою на ПК. Файли читаються тільки у браузері. */
(() => {
  "use strict";
  const unavailable = ["unknown","denied","timeout","unsupported","unmonitored"];
  const centerKeys = ["antivirus","updates","firewall","uac"];
  const schema = "varta.windows/1";
  const fileLimit = 64 * 1024;
  const numeric = (value, limit) => typeof value === "string" && /^(0|[1-9]\d{0,5})$/.test(value) && Number(value) <= limit;

  function validValue(key, value, vbs) {
    if (typeof value !== "string") return false;
    if (unavailable.includes(value) && value !== "unmonitored") return true;
    if (centerKeys.includes(key)) return ["good","snoozed","poor","unmonitored"].includes(value);
    if (key === "signature_age") return numeric(value, 65534) || value === "never";
    if (key === "services_auto") {
      const parts = value.split("/");
      return parts.length === 2 && numeric(parts[1], 100000) && numeric(parts[0], Number(parts[1]));
    }
    if (key === "vbs" && value === "inactive") return true;
    if (key === "memory_integrity" && value === "on" && vbs !== "on") return false;
    return value === "on" || value === "off";
  }

  function readValue(key, data) {
    let value = data[key];
    if (key === "services_auto" && !unavailable.includes(value)) {
      if (!numeric(value, 100000) || !numeric(data.services_running, Number(value))) return "unknown";
      value = data.services_running + "/" + value;
    }
    return validValue(key, value, data.vbs) ? value : "unknown";
  }

  // Відкидаємо назви, пояснення, висновки й підсумки з файла. Вони не є джерелами даних.
  function parseSnapshot(raw, checks) {
    const obj = JSON.parse(raw);
    if (obj?.schema !== schema || typeof obj.observed_at !== "string" ||
        !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(obj.observed_at) ||
        new Date(obj.observed_at).toISOString() !== obj.observed_at ||
        !Array.isArray(obj.entries) || ![7,checks.length].includes(obj.entries.length)) {
      throw new Error();
    }
    const values = new Map(obj.entries.map(row => [row.key, row.value]));
    // Набір ключів має збігатися з одним із форматів. Порядок записів довільний.
    if (values.size !== obj.entries.length) throw new Error();
    const entries = checks.slice(0,values.size).map(([key]) => {
      const value = values.get(key);
      if (!validValue(key, value, values.get("vbs"))) throw new Error();
      return {key, value};
    });
    return {observed_at:obj.observed_at, entries};
  }

  function classify(key, value) {
    if (unavailable.includes(value)) return "unavailable";
    if (["poor","snoozed"].includes(value) || (key === "reboot" && value === "on")) return "attention";
    if (key === "remote") return value === "on" ? "review" : "observed";
    if (["off","inactive","never"].includes(value)) return "review";
    return "observed";
  }

  function definitions(t) {
    const center = t("Центр безпеки Windows","Windows Security Center");
    const defender = t("Безпека у Windows → Захист від вірусів і загроз","Windows Security → Virus & threat protection");
    const systemInfo = t("Пошук Windows → Відомості про систему","Windows Search → System Information");
    const checks = [
      ["antivirus", t("Антивірус","Antivirus"), center, defender,
        t("Зведені відомості про зареєстровані антивіруси. Вони не показують, чи є на диску шкідливі файли.",
          "Windows summarizes registered antivirus products. This does not tell you whether there are malicious files on the disk.")],
      ["realtime", t("Захист Defender у реальному часі","Defender real-time protection"), "Microsoft Defender",
        defender + t(" → Керування параметрами"," → Manage settings"),
        t("Якщо використовується інший антивірус, цей компонент Defender може бути вимкнений.",
          "This Defender feature may be off if another antivirus product is in use.")],
      ["firewall", t("Брандмауер","Firewall"), center, t("Безпека у Windows → Брандмауер і захист мережі","Windows Security → Firewall & network protection"),
        t("Зведені відомості Windows. Профілі мереж можна переглянути окремо в «Моє з’єднання».",
          "Windows reports an overall status. Open the connection tool to check individual network profiles.")],
      ["updates", t("Автоматичне оновлення","Automatic updates"), center,
        t("Параметри → Windows Update → Перевірити наявність оновлень","Settings → Windows Update → Check for updates"),
        t("Стан налаштувань. Для перевірки пропущених оновлень відкрийте Windows Update.",
          "This is a configuration check. Open Windows Update to look for missing updates.")],
      ["disk", t("Захист системного диска","System drive protection"), "BitLocker",
        t("Пошук Windows → Керування BitLocker або Шифрування пристрою","Windows Search → Manage BitLocker or Device encryption"),
        t("Лише стан захисту BitLocker. Захист може бути призупинено навіть на зашифрованому диску. Ключі не зчитуються.",
          "BitLocker protection can be suspended even on an encrypted drive. Varta does not read encryption keys.")],
      ["remote", t("Віддалений робочий стіл","Remote Desktop"), t("Служби терміналів","Terminal Services"),
        t("Параметри → Система → Віддалений робочий стіл","Settings → System → Remote Desktop"),
        t("Це дозвіл на з’єднання через RDP. Відкритість з інтернету, активні сеанси й інші засоби віддаленого доступу тут не перевіряються.",
          "This shows whether RDP connections are allowed. Internet reachability, active sessions and other remote access tools are outside this check.")],
      ["uac", t("Контроль облікових записів","User Account Control"), center,
        t("Пошук Windows → Змінити параметри контролю облікових записів","Windows Search → Change User Account Control settings"),
        t("Перегляньте, коли Windows запитує підтвердження змін із правами адміністратора.",
          "Check when Windows prompts you to approve changes requiring administrator privileges.")],
      ["reboot", t("Перезавантаження після оновлень","Restart after updates"), "Windows Update Agent", t("Параметри → Windows Update","Settings → Windows Update"),
        t("Windows Update повідомляє, чи потрібен перезапуск для завершення інсталяції або видалення оновлень. Якщо потрібен, збережіть роботу та заплануйте його.",
          "Windows Update reports whether a restart is required to finish installing or removing updates. If so, save your work and schedule a restart.")],
      ["signature_age", t("Вік баз Defender","Defender signature age"), "Microsoft Defender", defender + t(" → Оновлення захисту"," → Protection updates"),
        t("Днів від останнього оновлення антивірусних сигнатур за даними Defender. Якщо це основний антивірус, звірте дату та перевірте наявність оновлень.",
          "Defender reports the number of days since its last signature update. If you rely on Defender, check the date and look for updates.")],
      ["secure_boot", t("Безпечне завантаження","Secure Boot"), t("Реєстр Windows","Windows registry") + " · UEFISecureBootEnabled",
        systemInfo + t(" → Стан безпечного завантаження"," → Secure Boot State"),
        t("Стан Secure Boot за даними Windows. Якщо запис недоступний, звірте стан у «Відомостях про систему». Varta не змінює параметри UEFI.",
          "Windows reports the status of Secure Boot. If unavailable, check System Information. Varta does not change UEFI settings.")],
      ["vbs", t("Безпека на основі віртуалізації","Virtualization-based security"), "Windows Device Guard · VBS",
        systemInfo + t(" → Безпека на основі віртуалізації"," → Virtualization-based security"),
        t("Windows окремо повідомляє про налаштований і запущений захист. Якщо VBS налаштовано, але він не працює, перевірте вимоги обладнання й політику організації.",
          "If Windows reports VBS as configured but inactive, review hardware requirements and your organization’s policies.")],
      ["memory_integrity", t("Цілісність пам’яті","Memory integrity"), "Windows Device Guard · HVCI",
        t("Безпека у Windows → Безпека пристрою → Ізоляція ядра → Цілісність пам’яті","Windows Security → Device security → Core isolation → Memory integrity"),
        t("Тут показано, чи працює перевірка цілісності коду за допомогою гіпервізора. Перед змінами звірте сумісність драйверів.",
          "Shows whether hypervisor-protected code integrity is running. Check driver compatibility before making changes.")],
      ["services_auto", t("Служби з автоматичним запуском","Automatic services"), "Windows · Win32_Service",
        t("Пошук Windows → Служби → Тип запуску","Windows Search → Services → Startup Type"),
        t("Поточний стан служб із типом запуску Auto. Деякі запускаються із затримкою або зупиняються штатно. Це довідкові дані без назв і команд.",
          "Automatic services can start late or stop normally. This count is informational. No service names or commands are included.")],
    ];
    const manual = [
      [t("Автозапуск","Startup apps"), t("Параметри → Програми → Автозавантаження","Settings → Apps → Startup"),
        t("Перегляньте, що запускається під час входу. Уточніть призначення незнайомих програм.",
          "Review apps launched when you sign in. Check the purpose of unfamiliar items.")],
      [t("Дозволи програм","App permissions"), t("Параметри → Конфіденційність і безпека → Дозволи програм","Settings → Privacy & security → App permissions"),
        t("Відкрийте потрібну категорію даних і звірте доступ із призначенням програм.",
          "Choose a category and check whether each app needs access.")],
      [t("Камера","Camera"), t("Параметри → Конфіденційність і безпека → Камера","Settings → Privacy & security → Camera"),
        t("Перегляньте доступ до камери, зокрема для класичних програм.","Review camera access, including desktop apps.")],
      [t("Мікрофон","Microphone"), t("Параметри → Конфіденційність і безпека → Мікрофон","Settings → Privacy & security → Microphone"),
        t("Для сайтів додатково перегляньте дозволи в самому браузері.","For websites, check browser permissions as well.")],
    ];
    return {checks, manual};
  }

  window.VartaTools.device = (root, {el, button, api, navigate, lang}) => {
    const t = (uk, en) => lang === "en" ? en : uk;
    const {checks, manual} = definitions(t);
    const labels = {
      good:t("Стан у нормі","Healthy"), poor:t("Потребує уваги","Needs attention"), snoozed:t("Призупинено","Paused"),
      unmonitored:t("Без моніторингу","Not monitored"), on:t("Увімкнено","On"), off:t("Вимкнено","Off"),
      inactive:t("Налаштовано, але не працює","Configured but inactive"), never:t("Ще не оновлювалися","Never updated"),
      unknown:t("Невідомо","Unknown"), denied:t("Бракує прав","Access denied"),
      timeout:t("Час очікування вичерпано","Timed out"), unsupported:t("Не підтримується","Unsupported"),
    };
    const groups = {
      attention:t("Потребують уваги","Needs attention"), review:t("Варто перевірити","Review recommended"),
      unavailable:t("Непідтверджені показники","Unavailable indicators"), observed:t("Інші показники","Other indicators"),
    };
    const errors = {
      unsupported:t("Для цієї перевірки потрібна Windows.","This check requires Windows."),
      version:t("Нерозпізнана версія Windows. Скористайтеся ручною перевіркою.","Unrecognized Windows version. Use the manual checks."),
      busy:t("Інша перевірка ще триває. Повторіть за кілька секунд.","A check is still running. Try again in a few seconds."),
    };
    const date = iso => new Date(iso).toLocaleString(t("uk-UA","en-GB"));
    function describe(key, value) {
      if (unavailable.includes(value)) return labels[value];
      if (key === "reboot") return value === "on" ? t("Потрібне","Required") : t("Не потрібне","Not required");
      if (key === "remote") return value === "on" ? t("Дозволено","Allowed") : t("Заборонено","Blocked");
      if (key === "signature_age" && value !== "never") return t("Днів від оновлення · ","Days since last update · ") + value;
      if (key === "services_auto") return t("Працює ","Running ") + value.replace("/", t(" із "," of "));
      return labels[value];
    }
    function report(data) {
      const extended = checks.slice(7).some(([key]) => Object.hasOwn(data, key));
      const entries = (extended ? checks : checks.slice(0,7)).map(([key, title, source, path, note]) => {
        const value = readValue(key, data);
        if (key === "remote" && data.remote_source === "registry") {
          source = t("Реєстр Windows","Windows registry") + " · fDenyTSConnections";
          note = t("Системне джерело RDP недоступне. Перевірено лише конфігурацію Windows і локальну копію політики. За суперечливих значень стан невідомий. Наявність служби та доступність порту не перевіряються.",
            "The RDP service data source is unavailable. Only Windows settings and the local policy copy were checked. Conflicting values are shown as unknown. Service presence and port reachability were not tested.");
        }
        return {key, title, source, value, state:describe(key, value), group:classify(key, value), note, path};
      });
      const counts = {};
      for (const group of Object.keys(groups)) counts[group] = entries.filter(item => item.group === group).length;
      const conclusion = counts.attention ? t("Спершу перевірте попередження Windows.","Review Windows alerts first.")
        : counts.review ? t("Звірте налаштування з вимогами до цього ПК.","Compare these settings with the requirements for this PC.")
        : counts.unavailable === entries.length ? t("Не вдалося підтвердити стан захисту.","Could not verify protection status.")
        : t("Серед отриманих показників попереджень немає.","No alerts among the available indicators.");
      return {schema, observed_at:new Date().toISOString(), counts, conclusion, entries};
    }
    function asText(snapshot) {
      const lines = [t("Varta · Стан захисту Windows","Varta · Windows protection"), snapshot.observed_at, snapshot.conclusion];
      for (const [group, heading] of Object.entries(groups)) {
        if (!snapshot.counts[group]) continue;
        lines.push("", heading);
        for (const item of snapshot.entries.filter(item => item.group === group)) {
          lines.push(item.title + " · " + item.state + " · " + item.source, item.note, item.path, "");
        }
      }
      return lines.join("\r\n");
    }

    let active = true, previous, current;
    const result = el("div", {className:"stack"});
    const status = el("p", {role:"status", className:"status"});
    const comparison = el("div", {className:"panel stack", role:"status", hidden:true});
    const note = text => el("p", {className:"note"}, text);
    function download(filename, body, json = false) {
      const link = el("a", {download:filename});
      try {
        const type = json ? "application/json" : "text/plain;charset=utf-8";
        const href = URL.createObjectURL(new Blob([body], {type}));
        try { link.href = href; link.click(); }
        finally { setTimeout(() => URL.revokeObjectURL(href), 1000); }
      } catch {
        status.textContent = t("Не вдалося підготувати файл. Дані залишилися на екрані.","Could not prepare the file. Your data is still on screen.");
      }
    }

    // У порівнянні використовуються лише валідовані значення й локальні назви.
    function compare(before, after, mode) {
      const states = [], availability = [], absent = [];
      let unchanged = 0, bothMissing = 0;
      for (const [key, title] of checks) {
        const a = before.entries.find(entry => entry.key === key);
        const b = after.entries.find(entry => entry.key === key);
        if (!a && !b) continue;
        if (!a || !b) {
          absent.push(title + (a ? t(" · лише в першому"," · first only") : t(" · лише у другому"," · second only")));
          continue;
        }
        const missing = unavailable.includes(a.value) || unavailable.includes(b.value);
        if (a.value === b.value) {
          if (missing) bothMissing++;
          else unchanged++;
          continue;
        }
        const change = title + " · " + describe(key, a.value) + " → " + describe(key, b.value);
        (missing ? availability : states).push(change);
      }
      const heading = (mode === "live" ? t("Зміни від попередньої перевірки","Changes since the previous check") :
        mode === "files" ? t("Перший файл → другий файл","First file → second file") :
        t("Базовий файл → поточна перевірка","Baseline file → current check")) + " · " + (states.length + availability.length);
      const direction = date(before.observed_at) + " → " + date(after.observed_at);
      const stats = t("Без змін ","Unchanged ") + unchanged +
        t(" · Недоступні в обох "," · Unavailable in both ") + bothMissing;
      const caveat = t("Зміна доступності даних не підтверджує зміну захисту. Джерела відомостей про RDP можуть відрізнятися.",
        "A change in data availability does not confirm a change in protection. RDP data sources may differ.");
      const lines = [heading, before.observed_at + " → " + after.observed_at, stats];
      comparison.append(el("strong", {}, heading), note(direction), el("p", {}, stats));
      if (before.observed_at >= after.observed_at) {
        const warning = t("Час другого знімка збігається з першим або передує йому. Перевірте порядок і годинник.",
          "The second timestamp is the same or earlier. Check the order and the clock.");
        lines.push(warning);
        comparison.append(el("p", {className:"warn"}, warning));
      }
      for (const [title, rows] of [
        [t("Зміни стану","Status changes"), states],
        [t("Зміни доступності даних","Data availability changes"), availability],
        [t("Поза порівнянням","Outside comparison"), absent],
      ]) {
        if (!rows.length) continue;
        const label = title + " · " + rows.length;
        lines.push("", label, ...rows);
        comparison.append(el("div", {}, el("strong", {}, label), rows.map(row => el("p", {}, row))));
      }
      lines.push("", caveat);
      comparison.append(note(caveat));
      if (mode !== "live") {
        const limit = t("Varta не перевіряє справжність файлів і належність до одного ПК.",
          "Varta cannot verify file authenticity or whether the snapshots belong to the same PC.");
        lines.push(limit);
        comparison.append(note(limit));
      }
      comparison.append(el("div", {className:"actions"}, button(t("Порівняння у TXT","Download comparison TXT"),
        () => download("varta-windows-comparison.txt", lines.join("\r\n")))));
      comparison.hidden = false;
    }

    function refresh() {
      comparison.replaceChildren();
      comparison.hidden = true;
      clear.disabled = !base.selected && !second.selected;
      if ((base.selected && !base.value) || (second.selected && !second.value)) return;
      if (base.value && second.value) compare(base.value, second.value, "files");
      else if (base.value && current) compare(base.value, current, "baseline");
      else if (base.value || second.value) {
        comparison.hidden = false;
        comparison.append(note(second.value ? t("Виберіть базовий файл.","Choose a baseline file.") :
          api ? t("Запустіть перевірку або виберіть другий файл.","Run a check or choose a second file.") :
          t("Виберіть другий файл.","Choose a second file.")));
      } else if (previous && current) compare(previous, current, "live");
    }

    function fileSlot(label) {
      let revision = 0;
      const input = el("input", {type:"file", accept:".json,application/json", hidden:true});
      const message = el("p", {className:"note", role:"status"});
      const reset = () => {
        revision++;
        input.value = "";
        slot.value = null;
        slot.selected = false;
        message.textContent = "";
      };
      const slot = {reset, selected:false, value:null, node:el("div", {},
        input, button(label, () => input.click()), message)};
      input.onchange = async () => {
        const file = input.files[0];
        if (!file) return;
        reset();
        const request = revision;
        slot.selected = true;
        refresh();
        if (file.size > fileLimit) {
          message.textContent = t("Файл перевищує 64 КіБ.","File exceeds 64 KiB.");
          return;
        }
        message.textContent = t("Читаємо файл…","Reading file…");
        try {
          const raw = new TextDecoder("utf-8",{fatal:true}).decode(await file.arrayBuffer());
          if (!active || request !== revision) return;
          slot.value = parseSnapshot(raw, checks);
          message.textContent = date(slot.value.observed_at) + t(" · показників "," · indicators ") + slot.value.entries.length;
        } catch {
          if (!active || request !== revision) return;
          message.textContent = t("Не вдалося прочитати знімок Windows. Виберіть JSON, збережений у Varta.",
            "Could not read the Windows snapshot. Choose a JSON file exported by Varta.");
        }
        refresh();
      };
      return slot;
    }
    const base = fileSlot(t("Вибрати базовий JSON","Choose baseline JSON"));
    const second = fileSlot(t("Вибрати другий JSON","Choose second JSON"));
    const clear = button(t("Скинути файли","Clear files"), () => {
      base.reset();
      second.reset();
      refresh();
    });
    clear.disabled = true;
    const imports = el("details", {},
      el("summary", {}, t("Порівняти зі збереженим JSON","Compare saved snapshots")),
      el("div", {className:"stack"},
        el("p", {}, api ? t("Виберіть базовий файл і запустіть перевірку на тому самому ПК. Або виберіть два файли. Нова перевірка замінить другий файл у порівнянні.",
          "Choose a baseline file and run a check on the same PC, or select two files. Running a new check replaces the second file in the comparison.") :
          t("Виберіть два знімки з того самого ПК. Спочатку вкажіть попередній, потім новіший.",
            "Choose two snapshots from the same PC. Select the older one first, then the newer one.")),
        el("div", {className:"columns"}, base.node, second.node),
        note(t("JSON varta.windows/1 до 64 КіБ. Файли обробляються на цьому пристрої й не надсилаються на сервер.",
          "JSON varta.windows/1 up to 64 KiB. Files are processed on this device and never uploaded.")),
        el("div", {className:"actions"}, clear)));

    function render(snapshot) {
      const {entries, counts, conclusion, observed_at} = snapshot;
      const known = entries.length - counts.unavailable;
      status.textContent = t("Отримано показників ","Indicators received ") + known +
        t(" із "," of ") + entries.length + " · " + date(observed_at);
      result.append(el("div", {className:"panel"},
        el("strong", {}, conclusion),
        el("p", {}, t("Попереджень ","Alerts ") + counts.attention + t(" · Для перевірки "," · Review ") +
          counts.review + t(" · Не підтверджено "," · Unavailable ") + counts.unavailable),
        note(t("У файлі будуть поточні стани захисту й час перевірки. Ідентифікатори пристрою не додаються.",
          "The file contains current protection states and the time of the check. No device identifiers are included."))),
        el("div", {className:"actions"},
          button(t("Завантажити TXT","Download TXT"), () => download("varta-windows.txt", asText(snapshot))),
          button(t("Завантажити JSON","Download JSON"), () => download("varta-windows.json", JSON.stringify(snapshot, null, 2), true))));
      for (const [group, heading] of Object.entries(groups)) {
        if (!counts[group]) continue;
        const rows = entries.filter(item => item.group === group).map(item => el("details", {},
          el("summary", {}, item.title + " · ", el("span", {className:group === "attention" ? "warn" : ""}, item.state)),
          note(t("Джерело · ","Source · ") + item.source), el("p", {}, item.note), note(item.path)));
        result.append(el("h3", {}, heading + " · " + counts[group]), el("div", {className:"columns"}, rows));
      }
    }
    const run = button(t("Перевірити захист Windows","Check Windows protection"), async () => {
      if (!api || run.disabled) return;
      run.disabled = true;
      status.textContent = t("Запитуємо стан у Windows…","Checking Windows protection…");
      result.replaceChildren();
      if (current) previous = current;
      current = null;
      second.reset();
      refresh();
      let data;
      try { data = await api("/api/personal/device", {method:"POST"}); }
      catch { data = null; }
      if (!active) return;
      run.disabled = false;
      if (data?.system !== "windows") {
        status.textContent = typeof data?.system === "string" && Object.hasOwn(errors, data.system) ? errors[data.system] :
          t("Не вдалося отримати стан. Повторіть запит або перегляньте параметри вручну.",
            "Could not read the status. Try again or check the settings manually.");
        return;
      }
      current = report(data);
      render(current);
      refresh();
    }, "primary");
    root.append(el("p", {}, api ?
      t("Разова перевірка на цьому ПК. Varta лише читає стан Windows. Повторіть перевірку, щоб побачити зміни до виходу з цього екрана.",
        "Read Windows protection settings once without changing them. Repeat the check before leaving this screen to see changes.") :
      t("Автоматична перевірка доступна в програмі Varta на ПК з Windows. Тут можна порівняти збережені знімки й переглянути параметри вручну.",
        "Live checks require Varta on a Windows PC. Here you can compare saved snapshots and follow the manual checks.")),
      ...(api ? [el("div", {className:"actions"}, run)] : []), status, imports, comparison, result,
      el("details", {}, el("summary", {}, t("Автозапуск, дозволи програм, камера й мікрофон","Startup apps, permissions, camera and microphone")),
        el("div", {className:"columns"}, manual.map(([title, path, text]) =>
          el("div", {}, el("strong", {}, title), el("p", {}, text), note(path))))),
      el("details", {}, el("summary", {}, t("Де перевірити показники Windows вручну","Where to check Windows settings manually")),
        note(t("У Windows 10 і 11 назви розділів можуть відрізнятися. Якщо шлях не збігається, введіть назву параметра в пошуку Windows.",
          "Windows 10 and 11 may use different names. If a path differs, look up the setting in Windows Search.")),
        checks.map(([,title,,path]) => el("p", {}, el("strong", {}, title + " · "), path))),
      el("div", {className:"actions"}, button(t("Моє з’єднання","My connection"), () => navigate("connection"))));
    return () => {
      active = false;
      current = previous = null;
      base.reset();
      second.reset();
      result.replaceChildren();
      comparison.replaceChildren();
    };
  };
})();
