(() => {
  "use strict";
  const HOUR = 3600000;
  const provider = "https://haveibeenpwned.com/";
  const license = "https://creativecommons.org/licenses/by/4.0/";

  // Перевіряємо весь знімок до оновлення порівняння. Описи та посилання
  // з відповіді не копіюємо ані в документ, ані до TXT.
  function readCatalog(data) {
    const validText = text => typeof text === "string" && text.trim() && text.length <= 160 &&
      !/[\p{C}\p{Zl}\p{Zp}<>@]/u.test(text);
    const validDay = day => typeof day === "string" && /^\d{4}-\d{2}-\d{2}$/.test(day) &&
      Number.isFinite(Date.parse(day)) && new Date(day).toISOString().slice(0,10) === day;
    const timestamp = value => {
      if (typeof value !== "string" ||
          !/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(\.\d{1,6})?Z$/.test(value) ||
          !validDay(value.slice(0,10)) || !Number.isFinite(Date.parse(value))) throw new Error();
      return new Date(value).toISOString();
    };
    if (!Array.isArray(data?.items) || data.items.length > 100 ||
        !Number.isInteger(data.skipped) || data.skipped < 0 || data.skipped > 5000 ||
        (data.skipped && !data.items.length) || typeof data.truncated !== "boolean") throw new Error();
    const ids = new Set();
    const items = data.items.map(({id, title, domain, added, occurred, tags}) => {
      if (!validText(id) || ids.has(id) || !validText(title) || !validDay(occurred) ||
          typeof domain !== "string" || !/^[a-zA-Z0-9.-]{0,253}$/.test(domain) ||
          !Array.isArray(tags) || tags.length > 2 ||
          tags.some(tag => tag !== "unverified" && tag !== "malware")) throw new Error();
      ids.add(id);
      return {id, title, domain, added:timestamp(added), occurred,
        unverified:tags.includes("unverified"), malware:tags.includes("malware")};
    });
    return {items, checked:timestamp(data.checked_at), skipped:data.skipped, truncated:data.truncated};
  }

  window.VartaTools.breaches = (root, {el, button, api, lang}) => {
    const t = (uk, en) => lang === "en" ? en : uk;
    const locale = t("uk-UA", "en-GB");
    const displayTime = value => new Date(value).toLocaleString(locale);
    const displayDate = value => new Date(value).toLocaleDateString(locale, {timeZone:"UTC",
      day:"2-digit", month:t("2-digit", "short"), year:"numeric"});
    const source = t("Джерело — ", "Source — ");
    const changes = t("Скорочено, позначки перекладено.", "Abridged, labels adapted.");
    const scope = t("Публічні повідомлення про витоки в сервісах. Varta не перевіряє, чи є в них ваші дані.",
      "Public breach notices for services. Varta does not check whether your personal data was affected.");
    const limits = t("До 100 останніх повідомлень за 30 днів за датою додавання. Відсутність збігів не гарантує безпеки.",
      "Up to 100 notices added in the last 30 days. No matches does not mean your accounts are safe.");
    const link = (href, title) =>
      el("a", {href, target:"_blank", rel:"noopener noreferrer", referrerPolicy:"no-referrer"}, title);
    const catalog = link(provider + "PwnedWebsites", t("Переглянути каталог на HIBP", "View the catalog on HIBP"));
    const email = el("details", {}, el("summary", {}, t("Сповіщення на власну пошту", "Email notifications")),
      el("p", {}, t("Щоб отримувати сповіщення й після закриття Varta, перейдіть до ",
        "To receive notifications even when Varta is closed, open "),
        link(provider + "NotifyMe", t("Notify Me на Have I Been Pwned", "Notify Me on Have I Been Pwned")),
        t(". Введіть свою адресу на сайті HIBP та підтвердьте її посиланням із листа. HIBP зберігатиме адресу для розсилки.",
          ". Enter your address on HIBP and follow the confirmation link in the email. HIBP stores your address to send notifications.")),
      el("p", {}, t("Для відписки скористайтеся посиланням унизу листа. Якщо листа немає, запросіть новий через Notify Me. ",
        "To unsubscribe, use the link at the bottom of the email. If you lost the email, request another via Notify Me. "),
        link(provider + "Privacy", t("Політика приватності HIBP", "HIBP privacy policy"))));
    root.append(el("p", {}, scope),
      el("p", {className:"note"}, source, link(provider, "Have I Been Pwned"), " (",
        link(license, "CC BY 4.0"), "). ", changes,
        t(" Посилання ведуть на зовнішні сайти.", " Links open external sites.")));
    if (!api) {
      root.append(el("p", {}, t("Моніторинг доступний у локальній програмі на ПК. ",
        "Monitoring is available in the local desktop app. "), catalog), email);
      return;
    }

    let snapshot = null, controller = null, expires = 0, timer, deadline, lastFetch = 0;
    let visible = 5, shown = [], stale = false, disposed = false;
    const seen = new Set(), fresh = new Set();
    const state = el("p", {role:"status", className:"status"});
    const consent = el("div", {className:"panel stack", hidden:true});
    const results = el("div", {className:"stack", hidden:true});
    const list = el("div", {className:"stack"});
    const summary = el("p", {role:"status"});
    const expired = t("Час моніторингу минув.", "Monitoring has ended.");
    const staleText = t("Останнє оновлення не вдалося. Залишено попередні дані.",
      "The latest update failed. Showing the previous results.");
    const once = button(t("Оновити каталог", "Refresh catalog"), () => ask(false), "primary");
    const watch = button(t("Стежити 8 годин", "Monitor for 8 hours"), () => ask(true));
    const stop = button(t("Зупинити", "Stop"), () =>
      halt(t("Зупинено. Нових запитів не буде.", "Stopped. No further requests will be made.")));
    stop.hidden = true;
    const filter = el("input", {type:"search", maxLength:240,
      placeholder:t("Назви або домени через кому", "Names or domains separated by commas")});
    const filterNote = el("p", {role:"status", className:"status warn"});
    filter.oninput = () => {
      filterNote.textContent = "";
      if (filter.value.includes("@")) {
        filter.value = "";
        filterNote.textContent = t("Адреси пошти вводити не потрібно. Вкажіть лише назву чи домен сервісу.",
          "Enter only a service name or domain. Do not enter an email address.");
      }
      visible = 5;
      render();
    };
    const more = button(t("Показати ще", "Show more"), () => { visible += 10; render(); });
    const download = button(t("Завантажити TXT", "Download TXT"), exportVisible);
    const downloadNote = el("p", {className:"note", role:"status"});
    const staleNote = el("p", {className:"status warn", role:"status"});
    results.append(staleNote, summary, el("div", {className:"actions"}, download, downloadNote),
      list, el("div", {className:"actions"}, more));
    root.append(
      el("label", {}, t("Фільтр сервісів на цьому ПК", "Filter services on this PC"), filter), filterNote,
      el("div", {className:"actions"}, once, watch, stop),
      consent, state, email, el("p", {className:"note"}, limits, " ", catalog), results);

    function flags(item) {
      const labels = [];
      if (fresh.has(item.id)) labels.push(t("Нове в цьому сеансі", "New this session"));
      if (item.unverified) labels.push(t("Немає підтвердження HIBP", "Unverified by HIBP"));
      if (item.malware) labels.push(t("Шкідливе ПЗ", "Malware"));
      return labels.join(" · ");
    }
    function caveats() {
      const notes = [];
      if (snapshot.skipped) notes.push(t("Пропущено некоректних записів ", "Invalid records skipped ") + snapshot.skipped);
      if (snapshot.truncated) notes.push(t("Список скорочено", "List truncated"));
      return notes;
    }
    const unknown = t("Домен невідомий", "Domain unknown");
    const incident = t("Інцидент орієнтовно ", "Approximate incident date ");
    function render() {
      if (!snapshot) return;
      const terms = filter.value.toLowerCase().split(",").map(x => x.trim()).filter(Boolean);
      const rows = snapshot.items.filter(item => !terms.length ||
        terms.some(term => (item.title + " " + item.domain).toLowerCase().includes(term)));
      const count = rows.filter(item => fresh.has(item.id)).length;
      summary.textContent = [
        t("Дані за ", "Checked ") + displayTime(snapshot.checked),
        t("Збігів ", "Matches ") + rows.length + t(" із ", " of ") + snapshot.items.length,
        count && t("Нових у сеансі ", "New this session ") + count, ...caveats(),
      ].filter(Boolean).join(" · ");
      staleNote.textContent = stale ? staleText : "";
      shown = rows.slice(0, visible);
      list.replaceChildren();
      for (const item of shown) {
        const labels = flags(item);
        list.append(el("article", {className:"panel"},
          el("strong", {}, el("bdi", {}, item.title)), " · ", item.domain || unknown,
          el("p", {className:"note"}, t("Додано ", "Added ") + displayTime(item.added) +
            " · " + incident + displayDate(item.occurred)),
          labels ? el("p", {}, labels) : null));
      }
      more.hidden = rows.length <= visible;
      download.disabled = !shown.length;
      downloadNote.textContent = t("Видимих записів у звіті ", "Visible records in report ") + shown.length +
        t(". Текст фільтра не додається.", ". Filter text is excluded.");
      results.hidden = false;
    }

    function exportVisible() {
      if (disposed || !snapshot || !shown.length) return;
      const lines = [
        t("Varta · Публічні повідомлення про витоки", "Varta · Public breach notices"),
        t("Звіт створено ", "Report created ") + new Date().toISOString(),
        t("Каталог отримано ", "Catalog retrieved ") + snapshot.checked,
        t("Видимих записів ", "Visible records ") + shown.length,
        ...(stale ? [staleText] : []), ...caveats(),
        "", source + "Have I Been Pwned · " + provider,
        "CC BY 4.0 · " + license, changes, limits, scope,
      ];
      for (const [index, item] of shown.entries()) {
        lines.push("", (index + 1) + ". " + t("Сервіс", "Service") + " — " + JSON.stringify(item.title),
          t("Домен", "Domain") + " — " + (item.domain || unknown),
          t("Додано ", "Added ") + item.added, incident + item.occurred);
        const labels = flags(item);
        if (labels) lines.push(labels);
      }
      try {
        const file = new Blob([lines.join("\r\n") + "\r\n"], {type:"text/plain;charset=utf-8"});
        const href = URL.createObjectURL(file);
        try { el("a", {href, download:"varta-breaches.txt"}).click(); }
        finally { setTimeout(() => URL.revokeObjectURL(href), 1000); }
      } catch {
        downloadNote.textContent = t("Не вдалося підготувати файл. Дані залишилися на екрані.",
          "Could not prepare the file. Your results are still available on screen.");
      }
    }

    function halt(message) {
      clearTimeout(timer);
      clearTimeout(deadline);
      expires = 0;
      controller?.abort();
      controller = null;
      stop.hidden = true;
      once.disabled = watch.disabled = false;
      state.textContent = message;
    }
    function schedule() {
      const next = lastFetch + HOUR;
      state.textContent = t("Моніторинг до ", "Monitoring until ") + displayTime(expires) + ".";
      if (next < expires) {
        state.textContent += t(" Наступне оновлення о ", " Next update at ") + new Date(next).toLocaleTimeString(locale) + ".";
        timer = setTimeout(refresh, Math.max(0, next - Date.now()));
      }
    }
    async function refresh() {
      if (disposed) return;
      if (expires && Date.now() >= expires) return halt(expired);
      controller = new AbortController();
      const {signal} = controller;
      state.textContent = t("Оновлюємо каталог HIBP…", "Refreshing the HIBP catalog…");
      try {
        const data = await api("/api/personal/breaches", {
          method:"POST", body:{consent:"hibp-public-catalog-v1"}, signal,
        });
        if (signal.aborted) return;
        if (expires && Date.now() >= expires) return halt(expired);
        const incoming = readCatalog(data);
        for (const item of incoming.items) {
          if (snapshot && !seen.has(item.id)) fresh.add(item.id);
          seen.add(item.id);
        }
        snapshot = incoming;
        stale = false;
        lastFetch = Date.now();
        render();
        controller = null;
        if (expires) schedule();
        else halt(t("Оновлено. Автоматичні запити вимкнено.", "Updated. Automatic requests are off."));
      } catch (error) {
        if (signal.aborted) return;
        stale = Boolean(snapshot);
        staleNote.textContent = stale ? staleText : "";
        const reason = error?.status === 429 ? t("Запити обмежено. Спробуйте пізніше.", "Rate limited. Try again later.") :
          t("Отримати каталог не вдалося. Стан невідомий.", "Catalog unavailable. Status unknown.");
        halt(reason + t(" Повторів не буде.", " No automatic retries."));
      }
    }
    function ask(repeat) {
      if (disposed || !consent.hidden || controller || expires) return;
      once.disabled = watch.disabled = true;
      const confirm = button(repeat ? t("Дозволити моніторинг", "Allow monitoring") :
        t("Дозволити один запит", "Allow one request"), () => {
        if (disposed || consent.hidden || !consent.contains(confirm)) return;
        consent.hidden = true;
        consent.replaceChildren();
        stop.hidden = false;
        stop.focus();
        if (repeat) {
          expires = Date.now() + 8 * HOUR;
          deadline = setTimeout(() => halt(expired), 8 * HOUR);
          if (!stale && snapshot && lastFetch + HOUR > Date.now()) return schedule();
        }
        refresh();
      }, "primary");
      const cancel = button(t("Скасувати", "Cancel"), () => {
        if (disposed || consent.hidden || !consent.contains(cancel)) return;
        consent.hidden = true;
        consent.replaceChildren();
        once.disabled = watch.disabled = false;
        (repeat ? watch : once).focus();
      });
      consent.replaceChildren(
        el("strong", {}, repeat ? t("Дозволити запити щогодини протягом 8 годин?", "Allow hourly requests for 8 hours?") :
          t("Один запит до Have I Been Pwned", "One request to Have I Been Pwned")),
        repeat ? el("p", {}, t("Лише поки відкрито цей інструмент. Якщо каталог оновили менше години тому, використаємо його для першого порівняння. Нові записи з’являться на цьому екрані.",
          "Only while this tool stays open. If the catalog was updated less than an hour ago, it will be reused for the first comparison. New notices will appear here.")) : null,
        el("p", {}, t("HIBP побачить вашу зовнішню IP-адресу та назву й версію Varta. Фільтр залишається на ПК. Звіт можна зберегти вручну.",
          "HIBP will see your public IP address and Varta's name and version. The filter stays on your PC. You can save a report manually.")),
        el("div", {className:"actions"}, confirm, cancel));
      consent.hidden = false;
      confirm.focus();
    }
    return () => {
      disposed = true;
      halt("");
      filter.value = "";
      snapshot = null;
      shown = [];
      seen.clear();
      fresh.clear();
      list.replaceChildren();
    };
  };
})();
