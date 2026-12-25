/* Only explicit navigation actions. No network requests or report content in the search index. */
(() => {
  "use strict";
  const tr = window.VartaLocale.t;
  window.VartaJump = ({h, show, viaLan}) => {
    const dialog = document.getElementById("jump-dialog");
    const trigger = document.getElementById("jump");
    const tools = [
      ["device","Аудит Windows","Windows audit","defender bitlocker rdp uac firewall брандмауер secure boot json"],
      ["vpn","Мережа та VPN","Network and VPN","ip dns proxy wi-fi tunnel тунель проксі"],
      ["breaches","Моніторинг витоків","Breach monitor","hibp email пошта інциденти incidents"],
      ["checksum","Звірити файл","Verify a file","hash sha256 sha-256 сума хеш"],
      ["messages","Посилання й повідомлення","Links and messages","qr url phishing фішинг шахрайство"],
      ["connection","Моє з’єднання","My connection","browser браузер мережа"],
      ["password","Створити пароль","Generate a password","пароль генератор generate"],
      ["plan","Особистий план","Account checklist","2fa mfa акаунти"],
      ["footprint","Мій цифровий слід","Digital footprint","privacy приватність"],
      ["text","Приховати дані в тексті","Redact text","маскувати mask"],
      ["photo","Очистити фото","Clean a photo","gps exif фото image"],
      ["publish","Перед публікацією","Before publishing","оголошення"],
      ["recovery","Відновити акаунт","Account recovery","зламали"],
      ["lost","Після втрати телефона","Lost phone","sim android iphone"],
    ];
    function open() {
      if (document.querySelector("dialog[open]") || !document.getElementById("locked").hidden) return;
      const rows = Array.from(document.querySelectorAll(".nav nav button"))
        .filter(node => !viaLan || node.dataset.screen !== "permits")
        .map(node => [node.textContent.trim(), node.dataset.screen, () => show(node.dataset.screen)]);
      for (const [id,uk,en,keywords] of tools) {
        rows.push([tr(uk,en), [uk,en,keywords].join(" "), () => show("personal",id)]);
      }
      const box = h("div",{class:"jump-items"});
      const input = h("input",{type:"search",autocomplete:"off",spellcheck:"false",
        placeholder:tr("Розділ, інструмент або термін","Section, tool or keyword"),
        "aria-label":tr("Швидкий пошук","Quick search")});
      const close = h("button",{type:"button",onclick:()=>dialog.close(),"aria-label":tr("Закрити","Close")},"Esc");
      dialog.replaceChildren(h("div",{class:"jump-head"},input,close),box);
      function render() {
        const words = input.value.toLowerCase().trim().split(/\s+/);
        const results = rows.filter(([title,keywords]) => words.every(word =>
          (title+" "+keywords).toLowerCase().includes(word)));
        box.replaceChildren(...results.map(([title,_,action]) => h("button",{type:"button",onclick:() => {
          dialog.close();
          action();
        }}, title,h("span",{"aria-hidden":"true"},"↗"))));
        if (!results.length) box.append(h("p",{role:"status"},tr("Нічого не знайдено","No matches")));
        box.scrollTop = 0;
      }
      input.oninput = render;
      dialog.onkeydown = e => {
        const buttons = Array.from(box.querySelectorAll("button"));
        if (!buttons.length) return;
        if (e.key === "Enter" && e.target === input) {
          e.preventDefault();
          buttons[0].click();
        }
        if (["ArrowUp","ArrowDown"].includes(e.key)) {
          e.preventDefault();
          const i = buttons.indexOf(e.target) + (e.key === "ArrowDown" ? 1 : -1);
          (buttons[i] || input).focus();
        }
      };
      render();
      dialog.showModal();
      input.focus();
    }
    dialog.onclose = () => { dialog.replaceChildren(); dialog.onkeydown=null; };
    trigger.onclick = open;
    addEventListener("keydown", e => {
      if (!(e.ctrlKey || e.metaKey) || e.altKey || e.code !== "KeyK") return;
      e.preventDefault();
      if (!e.repeat) dialog.open ? dialog.close() : open();
    });
  };

  window.VartaCompare = (root, items, {h,api,fmtDate,comparison}) => {
    root.replaceChildren();
    const groups = new Map();
    for (const item of items) {
      const key = JSON.stringify([[...item.targets].sort(),[...(item.kinds || [])].sort()]);
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(item);
    }
    const choices = [...groups.values()].filter(g => g.length > 1);
    if (!choices.length) return;
    const select = label => h("select", {"aria-label":label});
    const group = select(tr("Цілі","Targets"));
    const older = select(tr("Базовий звіт","Baseline report"));
    const newer = select(tr("Новий звіт","Later report"));
    const result = h("div",{"aria-live":"polite"});
    const go = h("button",{type:"button",class:"primary"},tr("Порівняти","Compare"));
    const label = field => h("label", {},field.getAttribute("aria-label"),field);
    root.append(h("section",{class:"card comparison-card"},h("h3",{},tr("Порівняти два звіти","Compare two reports")),
      h("div",{class:"compare-fields"},label(group),label(older),label(newer),go),result));
    const option = row => h("option",{value:row.scan_id},new Date(row.started_at).toLocaleString(
      tr("uk-UA","en-GB"), {dateStyle:"medium",timeStyle:"medium"}), " · ",row.score == null ? "—" : row.score + "/100",
      row.incomplete ? tr(" · неповний"," · partial") : "");
    choices.forEach((rows,i) => group.append(h("option",{value:i},rows[0].targets.join(", ")," · ",(rows[0].kinds || []).join(", "))));
    let revision = 0;
    function reset() {
      revision++;
      result.replaceChildren();
      go.disabled = !newer.value || !older.value;
    }
    function updateBase() {
      const rows = choices[group.selectedIndex];
      const previous = older.value;
      const date = Date.parse(rows[newer.selectedIndex].started_at);
      older.replaceChildren(...rows.filter(row=>Date.parse(row.started_at)<date).map(option));
      if ([...older.options].some(o=>o.value===previous)) older.value = previous;
      reset();
    }
    group.onchange = () => {
      newer.replaceChildren(...choices[group.selectedIndex].slice(0,-1).map(option));
      updateBase();
    };
    newer.onchange = updateBase;
    older.onchange = reset;
    group.onchange();
    go.onclick = async () => {
      const request = ++revision;
      go.disabled = true;
      result.replaceChildren(tr("Порівнюємо…","Comparing…"));
      try {
        const diff = await api("/api/personal/compare/"+encodeURIComponent(older.value)+"/"+encodeURIComponent(newer.value));
        if (request !== revision || !result.isConnected) return;
        const line = diff.comparable && diff.before != null && diff.after != null
          ? diff.before+" → "+diff.after+" / 100"
          : tr("Оцінки непорівнювані","Scores are not comparable");
        const details = comparison(diff);
        if (details) details.open = true;
        const values = [[tr("Нове","New"), diff.new], [tr("Без змін","Unchanged"),diff.unchanged],
          [tr("Виправлено","Fixed"),diff.fixed],[tr("Не підтверджено","Unconfirmed"),diff.not_retested]];
        result.replaceChildren(h("h3",{},line),
          h("div",{class:"compare-grid"},values.map(([title,count])=>h("div",{},h("strong",{},count),title))));
        if (details) result.append(details);
      } catch {
        if (request === revision) result.replaceChildren(tr("Не вдалося зіставити звіти. Оновіть історію.","Could not compare reports. Refresh History."));
      } finally { if (request === revision) go.disabled = false; }
    };
  };
})();
