/* Local navigation and report summaries. Opening this screen never starts a check. */
(() => {
  "use strict";
  const locale = window.VartaLocale;
  const tr = locale.t;
  function distribution(h, values) {
    const levels = ["critical", "high", "medium", "low", "info"];
    const counts = levels.map(key => Number.isSafeInteger(values[key]) && values[key] > 0 ? values[key] : 0);
    const total = counts.reduce((a,b) => a+b, 0);
    if (!total) return null;
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox","0 0 100 5");
    svg.setAttribute("preserveAspectRatio","none");
    svg.setAttribute("aria-hidden","true");
    let offset = 0;
    levels.forEach((key,i) => {
      if (!counts[i]) return;
      const rect = document.createElementNS(svg.namespaceURI, "rect");
      const width = counts[i]*100/total;
      for (const [k,v] of Object.entries({x:offset,y:0,width,height:5,class:"bar-"+key})) rect.setAttribute(k,v);
      svg.append(rect);
      offset += width;
    });
    const label = levels.map((s,i) => s+" "+counts[i]).join(" · ");
    return h("span", {class:"severity-strip",role:"img",title:label,"aria-label":label}, svg);
  }
  window.VartaOverview = async (root, {h, icon, api, show, runAction, openResult, fmtDate, sample, viaLan, busy, language}) => {
    const button = (label, onclick, cls = "") => h("button", {type:"button", class:cls, onclick}, label);
    const card = (name, title, body, onclick) => button([
      h("span", {class:"ov-icon"}, icon(name)),
      h("span", {}, h("strong", {}, title), h("small", {}, body)),
    ], onclick, "ov-card");
    const start = (id, title) => () => { show("chat"); runAction("start:" + id, title); };
    const heading = (title, action) => h("div", {class:"ov-line"}, h("h2", {}, title), action);
    const recent = h("div", {class:"ov-recent", "aria-live":"polite"}, tr("Читаємо історію…","Reading history…"));
    const switcher = button(tr("EN","УКР"), () => language(tr("en","uk")), "ov-language");
    switcher.setAttribute("aria-label",tr("Switch to English","Перейти на українську"));
    root.replaceChildren(
      h("header", {class:"ov-line"},
        h("h1", {}, tr("Огляд безпеки","Security overview")),
        h("div",{class:"ov-actions"}, switcher, button([icon("grade"), tr("Зразок звіту","Sample report")], sample, "ov-sample"))),
      h("section", {class:"ov-start"},
        busy ? heading(tr("Триває перевірка","Audit in progress"), button(tr("Переглянути хід","View progress"), () => show("progress"), "primary"))
          : heading(tr("Новий аудит","New audit"), button([icon("chat"),tr("Описати завдання","Describe the task")], () => show("chat"), "ov-link")),
        busy ? null : h("div", {class:"ov-grid"},
          card("globe", tr("Вебсайт","Website"), tr("HTTPS, заголовки, cookies","HTTPS, headers, cookies"), start("web",tr("Сайт","Website"))),
          viaLan ? null : card("code",tr("Код проєкту","Source code"),tr("Залежності та секрети","Dependencies and secrets"), start("code",tr("Мій проєкт","My project"))),
          card("mail",tr("Пошта й домен","Email and domain"),"SPF, DKIM, DMARC, DNS",start("mail",tr("Пошта і домен","Email and domain")))),
        busy ? null : h("p", {}, tr("Вкажіть свій ресурс і перевірте план перед запуском. Для активних дій потрібен дозвіл.",
          "Check the target and review your plan before starting. Active checks require permission."))),
      h("section", {},
        heading(tr("Діагностика","Diagnostics"), button(tr("Усі інструменти →","All tools →"), () => show("personal"), "ov-link")),
        h("div", {class:"ov-grid"},
          card("laptop",tr("Аудит Windows","Windows audit"),viaLan ? tr("Інструкція та звіти","Guide and reports") : tr("13 показників захисту","13 security indicators"), () => show("personal","device")),
          card("pulse",tr("Мережа та VPN","Network and VPN"),viaLan ? tr("Клієнти для Windows","Windows clients") : tr("Маршрути, DNS і тунелі","Routes, DNS and tunnels"), () => show("personal","vpn")),
          card("shield",tr("Моніторинг витоків","Breach monitor"),viaLan ? tr("Сервіси сповіщень","Notification services") : tr("Нові публічні інциденти","Recent public incidents"), () => show("personal","breaches")))),
      h("section", {}, heading(tr("Останні звіти","Recent reports"),button(tr("Історія →","History →"), () => show("history"), "ov-link")),recent));
    if (viaLan) {
      recent.replaceChildren(tr("Перейдіть до історії, щоб переглянути доступні звіти з ПК.","Open History to view reports shared by the PC."));
      return;
    }
    try {
      const rows = await api("/api/personal/recent");
      if (!rows.length) {
        recent.replaceChildren(h("div", {class:"ov-empty"}, icon("history"),
          h("div", {}, h("strong", {}, tr("Ще немає звітів","No reports yet")),
            h("small", {}, tr("Після аудиту тут з’являться оцінки, пріоритетні знахідки й неповні перевірки.",
              "After an audit, see scores, priority findings and coverage gaps here.")))));
        return;
      }
      const status = {open:tr("Відкрито","Open"), progress:tr("У роботі","In progress"),
        recheck:tr("Перевірити повторно","Retest"), accepted:tr("Ризик прийнято","Accepted")};
      recent.replaceChildren(...rows.map(r => {
        const {critical=0, high=0} = r.summary;
        const work = r.review_unavailable ? tr("Реєстр недоступний","Tracker unavailable") :
          Object.keys(status).filter(key => r.work?.[key]).map(key => status[key]+" "+r.work[key]).join(" · ");
        return button([
          h("b", {class:"ov-score"}, r.score == null ? "—" : r.score + "/100"),
          h("span", {class:"ov-target"}, h("strong", {}, r.targets.join(", ")),
            h("small", {}, fmtDate(r.started_at)), work && h("small", {}, work)),
          h("span", {},h("span", {class:critical + high ? "ov-severe" : ""}, "Critical " + critical + " · High " + high), distribution(h,r.summary)),
          r.incomplete ? h("span", {class:"pill pill-warn"},tr("Неповна оцінка","Incomplete")) : h("span", {},tr("Відкрити →","Open →"))
        ], () => openResult(r.scan_id), "ov-row");
      }));
    } catch {
      recent.replaceChildren(tr("Не вдалося прочитати історію. ","Could not read history. "),button(tr("Повторити","Retry"), () => show("overview")));
    }
  };
})();
