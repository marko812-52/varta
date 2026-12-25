/* Спільна оболонка сайту й програми. Лише програма передає авторизований API. */
(() => {
  "use strict";
  const tools = window.VartaTools = {};
  const cards = [
    ["device", "Аудит Windows", "Стан захисту й порівняння перевірок", "M2 3h20v14H2zM8 21h8M12 17v4M8 10l3 3 5-6"],
    ["vpn", "Мережа та VPN", "Маршрути, DNS і стан підключення", "M3 4h18v10H3zM12 14v6M4 20h16M7 18v4M17 18v4"],
    ["breaches", "Моніторинг витоків", "Публічні інциденти та сповіщення", "M3 5h18v14H3zM3 6l9 7 9-7M17 13v2M17 17v.1"],
    ["messages", "Посилання й повідомлення", "Знайти ознаки шахрайства", "M3 4h18v13H9l-6 4z M7 9h10M7 13h6"],
    ["footprint", "Мій цифровий слід", "Пошук у тексті й план видалення", "M18 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0M16 16l6 6M7 10h6M10 7v6"],
    ["photo", "Очистити фото", "Замалювати деталі й прибрати геомітки", "M3 3h18v18H3zM3 17l6-6 5 5 3-3 4 4M17 7a1.5 1.5 0 1 1-3 0 1.5 1.5 0 1 1 3 0"],
    ["text", "Приховати дані в тексті", "Замінити контакти й реквізити", "M4 4h16M4 9h11M4 14h16v3H4zM4 21h8"],
    ["connection", "Моє з’єднання", "Що бачать браузер і система", "M2 8q10-9 20 0M5 12q7-7 14 0M8 16q4-4 8 0M11 20h2"],
    ["password", "Створити пароль", "Вибрати довжину й символи", "M14 10a6 6 0 1 1-6-6 6 6 0 0 1 6 6M14 10h9m-3 0v5m-3-5v3"],
    ["plan", "Особистий план", "Сім кроків для захисту акаунтів", "M3 5l2 2 4-4M3 12l2 2 4-4M3 19l2 2 4-4M12 6h9M12 13h9M12 20h9"],
    ["recovery", "Мене зламали", "Повернути доступ і попередити близьких", "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M12 8a4 4 0 1 0 0 8a4 4 0 1 0 0-8M6 6l3 3M15 15l3 3M6 18l3-3M15 9l3-3"],
    ["lost", "Після втрати телефона", "Захистити SIM, гроші та акаунти", "M8 2h8q2 0 2 2v16q0 2-2 2H8q-2 0-2-2V4q0-2 2-2M10 5h4M11 19h2"],
    ["publish", "Перед публікацією", "Підготувати текст і фото оголошення", "M4 3h10l6 6v12H4zM14 3v6h6M8 13h8M8 17h5"],
    ["checksum", "Звірити файл", "Порівняти SHA-256 після завантаження", "M4 3h10l6 6v12H4zM14 3v6h6M8 14l3 3 5-6"],
  ];
  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    if (["textarea", "input"].includes(tag)) {
      node.autocomplete = "off";
      node.spellcheck = false;
      node.setAttribute("autocapitalize", "off");
    }
    Object.assign(node, props);
    node.append(...children.flat().filter(x => x != null && x !== false));
    return node;
  }
  function button(label, onclick, className = "") {
    return el("button", {type: "button", onclick, className}, label);
  }
  async function copy(text, status, english = false) {
    try {
      await navigator.clipboard.writeText(text);
      status.textContent = english ? "Copied. Your clipboard may keep a history." : "Скопійовано. Системний буфер може зберігати історію.";
      return true;
    } catch {
      status.textContent = english ? "Clipboard unavailable. Select the result and copy it manually." : "Буфер недоступний. Виділіть результат і скопіюйте вручну.";
      return false;
    }
  }
  function icon(path) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    const line = document.createElementNS(svg.namespaceURI, "path");
    line.setAttribute("d", path);
    svg.append(line);
    return svg;
  }
  const englishCards = {
    device:["Windows audit", "Security settings and snapshot comparison"],
    vpn:["Network and VPN", "Routes, DNS and tunnels"],
    breaches:["Breach monitor", "Public incidents and notifications"],
    connection:["My connection", "Browser and system diagnostics"],
    checksum:["Verify a file", "Compare the SHA-256 checksum"],
    messages:["Links and messages", "Identify signs of fraud"],
    photo:["Clean a photo", "Redact details and remove geotags"],
    text:["Redact text", "Mask contacts and identifiers"],
    footprint:["Digital footprint", "Review text and removal options"],
    password:["Generate a password", "Choose length and characters"],
    plan:["Account checklist", "Seven steps for your accounts"],
    publish:["Before publishing", "Prepare a photo and description"],
    recovery:["Account recovery", "Restore access after an incident"],
    lost:["Lost phone", "Protect your SIM, money and accounts"],
    demo:["Try an example", "Inspect a sample delivery message"],
  };
  window.mountPersonal = (root, navigate, api, lang = "uk") => {
    let cleanup, session = {};
    function close() {
      cleanup?.();
      cleanup = null;
      root.replaceChildren();
    }
    function reset() {
      close();
      session = {};
    }
    function show(key, focus = true) {
      close();
      const demo = key === "demo";
      const item = cards.find(([id]) => id === (demo ? "messages" : key));
      const en = lang === "en";
      const heading = el("h2", {tabIndex: -1}, item ? (en ? englishCards[item[0]][0] : item[1]) : en ? "Tools" : "Інструменти");
      const clear = button(en ? "Clear session" : "Очистити все", () => {
        reset();
        navigate("");
        root.append(el("p", {role:"status"}, en ? "Session cleared. Saved files and the saved checklist remain on this PC." : "Тимчасові дані очищено. Збережені файли й план на ПК залишились."));
      });
      clear.title = en ? "Clear temporary data for these tools" : "Очистити тимчасові дані розділу «Інструменти»";
      root.append(el("div", {className:"personal-head"},
        item && button(en ? "← All tools" : "← Усі інструменти", () => navigate("")), heading, clear));
      if (!item) {
        const top = el("div", {className:"tool-grid tool-featured"});
        const grid = el("div", {className:"tool-grid"});
        const guides = el("div", {className:"tool-grid guides"});
        for (const [id, title, sub, path] of [...cards,
          ["demo", "Спробувати приклад", "Розібрати повідомлення про доставку", "M7 3l14 9-14 9z"]]) {
          const card = button(icon(path), () => navigate(id), "tool-card");
          card.dataset.tool = id;
          const [name, description] = en ? englishCards[id] : [title, sub];
          card.append(el("strong", {}, name), el("span", {}, description));
          if (["device","vpn","breaches"].includes(id)) top.append(card);
          else if (["publish","recovery","lost","demo"].includes(id)) guides.append(card);
          else grid.append(card);
        }
        root.append(top, el("h3", {}, en ? "Local tools" : "Локальні інструменти"), grid, el("h3", {}, en ? "Guides and examples" : "Інструкції та приклади"), guides, el("p", {className:"note"},
          en ? "Switching tools clears the form. Checklist selections last until you leave Tools." : "Перехід до іншого інструмента очищає поля. Позначки плану залишаються до виходу з розділу."));
      } else {
        const body = el("div", {className:"tool-body stack"});
        root.append(body);
        const local = en;
        body.lang = local ? "en" : "uk";
        cleanup = tools[item[0]](body, {el, button, copy:(value,node) => copy(value,node,local), api,
          session, demo, navigate, lang:body.lang});
      }
      if (focus) {
        heading.focus({preventScroll:true});
        if (root.classList.contains("screen")) window.scrollTo({top:0, behavior:"instant"});
        else root.scrollIntoView({block:"start", behavior:"instant"});
      }
    }
    addEventListener("pagehide", reset);
    return {show, reset, setLanguage:next => {lang = next;}};
  };
})();
