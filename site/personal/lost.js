/* Дії виконує власник телефона. Позначки існують лише до виходу з цього екрана. */
(() => {
  "use strict";
  function createGuide(lang) {
    const t = (uk, en) => lang === "en" ? en : uk;
    const safety = t("Якщо вам загрожує небезпека, перейдіть у безпечне місце й викличте поліцію. В Україні телефонуйте 102. Не йдіть за незнайомою адресою на карті самі.",
    "If you are in danger, go somewhere safe and call the police. In Ukraine, dial 102. Do not go alone to an unfamiliar address shown on a map.");
    const warning = t("Не переходьте за посиланнями з повідомлень «Телефон знайдено». Нікому не передавайте паролі, код розблокування й коди підтвердження.",
    "Ignore links in messages claiming your phone was found. Never share passwords, your screen lock code or verification codes.");
    const platforms = {
      android: {
        lock: t("Android · У Центрі пошуку Google виберіть свій телефон і позначте його як загублений. Для блокування телефон має бути ввімкнений, підключений до інтернету й налаштований для пошуку.",
        "Android · Open Google Find Hub, select your phone and mark it as lost. To lock the phone, it must be on, online and set up for device finding."),
        route: [t("Центр пошуку Google", "Google Find Hub"), "https://www.google.com/android/find/"],
        help: [t("Умови пошуку Android", "Requirements for finding an Android device"), t("https://support.google.com/accounts/answer/6160491?hl=uk",
          "https://support.google.com/accounts/answer/6160491?hl=en")],
        access: [t("Вхід у Google без телефона", "Sign in to Google without your phone"), t("https://support.google.com/accounts/answer/185834?hl=uk",
          "https://support.google.com/accounts/answer/185834?hl=en")],
      },
      iphone: {
        lock: t("iPhone · В iCloud виберіть свій iPhone і позначте його втраченим. Не вилучайте його з Локатора, щоб зберегти замок активації. Якщо Локатор був вимкнений, негайно змініть пароль облікового запису Apple.",
        "iPhone · Select your iPhone in iCloud and mark it as lost. Keep it in Find My to retain Activation Lock. If Find My was off, change your Apple Account password immediately."),
        route: [t("Локатор Apple", "Apple Find My"), "https://www.icloud.com/find/"],
        help: [t("Поради Apple після крадіжки", "Apple guidance for a stolen iPhone"), t("https://support.apple.com/uk-ua/120837",
          "https://support.apple.com/en-us/120837")],
        access: [t("Відновлення доступу до Apple", "Recover your Apple Account"), t("https://support.apple.com/uk-ua/102656",
          "https://support.apple.com/en-us/102656")],
      },
    };

    function stepsFor(platform) {
      const devices = Object.hasOwn(platforms, platform) ? [platforms[platform]] : Object.values(platforms);
      return [
        {
          title: t("Зателефонуйте до банку", "Call your bank"),
          lines: [t("З іншого телефона наберіть номер на картці або на офіційному сайті банку. Повідомте про втрату, попросіть заблокувати доступ до банкінгу й захистити рахунки. Одразу повідомте про чужі операції.",
          "Use another phone to call the number on your card or your bank’s official website. Report the loss and ask the bank to block mobile banking access and secure your accounts. Report unauthorized transactions immediately.")],
          links: [[t("Поради НБУ (PDF, с. 11)", "National Bank of Ukraine guidance (PDF in Ukrainian, p. 11)"), "https://talan.bank.gov.ua/uploads/navchalni_materialy/prezentatsiia-do-zaniattia-poradi-z-kiberbezpeki-ta-skhemi-shakhraistva-u-voiennii-chas-2023.pdf?v=6#page=11"]],
        },
        {
          title: t("Спробуйте заблокувати екран", "Try to lock the screen"),
          lines: [...devices.map(device => device.lock), t("Скористайтеся іншим довіреним пристроєм. Якщо пошук недоступний, не чекайте на нього. Перейдіть до наступного кроку.",
          "Use another trusted device. If the location service is unavailable, move to the next step without waiting.")],
          links: devices.flatMap(device => [device.route, device.help]),
          addresses: devices.map(device => device.route[1]),
        },
        {
          title: t("Захистіть свій номер", "Protect your phone number"),
          lines: [t("Негайно зверніться до оператора через офіційну підтримку. Попросіть заблокувати втрачену SIM або eSIM та уточніть, як відновити номер. Повторіть для кожного номера на телефоні.",
          "Contact your mobile carrier immediately through its official support channel. Ask the carrier to block the lost SIM or eSIM and explain how to recover your number. Repeat for each number on the phone.")],
          links: [[t("Поради Google щодо SIM та акаунта", "Google guidance on your SIM and account"), t("https://support.google.com/accounts/answer/7177579?hl=uk",
            "https://support.google.com/accounts/answer/7177579?hl=en")]],
        },
        {
          title: t("Захистіть пошту й інші акаунти", "Secure your email and other accounts"),
          lines: [t("Для входу спробуйте інший довірений пристрій або резервний спосіб. Перевірте дані відновлення пошти та змініть паролі, якщо хтось міг їх дізнатися. Завершіть сеанси пошти й месенджерів на втраченому телефоні та невідомих пристроях. Попередьте близьких іншим каналом.",
          "Sign in from another trusted device or use a backup method. Check your email recovery details and change any passwords that may have been exposed. End email and messaging sessions on the lost phone and unfamiliar devices. Warn your contacts through a different channel.")],
          links: [...devices.map(device => device.access), [t("Втрата телефона й сеанси Telegram", "Lost phones and Telegram sessions"), t("https://telegram.org/faq/uk",
            "https://telegram.org/faq")]],
        },
        {
          title: t("Повідомте про крадіжку", "Report the theft"),
          lines: [t("Якщо телефон викрали, зверніться до поліції. Збережіть докази підозрілих операцій для банку й поліції. Для робочого телефона повідомте також адміністратора.",
          "If your phone was stolen, contact the police. Keep evidence of suspicious transactions for the bank and police. If it is a work phone, also notify your administrator.")],
          links: [[t("Контакти Національної поліції України", "National Police of Ukraine contacts (in Ukrainian)"), "https://npu.gov.ua/kontakti"]],
        },
      ];
    }
    return {stepsFor, safety, warning, t};
  }

  function mount(root, {el, button, navigate, lang}) {
    const {stepsFor, safety, warning, t} = createGuide(lang);
    const guide = el("div", {className:"lost-guide stack"});
    const print = el("div", {className:"lost-print"});
    const mode = el("select", {}, ...[["all", t("Android або iPhone", "Android or iPhone")], ["android", "Android"], ["iphone", "iPhone"]]
      .map(([value, name]) => el("option", {value}, name)));
    const progress = el("p", {role:"status", className:"status"});
    const cards = el("div", {className:"stack"});
    const marked = new Set();
    function jump(index) {
      const target = cards.querySelector("#lost-step-" + index);
      target.focus({preventScroll:true});
      target.scrollIntoView({block:"center", behavior:"instant"});
    }
    const printNote = el("p", {className:"note", role:"status"},
      t("На друк піде список без позначок. Щоб приховати адресу сторінки, вимкніть колонтитули у вікні друку.",
        "The printed list omits check marks. Turn off headers and footers in the print dialog to hide the page address."));

    function render() {
      const steps = stepsFor(mode.value);
      function update() {
        progress.textContent = t("Позначено ", "Reviewed ") + marked.size + t(" із ", " of ") + steps.length +
          (marked.size === steps.length ? t(". Уточніть у банку й оператора, чи виконано запити.",
            ". Check with your bank and carrier that they have handled your requests.") : ".");
      }
      cards.replaceChildren(...steps.map(({title, lines, links}, i) => {
        const check = el("input", {type:"checkbox", checked:marked.has(i)});
        check.setAttribute("aria-describedby", "lost-step-" + i);
        check.onchange = () => {
          if (check.checked) marked.add(i);
          else marked.delete(i);
          update();
        };
        return el("div", {className:"panel stack"},
          el("h3", {id:"lost-step-" + i, tabIndex:-1}, (i + 1) + ". " + title),
          lines.map(line => el("p", {}, line)),
          links.map(([name, href]) => el("a", {href, rel:"noopener noreferrer", target:"_blank"}, name + " ↗")),
          el("label", {}, check, t("Крок ", "Step ") + (i + 1) + t(" переглянуто", " reviewed")));
      }));
      update();
      // Список для друку будується з фіксованих текстів, окремо від інтерактивного екрана.
      print.replaceChildren(el("h2", {}, t("Varta · Після втрати телефона", "Varta · Lost phone checklist")),
        el("p", {}, safety), el("ol", {}, steps.map(({title, lines, addresses}) =>
          el("li", {}, el("strong", {}, title + ". "), lines.join(" "),
            addresses && el("p", {}, addresses.join(" · "))))),
        el("p", {}, warning));
    }
    mode.onchange = () => {
      marked.clear();
      render();
    };
    guide.append(el("strong", {className:"warn"}, safety),
      el("p", {}, t("Зв’яжіться з банком і мобільним оператором якнайшвидше. Якщо поруч є близькі, попросіть допомогти із дзвінками.",
        "Contact your bank and mobile carrier as soon as possible. If someone you trust is nearby, ask for help with the calls.")),
      el("p", {className:"warn"}, warning),
      el("label", {className:"task"}, t("Який телефон втрачено?", "Which phone did you lose?"), mode),
      el("div", {className:"actions"}, button(t("До банку", "Bank"), () => jump(0)),
        button(t("Блокування екрана", "Lock screen"), () => jump(1)), button("SIM", () => jump(2))),
      el("p", {className:"note"}, t("Varta не відстежує й не блокує телефон. Зміна типу телефона й вихід з екрана скидають позначки. Зовнішні сторінки відкриваються за вашим вибором.",
        "Varta does not locate or lock your phone. Switching phone types or leaving this screen clears your selections. External pages open only when you select a link.")),
      progress, cards,
      el("div", {className:"actions"}, button(t("Друкувати список", "Print checklist"), () => {
        if (!CSS.supports("selector(:has(*))") || getComputedStyle(print).display !== "none") {
          printNote.textContent = t("Не вдалося відокремити список для друку. Спробуйте інший браузер.",
            "Could not isolate the checklist for printing. Try another browser.");
          return;
        }
        try { window.print(); }
        catch { printNote.textContent = t("Друк недоступний. Спробуйте меню браузера на цьому пристрої.",
          "Printing is unavailable. Try the browser menu on this device."); }
      }), button(t("Скинути позначки", "Reset selections"), () => { marked.clear(); render(); })),
      printNote,
      el("p", {className:"note"}, t("Помітили чужий вхід? Перехід до відновлення очистить ці позначки.",
        "Noticed an unfamiliar sign-in? Opening account recovery clears these selections.")),
      el("div", {className:"actions"}, button(t("До відновлення акаунта", "Open account recovery"), () => navigate("recovery"), "primary")));
    render();
    root.append(guide, print);
    return () => { marked.clear(); root.replaceChildren(); };
  }

  if (typeof window === "undefined") {
    module.exports = {stepsFor: (input, lang) => createGuide(lang).stepsFor(input)};
  } else window.VartaTools.lost = mount;
})();
