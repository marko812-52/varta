/* Майстер працює без доступу до акаунтів, контактів, мережі та сховища. */
(() => {
  "use strict";
  function guide(lang) {
    const t = (uk, en) => lang === "en" ? en : uk;
    const services = {
      google: {
        name: "Google / Gmail",
        help: [t("Захист акаунта Google", "Secure your Google Account"), t("https://support.google.com/accounts/answer/6294825?hl=uk",
          "https://support.google.com/accounts/answer/6294825?hl=en")],
        recovery: t("В інструкції Google виберіть «Якщо не вдається ввійти» й перейдіть на сторінку відновлення. Скористайтесь звичним захищеним пристроєм.",
        "In Google’s guide, follow the instructions for when you cannot sign in and open the account recovery page. Use a familiar, secure device."),
        sessions: t("У розділі «Безпека» перевірте останні події та «Ваші пристрої». Вийдіть із невідомих сеансів і позначте чужі дії.",
        "Under Security, check recent activity and your devices. Sign out of unfamiliar sessions and report activity that was not yours."),
      },
      microsoft: {
        name: "Microsoft / Outlook",
        help: [t("Відновлення Microsoft", "Microsoft account recovery"), t("https://support.microsoft.com/uk-ua/accounts-billing/manage/how-to-recover-a-hacked-or-compromised-microsoft-account",
          "https://support.microsoft.com/en-us/accounts-billing/manage/how-to-recover-a-hacked-or-compromised-microsoft-account")],
        recovery: t("В інструкції для особистого акаунта Microsoft натисніть «Початок» і виконайте підказки помічника з входу. Для робочого або навчального акаунта зверніться до адміністратора.",
        "For a personal Microsoft account, select the start button in the guide and follow the sign-in helper. For a work or school account, contact your administrator."),
        sessions: t("Перегляньте останні входи. Якщо є чужі, перевірте, що зможете ввійти знову, і в додаткових параметрах безпеки виберіть «Вийти з усіх пристроїв». Це може тривати до 24 годин і не охоплює Xbox.",
        "Review recent sign-ins. If you find any you do not recognize, make sure you can sign in again, then choose to sign out everywhere in advanced security settings. This can take up to 24 hours and excludes Xbox."),
        sessionHelp: [t("Вихід із пристроїв Microsoft", "Sign out of Microsoft on all devices"), t("https://support.microsoft.com/uk-ua/accounts-billing/manage/how-to-sign-out-of-your-microsoft-account-everywhere",
          "https://support.microsoft.com/en-us/accounts-billing/manage/how-to-sign-out-of-your-microsoft-account-everywhere")],
      },
      telegram: {
        name: "Telegram",
        help: [t("Підтримка Telegram", "Telegram support"), "https://telegram.org/support"],
        recovery: t("Якщо втратили SIM-картку або номер раптово перестав працювати, негайно зверніться до оператора, щоб заблокувати стару SIM і повернути номер. Увійдіть зі своїм номером в офіційному застосунку.",
        "If you lost your SIM or your number suddenly stopped working, contact your carrier immediately to block the old SIM and recover your number. Sign in with your number in the official app."),
        sessions: t("У Telegram відкрийте «Налаштування» → «Пристрої» й завершіть сторонні сеанси. Збережіть власний активний сеанс.",
        "Open Telegram Settings → Devices and end unfamiliar sessions. Keep your own active session."),
        sessionHelp: [t("Довідка Telegram про безпеку", "Telegram security FAQ"), t("https://telegram.org/faq/uk",
          "https://telegram.org/faq")],
      },
      instagram: {
        name: "Instagram",
        help: [t("Відновлення Instagram", "Instagram account recovery"), "https://www.instagram.com/hacked/"],
      },
      facebook: {
        name: "Facebook",
        help: [t("Відновлення Facebook", "Facebook account recovery"), "https://www.facebook.com/hacked"],
      },
    };
    const bank = [t("Поради НБУ (PDF, с. 16)", "National Bank of Ukraine guidance (PDF in Ukrainian, p. 16)"), "https://bank.gov.ua/admin_uploads/article/ZG_2023-Q3.pdf?v=5#page=16"];
    const callBank = t("Негайно зателефонуйте до банку за номером на картці. Повідомте про чужі операції та заблокуйте картку. Якщо сторонні отримали доступ до банкінгу, попросіть заблокувати також рахунки й онлайн-банкінг.",
    "Call the number on your bank card immediately. Report unauthorized transactions and block the card. If someone gained access to your banking, ask the bank to block your accounts and online banking as well.");
    const answers = {yes: t("Так", "Yes"), no: t("Ні", "No"), unknown: t("Не знаю", "Not sure")};
    const questions = {
      service: t("Якого акаунта це стосується?", "Which account is affected?"),
      access: t("Залишився доступ хоча б на одному пристрої?", "Are you still signed in on any device?"),
      sessions: t("Бачите незнайомі пристрої або входи?", "Do you see unfamiliar devices or sign-ins?"),
      mailbox: t("Пошта для відновлення теж під загрозою?", "Is your recovery email account also at risk?"),
      money: t("Є ризик для грошей або невідомі списання?", "Is your money at risk or are there unfamiliar charges?"),
    };

    function planFor({service, access, sessions, mailbox, money}) {
      const account = services[service];
      const steps = [];
      const add = (title, text, link) => steps.push({title, text, link});
      if (money === "yes") add(t("Зв’яжіться з банком зараз", "Contact your bank now"), callBank, bank);
      if (money === "unknown") add(t("Перевірте останні платежі", "Check recent payments"),
        t("Самостійно відкрийте застосунок банку. Якщо помітите чужі операції або розкрили дані картки, негайно зателефонуйте за номером на картці та заблокуйте її.",
        "Open your bank’s app directly. If you see unauthorized transactions or have exposed your card details, call the number on your card immediately and block it."), bank);
      if (mailbox === "yes") add(t("Захистіть пошту для відновлення", "Secure your recovery email"),
        t("Відновіть контроль через офіційний сайт пошти. Змініть пароль, завершіть чужі сеанси й перевірте пересилання. Доти оберіть інший доступний спосіб підтвердження.",
        "Recover access through the email provider’s official website. Change your password, end unfamiliar sessions and check forwarding settings. Use another available verification method until then."));
      if (mailbox === "unknown") add(t("Перевірте резервну пошту", "Check your recovery email"),
        t("Перевірте доступ, останні входи й пересилання. Якщо помітите чужі дії, захистіть скриньку перед надсиланням туди коду.",
        "Check access, recent sign-ins and forwarding settings. If you notice unfamiliar activity, secure the mailbox before sending a code there."));

      if (access !== "yes") {
        const unsure = access === "unknown";
        add(unsure ? t("Перевірте, чи є доступ", "Check whether you still have access") : t("Поверніть доступ", "Recover access"),
          (unsure ? t("Відкрийте застосунок на своїх пристроях. Якщо вже ввійшли, збережіть цей сеанс. Якщо входу немає, скористайтеся відновленням. ",
          "Open the app on your devices. If you are already signed in, keep that session. If you cannot sign in, use account recovery. ") : "") +
          (account.recovery || t("Відкрийте сторінку відновлення ", "Open the recovery page for ") + account.name + t(" на знайомому захищеному пристрої. Виберіть проблему зі входом і виконайте кроки перевірки особи.",
          " on a familiar, secure device. Choose your sign-in issue and follow the steps to verify your identity.")), account.help);
      }
      const login = service === "telegram"
        ? t("Не виходьте з єдиного активного сеансу. Відкрийте «Налаштування» → «Приватність і безпека», увімкніть двоетапну перевірку й перевірте резервну пошту.",
        "Keep your last active session open. In Settings → Privacy and Security, enable two-step verification and check your recovery email.")
        : t("Задайте новий унікальний пароль. Перевірте номер, пошту та способи підтвердження входу, видаліть чужі й увімкніть двоетапну перевірку.",
        "Set a new, unique password. Review your phone number, email and sign-in methods, remove unfamiliar ones and enable two-step verification.");
      add(access === "yes" ? t("Захистіть вхід", "Secure your sign-in") : t("Після входу захистіть акаунт", "Secure the account once you are signed in"), login,
        access === "yes" && service !== "telegram" ? account.help : undefined);
      const titles = {yes: t("Завершіть чужі сеанси", "End unfamiliar sessions"), unknown: t("Перевірте активні сеанси", "Review active sessions"), no: t("Перевірте історію входів", "Review your sign-in history")};
      add(titles[sessions], account.sessions ||
        t("У Центрі облікових записів відкрийте «Пароль і безпека» та перегляньте, де ви ввійшли. Виберіть потрібний профіль і вийдіть із невідомих пристроїв.",
        "In Accounts Center, open Password and security and check where you are signed in. Choose the affected profile and sign out of unfamiliar devices."), account.sessionHelp);
      if (service === "google" || service === "microsoft") {
        add(t("Перевірте налаштування пошти", "Review email settings"), t("Приберіть невідомі правила пересилання та фільтри. Відкличте доступ незнайомих застосунків.",
        "Remove unfamiliar forwarding rules and filters. Revoke access for apps you do not recognize."));
      }
      const warning = t("Можливо, хтось має доступ до мого акаунта ", "Someone may have access to my account on ") + account.name +
        t(". Не відкривайте посилання з останніх повідомлень, не надсилайте гроші чи коди. Якщо отримали від мене дивне прохання, зателефонуйте мені за вже відомим вам номером.",
        ". Please avoid links in my recent messages and do not send money or codes. If you received an unusual request from me, call me on a number you already know.");
      return {name: account.name, steps, warning};
    }
    return {planFor, questions, services, answers, t};
  }

  function mount(root, {el, button, copy, lang}) {
    const {planFor, questions, services, answers, t} = guide(lang);
    const controls = {};
    const error = el("p", {className: "status warn", role: "alert"});
    const fields = Object.entries(questions).map(([key, label]) => {
      const options = key === "service" ? services : answers;
      const select = el("select", {required: true, autocomplete: "off"},
        el("option", {value: "", disabled: true, selected: true}, t("Оберіть відповідь", "Choose an answer")),
        Object.entries(options).map(([value, option]) => el("option", {value}, option.name || option)));
      select.onchange = () => { error.textContent = ""; };
      controls[key] = select;
      return el("label", {className: "task"}, label, select);
    });
    function reset() {
      for (const control of Object.values(controls)) control.value = "";
      error.textContent = "";
    }
    function edit() {
      root.replaceChildren(
        el("p", {className: "warn"}, t("Якщо гроші під загрозою, одразу зателефонуйте до банку за номером на картці.",
          "If your money is at risk, call your bank immediately using the number on your card.")),
        el("p", {}, t("Оберіть відповіді для короткого плану. Varta не перевіряє акаунт і не зберігає відповіді. Нікому не передавайте паролі та коди.",
          "Answer these questions for a short action plan. Varta does not check your account or save your answers. Never share passwords or codes.")),
        ...fields, error,
        el("div", {className: "actions"},
          button(t("Показати план дій", "Show action plan"), show, "primary"),
          button(t("Очистити відповіді", "Clear answers"), () => { reset(); controls.service.focus(); })));
    }
    function show() {
      const values = {};
      for (const [key, control] of Object.entries(controls)) {
        if (!control.value) {
          error.textContent = t("Оберіть відповідь на запитання «", "Choose an answer for “") + questions[key] + "»";
          control.focus();
          return;
        }
        values[key] = control.value;
      }
      error.textContent = "";
      const {name, steps, warning} = planFor(values);
      const heading = el("h3", {tabIndex: -1}, t("План дій для ", "Action plan for ") + name);
      const contacts = el("h3", {tabIndex: -1}, t("Попередьте знайомих", "Warn your contacts"));
      const status = el("p", {role: "status", className: "status"});
      const message = el("p", {className: "panel", tabIndex: -1}, warning);
      const back = () => { edit(); controls.service.focus(); };
      root.replaceChildren(heading,
        el("p", {className: "note"}, t("Використовуйте захищений пристрій. Офіційні сайти відкриються в новій вкладці лише після натискання.",
          "Use a secure device. Official sites open in a new tab only when you select a link.")),
        el("div", {className: "actions"}, button(t("До тексту попередження", "Go to warning message"), () => contacts.focus()), button(t("Змінити відповіді", "Edit answers"), back)),
        ...steps.map(({title, text, link}, i) => el("div", {className: "panel"},
          el("strong", {className: !i && values.money === "yes" ? "warn" : ""}, (i + 1) + ". " + title),
          el("p", {}, text),
          link && el("p", {}, el("a", {href: link[1], target: "_blank", rel: "noopener noreferrer"}, link[0])))),
        contacts, el("p", {}, t("Зв’яжіться з ними іншим перевіреним способом. Varta нічого не надсилає.",
          "Use another trusted channel to contact them. Varta does not send any messages.")),
        message,
        el("div", {className: "actions"},
          button(t("Копіювати попередження", "Copy warning"), async () => {
            if (!await copy(warning, status) && message.isConnected) {
              message.focus();
              window.getSelection()?.selectAllChildren(message);
            }
          }, "primary"),
          button(t("Почати заново", "Start over"), () => { reset(); back(); })), status);
      heading.focus();
    }
    edit();
    return () => { reset(); root.replaceChildren(); };
  }
  if (typeof window === "undefined") {
    module.exports = {planFor: (input, lang) => guide(lang).planFor(input)};
  } else window.VartaTools.recovery = mount;
})();
