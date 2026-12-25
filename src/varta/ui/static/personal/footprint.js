(() => {
  "use strict";
  const max = 500000;
  const phoneKey = value => value.replace(/\D/g, "").replace(/^38(?=0\d{9}$)/, "");
  function search(query, source) {
    const raw = query.trim().normalize("NFKC");
    if (!raw || raw.length > 128 || !source.trim() || source.length > max) return null;
    const phone = /^[+\d(). \-]+$/.test(raw) && /^0\d{9}$/.test(phoneKey(raw));
    const needle = raw.toLocaleLowerCase("uk").replace(/\s+/gu, " ");
    const text = source.normalize("NFKC").toLocaleLowerCase("uk").replace(/\s+/gu, " ");
    let exact = 0, similar = 0;
    if (phone) {
      for (const [match] of text.matchAll(/(?<!\d)(?:\+?38[ .-]?)?\(?0\d{2}\)?[ .-]?\d{3}[ .-]?\d{2}[ .-]?\d{2}(?!\d)/g)) {
        if (phoneKey(match) === phoneKey(needle)) {
          if (match === needle) exact++;
          else similar++;
        }
      }
    } else {
      const boundary = /[\p{L}\p{N}\p{M}_]/u;
      let pos = 0;
      while ((pos = text.indexOf(needle, pos)) !== -1) {
        const end = pos + needle.length;
        const prev = Array.from(text.slice(Math.max(0, pos - 2), pos)).at(-1);
        const next = Array.from(text.slice(end, end + 2))[0];
        if (boundary.test(prev || "") || boundary.test(next || "") ||
            (needle.includes("@") && (/[.+-]/.test(prev || "") || /^[.-]\p{L}/u.test(text.slice(end,end+3))))) similar++;
        else exact++;
        pos = end;
      }
    }
    return {exact, similar, mask: Array.from(raw).length < 4 ? "•••" :
      Array.from(raw)[0] + "•••" + Array.from(raw).at(-1)};
  }
  function mount(root, {el, button, copy, lang}) {
    const tr = (uk,en) => lang === "en" ? en : uk;
    const services = [
      [tr("Google · Результати з інформацією про вас", "Google · Results about you"), "https://myactivity.google.com/results-about-you",
        tr("Потрібен вхід. Доступ залежить від віку, країни й акаунта. Якщо функції немає, перегляньте власні публікації та зверніться до сайту.", "Sign-in required. Availability depends on your age, country and account. If unavailable, check your own posts and contact the site.")],
      ["Have I Been Pwned", "https://haveibeenpwned.com/",
        tr("Введіть свою пошту на сторінці сервісу. Він охоплює лише відомі йому витоки.", "Enter your email on the service’s website. Its coverage is limited to known breaches.")],
      ["Google Security Checkup", "https://myaccount.google.com/security-checkup",
        tr("Увійдіть у свій акаунт Google і перегляньте рекомендації для пристроїв та входу.", "Sign in to Google and review the recommended steps for devices and sign-ins.")],
    ];
    let request = 0, source = tr("Вставлений текст", "Pasted text"), pending = false;
    const note = text => el("p", {className:"note"}, text);
    const query = el("input", {type:"text", maxLength:128, placeholder:tr("Наприклад, Ластівка", "For example, Skylark")});
    const text = el("textarea", {rows:5, placeholder:tr("Вставте текст своєї публікації…", "Paste your own post here…")});
    const file = el("input", {type:"file", accept:".txt,text/plain"});
    const result = el("div", {role:"status"});
    const reset = () => {
      request++;
      pending = false;
      file.value = "";
      source = tr("Вставлений текст", "Pasted text");
      result.replaceChildren();
    };
    text.oninput = reset;
    query.oninput = () => { if (!pending) result.replaceChildren(); };
    file.onchange = async () => {
      const selected = file.files[0];
      reset();
      text.value = "";
      if (!selected) return;
      if (selected.size > max || !/\.txt$/i.test(selected.name)) {
        result.textContent = tr("Виберіть файл .txt до 500 КБ.", "Choose a .txt file up to 500 KB.");
        return;
      }
      pending = true;
      const id = request;
      result.textContent = tr("Читаємо файл локально…", "Reading the file locally…");
      try {
        const buffer = await selected.arrayBuffer();
        if (id !== request) return;
        const value = new TextDecoder("utf-8", {fatal:true}).decode(buffer);
        if (value.includes("\0")) throw new Error();
        source = tr("Локальний файл · ", "Local file · ") + selected.name;
        text.value = value;
        result.textContent = source + tr(" — готово до пошуку.", " — ready to search.");
      } catch {
        if (id === request) result.textContent = tr("Не вдалося прочитати текст. Перевірте кодування UTF-8.", "Cannot read the text. Check that the file uses UTF-8.");
      } finally { if (id === request) pending = false; }
    };
    function run() {
      if (pending) return;
      const found = search(query.value, text.value);
      if (!found) {
        result.textContent = tr("Вкажіть свій контакт або нікнейм до 128 символів і додайте текст до 500 000 символів або файл .txt.", "Enter a contact or username of up to 128 characters and add up to 500,000 characters of text or a .txt file.");
        return;
      }
      const count = found.exact + found.similar;
      result.replaceChildren(el("div", {className:"panel"},
        el("strong", {}, tr("Збігів — ", "Matches · ") + count + (count ? " · " + found.mask : "")),
        el("p", {}, tr("Точних — ", "Exact · ") + found.exact + tr(". Приблизних — ", ". Similar · ") + found.similar + "."),
        note(source + tr(" · локальний пошук · ", " · local search · ") + new Date().toLocaleTimeString(tr("uk","en-GB"))),
        note(tr("Регістр і зайві пробіли не враховано. Інше оформлення номера або частина довшого слова — приблизний збіг. Нікнейм не доводить належності профілю.", "Case and extra spaces are ignored. Different phone formats and parts of longer words count as similar. A username does not establish profile ownership.")),
        count ? tr("Перевірте, хто може бачити оригінал публікації.", "Review who can see the original post.") : tr("Перевірено лише цей текст. Далі можна переглянути зовнішні сервіси.", "Only this text was checked. You can review external services below.") ));
    }
    root.append(el("h3", {}, tr("Що про мене видно в інтернеті?", "What personal information is visible online?")),
      el("div", {className:"panel stack"},
        el("strong", {}, tr("1. Знайдіть збіги у своєму тексті", "1. Find matches in your own text")),
        note(tr("Це локальний пошук. Varta не шукає в інтернеті.", "This search runs locally. Varta does not search the web.")),
        el("label", {}, tr("Ваша пошта, український номер або нікнейм", "Your email, Ukrainian phone number or username"), query),
        el("label", {}, tr("Текст для пошуку", "Text to search"), text),
        el("label", {}, tr("Або файл .txt у UTF-8 до 500 КБ", "Or a UTF-8 .txt file up to 500 KB"), file),
        el("div", {className:"actions"}, button(tr("Знайти збіги", "Find matches"), run, "primary"),
          button(tr("Спробувати приклад", "Try an example"), () => {
            reset();
            query.value = tr("Ластівка", "Skylark");
            text.value = tr("Автор — Ластівка 🪶\nКоментар від користувача Ластівка_2", "Author · Skylark 🪶\nComment by Skylark_2");
            run();
          }), button(tr("Очистити", "Clear"), () => {reset(); text.value = query.value = ""; })), result));
    const options = names => el("select", {}, names.map(name => el("option", {}, name)));
    const external = el("details", {}, el("summary", {}, tr("2. Перевірте зовнішні сервіси вручну", "2. Review external services manually")));
    const list = el("div", {className:"stack"}, note(tr("Сервіс відкриється за натисканням і побачить ваше підключення. Varta не додає введених даних до адреси. Подальше введення відбувається за правилами сервісу. Доступ з України для вашого акаунта не перевірено.", "Clicking a link opens a third-party website that sees your connection. Varta does not add your input to the URL. Anything you enter there is subject to that service’s policies. Availability may vary by country and account.")));
    const checks = [];
    for (const [name, href, help] of services) {
      const field = options([tr("Не перевірено", "Not checked"), tr("Потрібна дія", "Action needed"), tr("Питань немає", "No concerns"), tr("Недоступно", "Unavailable")]);
      checks.push(field);
      const status = el("span", {role:"status"});
      field.onchange = () => { status.textContent = field.selectedIndex ? tr("Перевірено користувачем", "Reviewed manually") : ""; };
      list.append(el("div", {className:"panel stack"},
        el("a", {href, target:"_blank", rel:"noopener noreferrer"}, name + " ↗"), note(help),
        el("label", {}, tr("Моя позначка", "My status"), field), status));
    }
    const publicView = el("details", {}, el("summary", {}, tr("Що бачать сторонні в моєму профілі?", "What can other people see on my profile?")));
    const categories = [tr("Телефон або пошту", "Phone number or email"), tr("Місце роботи або навчання", "Employer or school"), tr("Адресу й місця перебування", "Address and locations"),
      tr("Фото з видимими особистими даними", "Photos showing personal information"), tr("Список друзів або родичів", "Friends or family list")];
    const visibility = categories.map(() =>
      options([tr("Не перевірено", "Not checked"), tr("Видно", "Visible"), tr("Не видно", "Hidden"), tr("Потрібен вхід", "Sign-in required")]));
    const summary = el("div", {role:"status", className:"panel"});
    function review() {
      const total = state => visibility.filter(field => field.selectedIndex === state).length;
      summary.replaceChildren(el("strong", {}, tr("Видно без входу — ", "Visible without signing in · ") + total(1) + tr(" із ", " of ") + categories.length),
        el("p", {}, tr("Не встановлено — ", "Undetermined · ") + (total(0) + total(3)) + ". " + (total(1)
          ? tr("Звірте аудиторію публікацій. Після змін оновіть сторінку без входу й повторіть огляд.", "Review who can see your posts. Repeat the check after making changes.")
          : tr("Кожна позначка стосується тільки переглянутої сторінки.", "Each selection applies only to the view you reviewed."))));
    }
    visibility.forEach(field => { field.onchange = review; });
    review();
    publicView.append(el("div", {className:"stack"},
      note(tr("Відкрийте публічну адресу свого профілю в окремому приватному вікні без входу. Якщо сервіс просить увійти, виберіть «Потрібен вхід».", "Open your public profile URL in a private window while signed out. Review what is visible.")),
      note(tr("Це ваш ручний огляд. Varta не відкриває сторінку й не пов’язує профілі за іменами. Приватне вікно не приховує підключення від сервісу.", "This is a manual review. Varta does not open or scan your profile.")),
      categories.map((category, i) => el("label", {className:"task"}, category, visibility[i])), summary,
      el("div", {className:"actions"}, button(tr("Скинути огляд", "Reset review"), () => {
        visibility.forEach(field => { field.selectedIndex = 0; });
        review();
      }))));
    external.append(list, publicView);
    const removal = el("details", {}, el("summary", {}, tr("3. Хочу прибрати свої дані", "3. Remove personal information")));
    const where = el("input", {maxLength:500, placeholder:tr("Адреса конкретної сторінки без кодів доступу", "Public page address without access codes")});
    const own = options([tr("Не контролюю", "I cannot edit it"), tr("Можу редагувати", "I can edit it"), tr("Не знаю", "I am unsure")]);
    const advice = el("p", {role:"status"});
    own.onchange = () => {
      advice.textContent = [
        tr("Знайдіть контакт адміністратора сайту-джерела та попросіть вилучити конкретний фрагмент.", "Contact the source website’s administrator and ask to have your information removed."),
        tr("Видаліть фрагмент або обмежте видимість у налаштуваннях профілю. Перевірте сторінку без входу.", "Delete the information or limit visibility, then check the page while signed out."),
        tr("Відкрийте власний профіль та перевірте права редагування. Якщо їх немає, знайдіть адміністратора.", "Check your editing permissions on your own profile. If necessary, contact the administrator."),
      ][own.selectedIndex];
    };
    own.onchange();
    const stage = options([tr("Знайдено", "Found"), tr("Перевірив", "Reviewed"), tr("Звернувся", "Contacted"), tr("Відповідь отримано", "Response received"), tr("Перевірити ще раз", "Check again"), tr("Видалення підтверджено", "Removal confirmed")]);
    const letter = el("textarea", {rows:5});
    const copied = el("p", {role:"status"});
    function draft(en) {
      const page = where.value.trim() || "[URL]";
      letter.value = en ?
        "Hello,\nPlease remove my personal information [type of data] from " + page + ". Please confirm once removed. Thank you." :
        "Вітаю!\nПрошу прибрати мої особисті дані [тип даних] зі сторінки " + page + ". Будь ласка, повідомте, коли їх буде видалено. Дякую.";
      copied.textContent = "";
    }
    where.oninput = () => { letter.value = copied.textContent = ""; };
    letter.oninput = () => { copied.textContent = ""; };
    function download() {
      const lines = checks.map((field, i) => services[i][0] + " — " + field.value);
      if (visibility.some(field => field.selectedIndex)) {
        lines.push(tr("Ручний огляд публічного профілю", "Manual review of public profile"), ...categories.map((name, i) => name + " — " + visibility[i].value));
      }
      lines.push(tr("Видалення — ", "Removal · ") + stage.value, own.value, advice.textContent, tr("Повторно перевірити джерело та пошукову видачу.", "Recheck the source page and search results."));
      const url = URL.createObjectURL(new Blob([lines.join("\n")], {type:"text/plain;charset=utf-8"}));
      el("a", {href:url, download:"varta-plan.txt"}).click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
    removal.append(el("div", {className:"panel stack"},
      el("label", {}, tr("Де опубліковано інформацію?", "Where is the information published?"), where),
      el("label", {}, tr("Чи контролюєте сторінку?", "Do you control the page?"), own), advice,
      note(tr("Вилучення з результатів Google не змінює сайт-джерело. Перевірте пошук окремо на кроці 2.", "Removing a search result does not change the source website. Check search results separately in step 2.")),
      el("div", {className:"actions"}, button(tr("Шаблон українською", "Ukrainian template"), () => draft(false)),
        button("English", () => draft(true))),
      el("label", {}, tr("Чернетка звернення", "Draft request"), letter), note(tr("Перевірте адресу й приберіть зайві дані. Нічого не надсилається.", "Verify the URL and remove unnecessary information. Nothing is sent.")),
      el("div", {className:"actions"}, button(tr("Копіювати чернетку", "Copy draft"), () => letter.value && copy(letter.value, copied)), copied),
      el("label", {}, tr("Етап видалення", "Removal status"), stage),
      el("div", {className:"actions"}, button(tr("Завантажити перелік дій", "Download action list"), download, "primary")),
      note(tr("У файлі будуть лише назви сервісів, категорії ручного огляду, вибрані позначки та кроки без адреси й чернетки.", "The file includes service names, review categories, selected statuses and steps. It excludes your URL and draft."))));
    root.append(external, removal);
    return reset;
  }
  if (typeof window === "undefined") module.exports = {search};
  else window.VartaTools.footprint = mount;
})();
