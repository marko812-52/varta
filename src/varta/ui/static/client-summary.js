/* Стислий підсумок для замовника складається з локальних фраз і лічильників.
 * Не копіюємо жодних рядків звіту, включно з назвами, оцінками й описами помилок. */
(() => {
  "use strict";
  // Локалізуємо тільки власні фрази, окремо від будь-якого тексту звіту.
  function createSummary(lang) {
    const tr = (uk, en) => lang === "en" ? en : uk;
    const owner = tr("Власник", "Owner");
    const admin = tr("Адміністратор або хостинг", "Administrator or hosting provider");
    const dev = tr("Розробник", "Developer");
    const titleText = tr("Підсумок для замовника", "Client summary");
    const headingText = "Varta · " + titleText;
    const firstSteps = tr("З чого почати", "Where to start");
    const severity = new Map([
      ["critical", tr("критичний", "critical")], ["high", tr("високий", "high")], ["medium", tr("середній", "medium")], ["low", tr("низький", "low")],
    ]);
    const levels = [...severity.keys()];
    const priorityLimit = 5;
    const actions = new Map();
    function action(category, checks, role, title, step) {
      const item = {role, title, step};
      for (const check of checks) actions.set(check, {category, item});
    }
    action("code", ["code.secrets"], owner, tr("Можливе розкриття ключів", "Possible key exposure"),
      tr("З’ясуйте з розробником, які доступи могли стати публічними. Узгодьте їх заміну й перевірку старих копій.",
        "Ask the developer which credentials may have become public. Agree on how to replace them and check older copies."));
    action("code", ["code.gitignore"], dev, tr("Файли проєкту", "Project files"),
      tr("Перевірте, які локальні файли потрапляють до репозиторію та що потрібно виключити.",
        "Check which local files enter the repository and decide what to exclude."));
    action("code", ["code.deps", "code.vulns", "code.freshness"], dev, tr("Залежності", "Dependencies"),
      tr("Звірте версії та джерела пакетів. Перевірте зміни у тестовому середовищі перед оновленням.",
        "Review package versions and sources. Test changes before updating."));
    action("code", ["code.sast"], dev, tr("Код застосунку", "Application code"),
      tr("Перегляньте позначені ділянки й додайте тест, що відтворює проблему без приватних даних.",
        "Review the flagged code and add a test that reproduces the issue without private data."));
    action("code", ["code.iac"], admin, tr("Розгортання", "Deployment"),
      tr("Звірте конфігурацію розгортання з потрібними правами та перевірте зміни на тестовому стенді.",
        "Check deployment settings against the required permissions and test changes in staging."));
    action("mail", ["mail.spoofing", "mail.bimi"], owner, tr("Пошта від імені організації", "Email sent on behalf of the organization"),
      tr("Погодьте перелік відправників і передайте адміністратору вимоги щодо захисту домену.",
        "Agree on authorized senders and share the domain protection requirements with the administrator."));
    action("mail", ["mail.spf", "mail.dkim", "mail.dmarc"], admin, tr("Автентифікація пошти", "Email authentication"),
      tr("Перевірте поштові записи домену для кожного погодженого джерела листів. Протестуйте доставку.",
        "Check the domain’s email records for each authorized sender. Test delivery."));
    action("mail", ["mail.mx", "mail.smtp", "mail.mta_sts", "mail.tls_rpt"], admin, tr("Доставка пошти", "Email delivery"),
      tr("Перевірте поштові сервери, маршрути доставки й політики захисту з’єднання.",
        "Check mail servers, delivery routes and connection security policies."));
    action("mail", ["dns.ns", "dns.caa", "dns.axfr", "dns.dnssec", "dns.dangling"], admin, tr("Налаштування домену", "Domain settings"),
      tr("Звірте записи та параметри DNS з постачальником домену й перепровірте зміни після їх застосування.",
        "Review DNS records and settings with the domain provider and verify any changes after they take effect."));
    action("tls", ["tls.certificate"], admin, tr("Захищене з’єднання", "Secure connection"),
      tr("Перевірте сертифікат та налаштування TLS. Погодьте, хто відповідає за поновлення.",
        "Review the certificate and TLS settings. Agree on who will manage renewals."));
    action("web", ["web.takeover"], owner, tr("Підключення зовнішніх сервісів", "Third-party services"),
      tr("Уточніть, які сервіси ще використовуються. Перевірте прив’язку доменів з адміністратором.",
        "Identify services still in use. Review domain mappings with the administrator."));
    action("web", ["web.exposure", "web.methods"], admin, tr("Публічний доступ", "Public access"),
      tr("Перевірте разом з розробником, які ресурси та операції мають бути доступні відвідувачам.",
        "Confirm with the developer which resources and operations should be available to visitors."));
    action("web", ["web.headers", "web.https"], admin, tr("Відповіді вебсервера", "Web server responses"),
      tr("Узгодьте з розробником налаштування HTTPS і захисних заголовків. Звірте відповіді сервера після змін.",
        "Agree on HTTPS settings and security headers with the developer. Verify server responses after changes."));
    action("web", ["web.cookies", "web.jwt", "web.caching"], dev, tr("Сеанси й приватні дані", "Sessions and private data"),
      tr("Перегляньте правила обробки сеансів і кешування. Перевірте поведінку після виходу з акаунта.",
        "Review session handling and caching policies. Check what happens after sign-out."));
    action("web", ["web.reflection", "web.sqli", "web.cors", "web.redirect"], dev, tr("Обробка запитів", "Request handling"),
      tr("Звірте правила обробки даних, доступу та переходів і додайте тести для позначених випадків.",
        "Review data handling, access and redirect rules. Add tests for the flagged cases."));
    action("web", ["web.sri", "web.mixed", "web.fingerprint"], dev, tr("Компоненти сайту", "Website components"),
      tr("Перегляньте версії компонентів та джерела ресурсів сторінки. Перевірте завантаження після змін.",
        "Review component versions and the sources of page resources. Test page loading after changes."));
    const unassigned = {role:owner, title:tr("Інші спостереження", "Other observations"),
      step:tr("Перегляньте деталі у повному звіті та визначте відповідального за перевірку.",
        "Review the details in the full report and assign someone to investigate.")};

    function scope(report) {
      const checks = Array.isArray(report.checks) ? report.checks : [];
      let done = 0, excluded = 0, unknown = 0;
      for (const check of checks) {
        if (check?.coverage === "complete" && ["passed","failed"].includes(check.status)) done++;
        else if (check?.status === "skipped" && ["not_requested","not_applicable"].includes(check.coverage)) excluded++;
        else if (!check?.coverage && check?.status !== "error") unknown++;
      }
      const gaps = checks.length - done - excluded - unknown;
      const partial = gaps || report.stopped_early || report.overall?.incomplete ||
        Object.values(report.by_category || {}).some(category => category?.incomplete);
      const lines = [
        partial ? tr("Перевірка неповна.", "The audit is incomplete.") :
          unknown || !done || report.overall?.incomplete !== false ? tr("Повноту перевірки не встановлено.", "Audit coverage is unknown.") :
            tr("Підсумок стосується тільки виконаних перевірок.",
              "This summary covers completed checks only."),
        tr(`Завершено — ${done}. Не замовлено або не застосовується — ${excluded}. Не завершено — ${gaps}. Немає даних про охоплення — ${unknown}.`,
          `Completed — ${done}. Not requested or not applicable — ${excluded}. Incomplete — ${gaps}. Coverage unknown — ${unknown}.`),
      ];
      if (report.stopped_early) lines.push(tr("Перевірку зупинено достроково.", "The audit stopped early."));
      if (report.not_checked?.length) lines.push(tr("У повному звіті є пояснення обмежень або пропусків.",
        "The full report explains limitations or omitted checks."));
      if (partial || unknown || !done) lines.push(tr("Уточніть межі перевірки й погодьте, що потрібно перевірити додатково.",
        "Clarify the audit scope and agree on any additional checks."));
      return lines;
    }

    function summary(report) {
      // Відбитки використовуємо лише як ключі для впорядкування, як на екрані результатів.
      const priority = new Map();
      if (Array.isArray(report.priorities)) report.priorities.slice(0, priorityLimit).forEach((id, i) => {
        if (typeof id === "string" && id && !priority.has(id)) priority.set(id, i);
      });
      const groups = new Map();
      let total = 0, info = 0, uncertain = 0, unranked = 0;
      for (const f of report.findings) {
        if (f?.severity === "info") { info++; continue; }
        total++;
        const rank = levels.indexOf(f?.severity);
        if (rank < 0) unranked++;
        const needsProof = !["confirmed","proven"].includes(f?.evidence_level);
        if (needsProof) uncertain++;
        const rule = actions.get(f?.check_id);
        const task = rule && rule.category === f?.category ? rule.item : unassigned;
        // Рівень ризику переважає. Серед рівних спершу показуємо пріоритети повного звіту.
        const order = (rank < 0 ? levels.length : rank) * (priorityLimit + 1) +
          (priority.get(f?.fingerprint) ?? priorityLimit);
        let group = groups.get(task);
        if (!group) {
          group = {...task, order, count:0, uncertain:0, risk:tr("не визначено", "unknown")};
          groups.set(task, group);
        }
        if (order <= group.order) {
          group.order = order;
          group.risk = severity.get(f?.severity) || tr("не визначено", "unknown");
        }
        group.count++;
        if (needsProof) group.uncertain++;
      }
      const lines = [headingText, "", ...scope(report), "",
        tr(`Знахідок без інформаційних приміток — ${total}. Інформаційних приміток — ${info}.`,
          `Findings excluding informational notes — ${total}. Informational notes — ${info}.`)];
      if (uncertain) lines.push(tr("Потребують підтвердження — ", "Awaiting confirmation — ") + uncertain + tr(". Перевірте ці ознаки перед змінами.", ". Verify these findings before making changes."));
      if (unranked) lines.push(tr("Без відомого рівня ризику — ", "Unknown risk level — ") + unranked + tr(". Розгляньте їх окремо.", ". Review these findings separately."));
      const sorted = [...groups.values()].sort((a, b) => a.order - b.order);
      if (sorted.length) {
        lines.push("", firstSteps, tr("Розподіл ролей орієнтовний. Погодьте відповідальних і строки з командою.",
          "Roles are suggestions. Agree on responsibilities and deadlines with your team."));
        sorted.slice(0, 3).forEach((group, i) => lines.push(`${i+1}. ${group.title} · ${group.role}`));
        for (const role of new Set(sorted.map(g => g.role))) {
          lines.push("", role);
          for (const group of sorted.filter(g => g.role === role)) {
            lines.push(tr(`• ${group.title} · знахідок — ${group.count} · найвищий ризик — ${group.risk}.`,
              `• ${group.title} · findings — ${group.count} · highest risk — ${group.risk}.`));
            if (group.uncertain) lines.push(tr("  Потребують підтвердження — ", "  Awaiting confirmation — ") + group.uncertain + ".");
            lines.push("  " + group.step);
          }
        }
        lines.push("", tr("Після змін повторіть перевірку за однакових умов. Для кожної зміни звірте, чи підтверджено виправлення.",
          "After making changes, repeat the audit under the same conditions. Check whether each fix has been confirmed."));
      } else {
        lines.push(tr("Підстав для плану виправлень у цих даних немає. Це не гарантує відсутності проблем.",
          "These results do not call for a remediation plan. They cannot rule out all issues."));
      }
      return lines.join("\n");
    }

    function mount(root, report) {
      root.replaceChildren();
      if (!Array.isArray(report?.findings)) return;
      const box = document.createElement("details");
      box.className = "card client-summary";
      const heading = document.createElement("summary");
      heading.textContent = titleText;
      const note = document.createElement("p");
      note.className = "muted";
      note.textContent = tr("У файлі будуть лише наведені нижче рядки. Враховано весь звіт незалежно від фільтрів. Навіть кількість знахідок і теми можуть бути чутливими. Перегляньте текст перед передаванням.",
        "The file contains only the text below. It covers the entire report, regardless of filters. Even counts and topics can be sensitive. Review the text before sharing.");
      const preview = document.createElement("pre");
      preview.className = "client-preview";
      const content = summary(report);
      const headings = new Set([owner, admin, dev, firstSteps, headingText]);
      content.split("\n").forEach((line, index) => {
        if (index) preview.append("\n");
        if (headings.has(line)) {
          const bold = document.createElement("strong");
          bold.textContent = line;
          preview.append(bold);
        } else preview.append(line);
      });
      const save = document.createElement("button");
      save.className = "primary";
      save.type = "button";
      save.textContent = tr("Завантажити підсумок TXT", "Download summary (TXT)");
      const status = document.createElement("div");
      status.setAttribute("role", "status");
      save.onclick = () => {
        if (!box.open || !box.isConnected || !root.contains(box)) return;
        try {
          const link = document.createElement("a");
          link.download = "varta-summary.txt";
          const url = URL.createObjectURL(new Blob([content], {type:"text/plain;charset=utf-8"}));
          try {
            link.href = url;
            link.click();
            status.textContent = tr("Перевірте завантаження браузера. Файл не зашифрований.",
              "Check your browser downloads. The file is unencrypted.");
          } finally { setTimeout(() => URL.revokeObjectURL(url), 1000); }
        } catch {
          status.textContent = tr("Не вдалося створити файл. Виділіть і скопіюйте підсумок вручну.",
            "Could not create the file. Select and copy the summary manually.");
        }
      };
      box.append(heading, note, preview, save, status);
      root.append(box);
    }
    return {summary, mount};
  }

  const uk = createSummary("uk"), en = createSummary("en");
  const localized = lang => lang === "en" ? en : uk;
  if (typeof window === "undefined") {
    module.exports = {summary: (report, lang) => localized(lang).summary(report)};
  } else {
    window.VartaClientSummary = (root, report) => localized(window.VartaLocale?.lang).mount(root, report);
  }
})();
