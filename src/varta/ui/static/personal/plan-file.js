(() => {
  "use strict";
  const tasks = {
    mfa:"Увімкніть двофакторний захист пошти",
    devices:"Перегляньте активні пристрої та завершіть невідомі сеанси",
    recovery:"Перевірте способи відновлення доступу",
    breaches:"Перевірте свою адресу пошти на сайті Have I Been Pwned",
    unique:"Замініть повторювані паролі унікальними",
    access:"Перегляньте дозволи сторонніх застосунків",
    backup:"Створіть резервну копію та перевірте її відновлення",
  };
  const englishTasks = {
    mfa:"Enable two-factor authentication for email",
    devices:"Review signed-in devices and end unfamiliar sessions",
    recovery:"Check your account recovery options",
    breaches:"Check your email address on the Have I Been Pwned website",
    unique:"Replace reused passwords with unique ones",
    access:"Review permissions granted to third-party apps",
    backup:"Create a backup and test restoring it",
  };
  const tasksFor = lang => lang === "en" ? englishTasks : tasks;
  const maxBytes = 4096;
  const pad = value => String(value).padStart(2, "0");
  function localDate(now = new Date()) {
    return [now.getFullYear(), pad(now.getMonth() + 1), pad(now.getDate())].join("-");
  }
  function validDate(value) {
    if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith("0000")) return false;
    const date = new Date(value + "T00:00:00Z");
    return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
  }
  const record = value => value !== null && typeof value === "object" && !Array.isArray(value);
  function validate(items) {
    if (!record(items)) throw new Error("items");
    const result = {};
    for (const [id, entry] of Object.entries(items)) {
      if (!Object.hasOwn(tasks, id) || !record(entry) || Object.keys(entry).length !== 2 ||
          !Object.hasOwn(entry, "status") || !Object.hasOwn(entry, "date") ||
          !["done", "skip"].includes(entry.status) || !validDate(entry.date)) throw new Error("entry");
      result[id] = {status: entry.status, date: entry.date};
    }
    return result;
  }
  function encode(items) {
    return JSON.stringify({version: 1, items: validate(items)}, null, 2);
  }
  async function decode(file) {
    if (!file.size || file.size > maxBytes) throw new Error("size");
    const text = new TextDecoder("utf-8", {fatal: true}).decode(await file.arrayBuffer());
    const data = JSON.parse(text);
    if (!record(data) || data.version !== 1 || Object.keys(data).length !== 2) throw new Error("version");
    const items = validate(data.items);
    // У допустимих ключах і значеннях немає двокрапок. Кожен запис має рівно три поля
    // разом з ID. Так відхиляємо дублікати, які JSON.parse замінив би останнім значенням.
    if (text.split(":").length - 1 !== 2 + Object.keys(items).length * 3) throw new Error("duplicate");
    return items;
  }
  function calendar(day, now = new Date(), lang = "uk") {
    if (!validDate(day) || day < localDate(now)) throw new Error("date");
    const stamp = now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
    const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), n => n.toString(16).padStart(2, "0")).join("");
    const title = lang === "en" ? "Review personal security plan" : "Перевірити особистий план";
    return [
      "BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Varta//Personal//" + (lang === "en" ? "EN" : "UK"),
      "BEGIN:VEVENT", "UID:" + id + "@varta.invalid", "DTSTAMP:" + stamp,
      "DTSTART;VALUE=DATE:" + day.replaceAll("-", ""), "TRANSP:TRANSPARENT",
      "SUMMARY:" + title,
      "BEGIN:VALARM", "ACTION:DISPLAY", "TRIGGER:PT9H", "DESCRIPTION:" + title,
      "END:VALARM", "END:VEVENT", "END:VCALENDAR", "",
    ].join("\r\n");
  }
  const files = {tasks, tasksFor, validate, encode, decode, localDate, calendar};
  if (typeof window === "undefined") module.exports = files;
  else window.VartaPlanFiles = files;
})();
