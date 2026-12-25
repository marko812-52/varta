"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { planFor } = require("../../src/varta/ui/static/personal/recovery.js");

const examples = {
  google: "support.google.com",
  microsoft: "support.microsoft.com",
  telegram: "telegram.org",
  instagram: "www.instagram.com",
  facebook: "www.facebook.com",
};
const answers = ["yes", "no", "unknown"];
const sample = {service: "google", access: "yes", sessions: "no", mailbox: "no", money: "no"};
const result = changes => planFor({...sample, ...changes});

test("Усі 405 комбінацій дають план, офіційні адреси та нейтральне попередження", () => {
  for (const [service, domain] of Object.entries(examples)) {
    for (const access of answers) for (const sessions of answers) {
      for (const mailbox of answers) for (const money of answers) {
        const {name, steps, warning} = planFor({service, access, sessions, mailbox, money});
        assert.ok(warning.includes(name));
        assert.match(warning, /^Можливо,/);
        assert.doesNotMatch(warning, /https?:|@|\d/);
        assert.ok(steps.every(step => step.title && step.text));
        assert.ok(steps.some(step => step.text.includes("двоетапну перевірку")));
        assert.ok(steps.some(step => step.title.includes(sessions === "no" ? "історію" : "сеанси")));
        const links = steps.filter(step => step.link).map(step => new URL(step.link[1]));
        assert.ok(links.some(url => url.host === domain));
        assert.ok(links.every(url => url.protocol === "https:" && [domain, "bank.gov.ua"].includes(url.host)));
        assert.equal(links.some(url => url.host === "bank.gov.ua"), money !== "no");
        if (money !== "no") assert.equal(new URL(steps[0].link[1]).host, "bank.gov.ua");
        if (mailbox !== "no") assert.match(steps[Number(money !== "no")].title, /пошту/);
      }
    }
  }
});

test("Гроші, резервна пошта й втрата доступу мають окремі пріоритети", () => {
  const locked = result({access: "no", sessions: "yes", mailbox: "yes", money: "yes"});
  assert.deepEqual(locked.steps.slice(0, 3).map(step => step.title), [
    "Зв’яжіться з банком зараз", "Захистіть пошту для відновлення", "Поверніть доступ",
  ]);
  assert.match(locked.steps[0].text, /за номером на картці/);
  assert.match(result({access: "unknown"}).steps[0].text, /збережіть цей сеанс/);
  assert.match(result({money: "unknown"}).steps[0].title, /платежі/);
  assert.match(result({sessions: "yes"}).steps[1].title, /Завершіть чужі/);
  assert.match(result({sessions: "unknown"}).steps[1].title, /Перевірте активні/);
});

test("Спосіб відновлення залежить від сервісу та наявного доступу", () => {
  const active = result({service: "telegram"});
  assert.match(active.steps[0].text, /Не виходьте/);
  assert.match(active.steps[1].text, /Пристрої/);
  const lost = result({service: "telegram", access: "no"});
  assert.match(lost.steps[0].text, /оператора/);
  assert.equal(lost.steps[0].link[1], "https://telegram.org/support");
  assert.match(result({service: "microsoft"}).steps[1].text, /24 годин.*Xbox/);
  assert.match(result({service: "google"}).steps.at(-1).text, /пересилання/);
  for (const service of ["instagram", "facebook"]) {
    assert.match(result({service, access: "no"}).steps[0].link[1], /\/hacked\/?$/);
  }
});
