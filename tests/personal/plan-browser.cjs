"use strict";
const {chromium} = require("playwright-core");
const assert = require("node:assert/strict");
const path = require("node:path");

async function test(browser, app) {
  const page = await browser.newPage({
    viewport:{width:360, height:800}, timezoneId:"Europe/Kyiv", reducedMotion:"reduce",
  });
  page.setDefaultTimeout(5000);
  await page.clock.setFixedTime(new Date("2026-01-01T22:25:00Z"));
  const errors = [], requests = [];
  const origin = "https://preview.test/";
  const files = ["style.css", "personal/personal.css", "personal/tools.js",
    "personal/plan-file.js", "personal/connection.js"];
  page.on("pageerror", error => errors.push(error.message));
  page.on("console", message => { if (message.type() === "error") errors.push(message.text()); });
  await page.route("**/*", route => {
    const url = route.request().url();
    if (url === origin) return route.fulfill({
      contentType:"text/html",
      headers:{"Content-Security-Policy":"default-src 'none'; style-src 'self'; script-src 'self'"},
      body:"<!doctype html><html lang='uk'><meta charset='utf-8'><main class='personal'></main>" +
        files.map(file => file.endsWith(".css") ? '<link rel="stylesheet" href="/' + file + '">' :
          '<script src="/' + file + '"></script>').join(""),
    });
    const file = files.find(file => url === origin + file);
    if (file) return route.fulfill({
      path:path.resolve(__dirname, "../../src/varta/ui/static", file),
      contentType:file.endsWith(".css") ? "text/css" : "text/javascript",
    });
    requests.push(url);
    return route.abort();
  });
  await page.goto(origin);
  await page.evaluate(app => {
    window.calls = [];
    window.saved = {};
    const api = async (url, {method = "GET", body} = {}) => {
      if (url !== "/api/personal/plan") throw new Error("API");
      calls.push(method);
      if (method === "POST") saved = structuredClone(body.items);
      if (method === "DELETE") saved = {};
      return {items:structuredClone(saved)};
    };
    window.personal = mountPersonal(document.querySelector("main"), key => personal.show(key), app ? api : null);
    personal.show("plan");
  }, app);
  const click = name => page.getByRole("button", {name, exact:true}).click();
  const has = text => page.getByText(text).first().waitFor();
  const select = page.locator("select").first();
  const picker = page.locator('input[type="file"]');
  const download = async (name, file) => {
    const pending = page.waitForEvent("download");
    await click(name);
    const result = await pending;
    assert.equal(result.suggestedFilename(), file);
    const data = [];
    for await (const part of await result.createReadStream()) data.push(part);
    await result.delete();
    return Buffer.concat(data);
  };
  const upload = async (buffer, label = "Імпортувати JSON") => {
    const pending = page.waitForEvent("filechooser");
    await click(label);
    await (await pending).setFiles({name:"example.json", mimeType:"application/json", buffer});
  };
  await select.selectOption("done");
  await page.getByText("Перенести план на інший пристрій").click();
  const data = await download("Зберегти JSON", "varta-plan.json");
  assert.deepEqual(JSON.parse(data), {version:1, items:{mfa:{status:"done", date:"2026-01-02"}}});
  await select.selectOption("skip");
  await upload(Buffer.from('{"version":1,"items":{"mfa":{"status":"done","date":"BAD"}}}'));
  await has("Файл не підходить");
  assert.equal(await select.inputValue(), "skip");
  page.once("dialog", dialog => dialog.dismiss());
  await upload(data);
  await has("Скасовано");
  assert.equal(await select.inputValue(), "skip");
  page.once("dialog", dialog => dialog.accept());
  await upload(data);
  await has("Завантажено з файлу");
  assert.equal(await select.inputValue(), "done");
  assert.equal(await picker.inputValue(), "");
  assert.deepEqual(await page.evaluate(() => calls), []);
  await page.getByText("Нагадати перевірити план").click();
  const day = page.getByLabel("Дата перевірки");
  await day.fill("2026-01-01");
  await click("Зберегти ICS");
  await has("Оберіть сьогоднішню");
  await day.fill("2026-01-03");
  const event = await download("Зберегти ICS", "varta-reminder.ics");
  assert.match(event.toString(), /DTSTART;VALUE=DATE:20260103/);
  assert.doesNotMatch(event.toString(), /mfa|done|2026-01-02/);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  if (process.env.VARTA_PREVIEW) await page.screenshot({
    path:path.join(process.env.VARTA_PREVIEW, app ? "plan-app.png" : "plan-site.png"), fullPage:true,
  });
  if (app) {
    await click("Завантажити з ПК");
    await has("Збережених позначок немає");
    assert.equal(await select.inputValue(), "done");
    await click("Зберегти на ПК");
    await select.selectOption("skip");
    page.once("dialog", dialog => dialog.dismiss());
    await click("Завантажити з ПК");
    await has("Скасовано");
    assert.equal(await select.inputValue(), "skip");
    page.once("dialog", dialog => dialog.accept());
    await click("Завантажити з ПК");
    await has("Завантажено з ПК.");
    assert.equal(await select.inputValue(), "done");
    await click("Скинути позначки");
    await click("Завантажити з ПК");
    assert.equal(await select.inputValue(), "done");
  }
  await page.evaluate(() => {
    const read = File.prototype.arrayBuffer;
    File.prototype.arrayBuffer = function () {
      return new Promise(resolve => {
        window.completeRead = async () => {
          File.prototype.arrayBuffer = read;
          resolve(await read.call(this));
        };
      });
    };
  });
  await upload(data);
  await page.waitForFunction(() => !!window.completeRead);
  await click("← Усі інструменти");
  await page.locator('[data-tool="plan"]').click();
  await click("Скинути позначки");
  await page.evaluate(() => completeRead());
  await click("← Усі інструменти");
  await page.locator('[data-tool="plan"]').click();
  assert.equal(await select.inputValue(), "");
  await select.selectOption("skip");
  await click("Очистити все");
  await page.locator('[data-tool="plan"]').click();
  assert.equal(await select.inputValue(), "");
  assert.equal(await day.inputValue(), "");
  await page.evaluate(() => {
    personal.setLanguage("en");
    personal.show("plan");
  });
  await has("Completed 0 of 7");
  assert.doesNotMatch(await page.locator("main").textContent(), /\p{Script=Cyrillic}/u);
  const callsBefore = await page.evaluate(() => calls.length);
  await page.getByText("Transfer your plan to another device").click();
  await click("Save JSON");
  await has("Select a status for at least one item");
  await upload(data, "Import JSON");
  await has("Loaded from the file");
  await has("Completed 1 of 7");
  const english = await download("Save JSON", "varta-plan.json");
  assert.deepEqual(english, data);
  await page.getByText("Set a plan reminder").click();
  await page.getByLabel("Review date").fill("2026-01-03");
  const enEvent = await download("Save ICS", "varta-reminder.ics");
  assert.match(enEvent.toString(), /SUMMARY:Review personal security plan/);
  assert.doesNotMatch(enEvent.toString(), /\p{Script=Cyrillic}|mfa|done|2026-01-02/u);
  assert.equal(await page.evaluate(() => calls.length), callsBefore);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  if (process.env.VARTA_PREVIEW) await page.screenshot({
    path:path.join(process.env.VARTA_PREVIEW, app ? "plan-en-app.png" : "plan-en-site.png"), fullPage:true,
  });
  if (app) {
    await click("Save on this PC");
    await has("Saved on this PC.");
    await click("Reset selections");
    await click("Load from this PC");
    await has("Loaded from this PC.");
    assert.equal(await select.inputValue(), "done");
    page.once("dialog", dialog => dialog.accept());
    await click("Delete from this PC");
    await has("Saved copy deleted.");
    assert.deepEqual(await page.evaluate(() => saved), {});
    assert.equal(await select.inputValue(), "done");
  }
  await page.evaluate(() => {
    personal.setLanguage("uk");
    personal.show("plan");
  });
  await has("Виконано 1 із 7");
  assert.equal(await select.inputValue(), "done");
  assert.equal(await page.evaluate(() => sessionStorage.length + localStorage.length), 0);
  assert.deepEqual(requests, []);
  assert.deepEqual(errors, []);
  await page.close();
}

(async () => {
  const browser = await chromium.launch({channel:process.env.VARTA_TEST_BROWSER || "msedge"});
  try {
    await test(browser, false);
    await test(browser, true);
    console.log("OK: bilingual plan, JSON round-trip, localized ICS, dates, confirmations, PC copy, cleanup, CSP, no network");
  } finally { await browser.close(); }
})();
