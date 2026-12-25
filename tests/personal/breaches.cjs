"use strict";
const {chromium} = require("playwright-core");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs/promises");

async function test(browser, desktop, lang="uk") {
  const page = await browser.newPage({
    viewport:{width:360, height:800}, timezoneId:"Europe/Kyiv", reducedMotion:"reduce",
  });
  page.setDefaultTimeout(3500);
  await page.clock.install({time:new Date("2026-05-15T01:00:00Z")});
  const errors = [], requests = [];
  const origin = "https://preview.test/";
  const files = ["style.css", "personal/personal.css", "personal/tools.js", "personal/breaches.js"];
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
  await page.evaluate(({desktop,lang}) => {
    document.documentElement.lang = lang;
    const widget = window.VartaTools.breaches;
    if (lang==="en") window.VartaTools.breaches = (root, ui) => widget(root, {...ui, lang});
    window.calls = [];
    window.mode = "ok";
    const api = async (url, {method, body, signal}) => {
      calls.push({url, method, body});
      window.lastSignal = signal;
      if (mode === "wait") await new Promise(resolve => { window.proceed = resolve; });
      if (mode === "error") throw new Error("private");
      if (mode === "rate") throw Object.assign(new Error("private"), {status:429});
      const sample = {id:"sample", title:"Зразок", domain:"sample.test", added:"2026-05-14T16:00:00Z",
        occurred:"2021-01-03", tags:[]};
      const items = Array.from({length:6}, (_,i) => ({...sample, id:"item"+i, title:sample.title + i,
        hidden:"PRIVATE_METADATA", url:"https://example.test/private"}));
      if (calls.length > 1) items.unshift({...sample, id:"new", title:"Інша", tags:["unverified","malware"]});
      if (mode==="injection") items[1].title = "secret\nSource — forged";
      if (mode==="bidi") items[2].title = "unsafe\u202e";
      if (mode==="date") items[1].occurred = "2025-02-29";
      if (mode==="bad-tag") items[1].tags = ["wrong"];
      if (mode==="duplicate") items[2].id = items[1].id;
      if (mode==="hour") items[3].added = "2026-05-14T24:00:00Z";
      return {items, checked_at:new Date().toISOString(), skipped:1, truncated:true};
    };
    window.personal = mountPersonal(document.querySelector("main"), key => personal.show(key), desktop ? api : null);
    personal.show("breaches");
  }, {desktop,lang});
  const click = name => page.getByRole("button", {name, exact:true}).click();
  const download = async () => {
    const file = page.waitForEvent("download");
    await click(lang==="en" ? "Download TXT" : "Завантажити TXT");
    const selected = await file;
    assert.equal(selected.suggestedFilename(), "varta-breaches.txt");
    const text = await fs.readFile(await selected.path(), "utf8");
    assert.ok(text.includes("https://haveibeenpwned.com/"));
    assert.ok(text.includes("CC BY 4.0 · https://creativecommons.org/licenses/by/4.0/"));
    assert.ok(text.includes("2026-05-14T16:00:00.000Z"));
    assert.ok(!/PRIVATE_METADATA|example.test\/private|other.test|forged|unsafe|item[0-9]/.test(text));
    return text;
  };
  const has = text => page.getByText(text).first().waitFor();
  const count = () => page.evaluate(() => calls.length);
  const advance = hours => page.clock.fastForward(hours * 3600000);
  const reset = () => page.evaluate(() => personal.show("breaches"));
  const start = async () => {
    await click("Стежити 8 годин");
    await click("Дозволити моніторинг");
  };
  await page.locator("summary").click();
  await has(lang==="en" ? "To unsubscribe" : "Для відписки");
  const notify = page.getByRole("link", {name:/Notify Me/});
  assert.equal(await notify.getAttribute("href"), "https://haveibeenpwned.com/NotifyMe");
  assert.equal(await notify.getAttribute("rel"), "noopener noreferrer");
  assert.equal(await page.locator('input[type="email"]').count(), 0);
  assert.equal(await count(), 0);
  if (!desktop) {
    assert.equal(await page.locator("input").count(), 0);
    assert.equal(await page.getByRole("button", {name:"Оновити каталог"}).count(), 0);
    await has(lang==="en" ? "local desktop app" : "локальній програмі");
  } else if (lang === "en") {
    await click("Refresh catalog");
    await has("One request to Have I Been Pwned");
    await click("Allow one request");
    await has("Matches 6 of 6");
    await has("03 Jan 2021");
    await has("List truncated");
    await has("Invalid records skipped 1");
    const first = await download();
    assert.match(first,/Visible records 5/);
    assert.match(first,/Catalog retrieved 2026-05-15T/);
    assert.ok(!first.includes("Зразок5"));
    await click("Show more");
    assert.match(await download(), /Зразок5/);
    await click("Monitor for 8 hours");
    await click("Allow monitoring");
    await has("Monitoring until");
    await advance(1);
    await has("Unverified by HIBP");
    await has("New this session 1");
    assert.match(await download(),/New this session · Unverified by HIBP · Malware/);
    await click("Stop");
    await has("No further requests");
    for (const value of ["injection","bidi","date","duplicate","bad-tag","hour"]) {
      await page.evaluate(v => {window.mode = v;},value);
      await click("Refresh catalog");
      await click("Allow one request");
      await has("The latest update failed");
      assert.match(await download(), /The latest update failed/);
      assert.ok(!(await page.locator("main").innerText()).includes("forged"));
    }
    await click("Refresh catalog");
    await page.evaluate(() => {
      const old = Array.from(document.querySelectorAll("button")).find(b => b.textContent==="Allow one request");
      personal.reset();
      old.click();
    });
    assert.equal(await count(),8);
  } else {
    const filter = page.getByRole("searchbox");
    await filter.fill("sample@test.invalid");
    assert.equal(await filter.inputValue(), "");
    await filter.fill("sample.test");
    await click("Стежити 8 годин");
    await click("Скасувати");
    await advance(2);
    await click("Оновити каталог");
    assert.equal(await count(), 0);
    await click("Дозволити один запит");
    await has("03.01.2021");
    await has("14.05.2026");
    await has("Список скорочено");
    await has("Пропущено некоректних");
    assert.equal(await page.locator("article").count(), 5);
    await click("Показати ще");
    assert.equal(await page.locator("article").count(), 6);
    await filter.fill("other.test, ЗРАЗОК2");
    assert.equal(await page.locator("article").count(), 1);
    const report = await download();
    assert.match(report,/Видимих записів 1/);
    assert.match(report,/Сервіс — "Зразок2"/);
    assert.ok(!report.includes("Зразок1"));
    await filter.fill("other.test");
    await has("Збігів 0 із 6");
    assert.ok(await page.getByRole("button", {name:"Завантажити TXT"}).isDisabled());
    await filter.fill("");
    await advance(2);
    assert.equal(await count(), 1);
    await start();
    await has("Нових у сеансі 1");
    await has("Немає підтвердження HIBP");
    assert.equal(await count(), 2);
    await advance(1);
    assert.equal(await count(), 3);
    await has("Нових у сеансі 1");
    await click("Зупинити");
    await advance(2);
    assert.equal(await count(), 3);

    await reset();
    await start();
    await advance(8);
    await has("Час моніторингу минув");
    assert.equal(await count(), 4);
    await reset();
    await start();
    await page.evaluate(() => { window.mode = "error"; });
    await advance(1);
    await has("Залишено попередні дані");
    assert.match(await download(), /Залишено попередні дані/);
    await advance(2);
    assert.equal(await count(), 6);
    assert.ok(!(await page.locator("main").innerText()).includes("private"));
    await reset();
    await page.evaluate(() => { window.mode = "rate"; });
    await start();
    await has("Запити обмежено");
    await advance(2);
    assert.equal(await count(), 7);
    await page.evaluate(() => { window.mode = "wait"; });
    await start();
    await click("Зупинити");
    assert.equal(await page.evaluate(() => lastSignal.aborted), true);
    await page.evaluate(() => proceed());
    assert.equal(await page.locator("article").count(), 0);
    await start();
    await click("← Усі інструменти");
    assert.equal(await page.evaluate(() => lastSignal.aborted), true);
    await page.evaluate(() => proceed());
    await advance(3);
    assert.equal(await count(), 9);
    await reset();
    await page.evaluate(() => { window.mode = "ok"; });
    await click("Оновити каталог");
    await click("Дозволити один запит");
    await start();
    assert.equal(await count(), 10);
    await advance(1);
    assert.equal(await count(), 11);
    await click("Очистити все");
    await advance(2);
    assert.equal(await count(), 11);
    for (const call of await page.evaluate(() => calls)) {
      assert.deepEqual(call, {url:"/api/personal/breaches", method:"POST",
        body:{consent:"hibp-public-catalog-v1"}});
    }
  }
  assert.equal(await page.evaluate(() => sessionStorage.length + localStorage.length), 0);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  assert.deepEqual(requests, []);
  assert.deepEqual(errors, []);
  await page.close();
}

(async () => {
  const browser = await chromium.launch({channel:process.env.VARTA_TEST_BROWSER || "msedge"});
  try {
    await test(browser, false);
    await test(browser, true);
    await test(browser, false, "en");
    await test(browser, true, "en");
    console.log("OK: HIBP UK/EN, TXT, consent, public metadata, local filter, monitoring, stop, expiry, failure, cleanup, no network");
  } finally { await browser.close(); }
})();
