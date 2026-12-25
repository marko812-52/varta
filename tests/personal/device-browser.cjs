// Ізольована сторінка Edge. Фактичний стан Windows не запитується.
"use strict";
const {chromium} = require("playwright-core");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const assets = path.resolve(__dirname, "../../src/varta/ui/static");
const site = "https://preview.test/";
const privateText = "SYNTHETIC-MACHINE-8112";
const sample = {
  system:"windows", antivirus:"good", firewall:"poor", realtime:"off", disk:"denied",
  updates:"good", remote:"on", uac:"unmonitored", reboot:"on", signature_age:"0",
  secure_boot:"unsupported", vbs:"inactive", memory_integrity:"off",
  services_auto:"100", services_running:"72", machine:privateText,
};

async function test(browser) {
  const page = await browser.newPage({reducedMotion:"reduce"});
  page.setDefaultTimeout(5000);
  const requests = [], errors = [];
  page.on("pageerror", e => errors.push(e.message));
  page.on("console", m => { if (m.type() === "error") errors.push(m.text()); });
  await page.context().route("**/*", route => {
    const url = route.request().url();
    if (url === site) return route.fulfill({
      contentType:"text/html",
      headers:{"Content-Security-Policy":"default-src 'none'; style-src 'self'; script-src 'self'"},
      body:"<!doctype html><html lang=uk><meta charset=utf-8>" +
        "<link rel=stylesheet href='/style.css'><link rel=stylesheet href='/personal/personal.css'>" +
        "<main class='personal screen active'></main>" +
        "<script src='/personal/tools.js'></script><script src='/personal/device.js'></script>",
    });
    const file = ["style.css","personal/personal.css","personal/tools.js","personal/device.js"].find(k => url === site + k);
    if (file) return route.fulfill({path:path.join(assets, file),contentType:file.endsWith(".css") ? "text/css" : "text/javascript"});
    requests.push(url);
    return route.abort();
  });
  await page.goto(site);
  await page.evaluate(sample => {
    window.calls = [];
    window.data = sample;
    const root = document.querySelector("main");
    window.mock = async (url, opts) => {
      window.calls.push([url, opts.method]);
      if (window.hold) return new Promise(resolve => { window.finish = resolve; });
      return window.data;
    };
    window.personal = window.mountPersonal(root, () => {}, window.mock);
    personal.show("device");
  }, sample);
  const button = name => page.getByRole("button", {name,exact:true});
  const check = button("Перевірити захист Windows");
  const has = text => page.getByText(text, {exact:false}).first().waitFor();
  const download = async (ext, label = "Завантажити " + ext.toUpperCase(), name = "varta-windows") => {
    const [file] = await Promise.all([page.waitForEvent("download"),button(label).click()]);
    assert.equal(file.suggestedFilename(), name + "." + ext);
    const content = fs.readFileSync(await file.path(), "utf8");
    await file.delete();
    assert(!content.includes(privateText));
    return content;
  };
  assert.equal(await page.locator("details[open]").count(), 0);
  assert.deepEqual(await page.evaluate(() => calls), []);
  await check.click();
  await has("Отримано показників 10 із 13");
  assert.deepEqual(await page.evaluate(() => calls), [["/api/personal/device", "POST"]]);
  for (const text of ["Бракує прав","Без моніторингу","Не підтримується","Налаштовано, але не працює","Працює 72 із 100"]) await has(text);
  const snapshot = JSON.parse(await download("json"));
  assert.equal(snapshot.schema,"varta.windows/1");
  assert.equal(snapshot.entries.length,13);
  assert.deepEqual(snapshot.counts, {attention:2, review:4, unavailable:3, observed:4});
  assert.equal(snapshot.entries.find(x => x.key === "services_auto").value,"72/100");
  assert.equal(snapshot.entries.find(x => x.key === "signature_age").group,"observed");
  const report = await download("txt");
  assert(report.includes(snapshot.observed_at));
  for (const item of snapshot.entries) assert(report.includes(item.title + " · " + item.state));
  await page.locator("summary").filter({hasText:"Брандмауер"}).first().press("Enter");
  await has("Джерело · Центр безпеки Windows");
  for (const width of [320,390,768,1280,1440]) {
    await page.setViewportSize({width,height:900});
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),String(width));
    if (process.env.VARTA_DEVICE_SCREENSHOTS && [390,1280].includes(width)) {
      const dir = path.resolve(__dirname,"../../build/varta-studio");
      fs.mkdirSync(dir,{recursive:true});
      await page.screenshot({path:path.join(dir,"device-" + width + ".png"),fullPage:true});
    }
  }
  await page.evaluate(() => { data.firewall = "good"; data.reboot = "off"; });
  await check.click();
  await has("Зміни від попередньої перевірки · 2");
  await has("Потрібне → Не потрібне");
  const upload = (slot, data) => page.locator("input[type=file]").nth(slot).setInputFiles({
    name:privateText + ".json", mimeType:"application/json",
    buffer:Buffer.from(typeof data === "string" ? data : JSON.stringify(data)),
  });
  const baseline = structuredClone(snapshot);
  baseline.observed_at = "2026-02-01T00:00:00.000Z";
  baseline.entries.find(x => x.key === "disk").value = "on";
  baseline.entries.reverse();
  baseline.conclusion = privateText;
  Object.assign(baseline.entries[0], {state:privateText,note:privateText,title:"<img>" + privateText});
  baseline.counts = {observed:privateText};
  await page.locator("summary").filter({hasText:"Порівняти зі збереженим JSON"}).click();
  await upload(0, baseline);
  await has("Базовий файл → поточна перевірка · 3");
  await has("Зміни стану · 2");
  await has("Зміни доступності даних · 1");
  assert(!(await page.locator("body").textContent()).includes(privateText));
  const diff = await download("txt","Порівняння у TXT","varta-windows-comparison");
  assert(diff.includes("Захист системного диска · Увімкнено → Бракує прав"));
  assert(diff.includes(baseline.observed_at));
  assert.equal(await page.evaluate(() => calls.length), 2);
  await button("Скинути файли").click();
  await has("Зміни від попередньої перевірки · 2");
  assert(await button("Скинути файли").isDisabled());
  const invalid = [
    "{", null, {}, {...baseline,schema:"varta.windows/2"},
    {...baseline,observed_at:"2026-02-31T00:00:00.000Z"},
    {...baseline,observed_at:privateText}, {...baseline,entries:[]},
    {...baseline,entries:baseline.entries.slice(1)}, {...baseline,entries:[...baseline.entries,baseline.entries[0]]},
  ];
  for (const [key, value] of [["memory_integrity","on"],["antivirus","on"],["remote","good"],["disk","unmonitored"],
      ["signature_age","65535"],["signature_age",0],["services_auto","9/1"],["services_auto","0/0/0"],["services_auto","unknown/15"]]) {
    const data = structuredClone(baseline);
    data.entries.find(e => e.key === key).value = value;
    invalid.push(data);
  }
  for (const key of ["__proto__", "constructor", "uac"]) {
    const data = structuredClone(baseline);
    data.entries[0].key = key;
    invalid.push(data);
  }
  for (const data of invalid) {
    await upload(0,data);
    await has("Не вдалося прочитати знімок");
    assert.equal(await button("Порівняння у TXT").count(),0);
  }
  await upload(0,"x".repeat(65537));
  await has("Файл перевищує 64 КіБ");
  await button("Скинути файли").click();
  // Запізніла операція читання не має відновити скинутий файл.
  await page.evaluate(() => {
    const read = File.prototype.arrayBuffer;
    File.prototype.arrayBuffer = async function() {
      File.prototype.arrayBuffer = read;
      const body = await read.call(this);
      return new Promise(resolve => { window.finishFile = () => resolve(body); });
    };
  });
  await upload(0,baseline);
  await page.waitForFunction(() => !!window.finishFile);
  await button("Скинути файли").click();
  await page.evaluate(() => finishFile());
  await has("Зміни від попередньої перевірки · 2");
  assert.equal(await page.getByText(/Базовий файл →/).count(),0);
  await page.evaluate(value => {
    data.signature_age = value;
    data.services_running = "101";
    data.antivirus = "constructor";
    data.disk = "good";
    data.memory_integrity = "on";
    data.remote = {value};
  },privateText);
  await check.click();
  const mixed = JSON.parse(await download("json"));
  for (const key of ["services_auto","signature_age","antivirus","disk","memory_integrity","remote"]) {
    assert.equal(mixed.entries.find(item => item.key === key).value,"unknown");
  }
  assert(!(await page.locator("body").textContent()).includes(privateText));
  await page.evaluate(() => { window.data = {system:"busy"}; });
  await check.click();
  await has("Інша перевірка ще триває");
  assert.equal(await button("Завантажити TXT").count(), 0);
  await page.evaluate(() => { window.hold = true; });
  await check.click();
  assert(await check.isDisabled());
  await page.evaluate(data => {
    personal.reset();
    personal.show("device");
    window.finish(data);
    window.hold = false;
    window.data = data;
  },sample);
  assert.equal(await button("Завантажити JSON").count(),0);
  await check.click();
  await has("Отримано показників 10 із 13");
  assert.equal(await page.getByText(/Зміни від/).count(), 0);
  assert.deepEqual(await page.evaluate(() => [localStorage.length, sessionStorage.length]), [0,0]);
  await page.evaluate(() => {
    personal.reset();
    window.mountPersonal(document.querySelector("main"),() => {}).show("device");
  });
  assert.equal(await check.count(),0);
  await has("Автозапуск");
  assert(!/\b(undefined|null|false)\b/.test(await page.locator(".tool-body").innerText()));
  const expected = await page.evaluate(() => calls.length);
  await page.evaluate(() => {
    window.personal = window.mountPersonal(document.querySelector("main"), () => {}, window.mock, "en");
    window.data.remote_source = "registry";
    personal.show("device");
  });
  await button("Check Windows protection").click();
  await has("Indicators received 10 of 13");
  const english = JSON.parse(await download("json","Download JSON"));
  assert(!/[а-яіїєґ]/i.test(JSON.stringify(english)));
  assert.equal(english.entries.find(x => x.key === "remote").source, "Windows registry · fDenyTSConnections");
  const txt = await download("txt","Download TXT");
  assert(!/[а-яіїєґ]/i.test(txt));
  assert(txt.includes("Remote Desktop · Allowed"));
  await page.evaluate(() => {
    personal.reset();
    window.personal = window.mountPersonal(document.querySelector("main"), () => {}, undefined, "en");
    personal.show("device");
  });
  await page.locator("summary").filter({hasText:"Compare saved snapshots"}).click();
  assert.equal(await button("Check Windows protection").count(),0);
  await upload(0,baseline);
  await has("Choose a second file.");
  const legacy = {...english,observed_at:"2026-01-01T00:00:00.000Z",entries:english.entries.slice(0,7)};
  await upload(1,legacy);
  await has("First file → second file · 1");
  await has("The second timestamp is the same or earlier");
  await has("Outside comparison · 6");
  await has("System drive protection · On → Access denied");
  const englishDiff = await download("txt","Download comparison TXT","varta-windows-comparison");
  assert(!/[а-яіїєґ]/i.test(englishDiff));
  assert(englishDiff.includes("2026-02-01T00:00:00.000Z → 2026-01-01T00:00:00.000Z"));
  await upload(1, english);
  await has("First file → second file · 1");
  assert.equal(await page.getByText(/Outside comparison/).count(), 0);
  await page.locator("summary").filter({hasText:"Where to check"}).click();
  await page.locator("summary").filter({hasText:"Startup apps"}).click();
  const toolText = await page.locator(".tool-body").innerText();
  assert(!toolText.includes(privateText) && !/[а-яіїєґ]/i.test(toolText));
  assert(!/\b(undefined|null|false)\b/.test(toolText));
  for (const width of [320,390,768,1280,1440]) {
    await page.setViewportSize({width,height:900});
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),String(width));
    if (process.env.VARTA_DEVICE_SCREENSHOTS && width === 1280) {
      await page.screenshot({path:path.resolve(__dirname,"../../build/varta-studio/device-compare.png"),fullPage:true});
    }
  }
  assert.equal(await page.evaluate(() => calls.length),expected+1);
  await button("Clear files").click();
  assert.equal(await button("Download comparison TXT").count(),0);
  assert.deepEqual(await page.evaluate(() => [localStorage.length,sessionStorage.length]), [0,0]);
  assert.deepEqual(errors,[]);
  assert.deepEqual(requests,[]);
  console.log("Windows · 13 показників, локальні й файлові порівняння, uk/en, TXT/JSON, CSP, 320–1440 px і скидання · OK");
}

(async () => {
  const browser = await chromium.launch({channel:"msedge",headless:true});
  try { await test(browser); }
  finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
