// NODE_PATH має вказувати на каталог із playwright-core.
"use strict";
const { chromium } = require("playwright-core");
const assert = require("node:assert/strict");
const path = require("node:path");

async function test(browser) {
  const page = await browser.newPage({reducedMotion: "reduce", viewport: {width: 360, height: 800}});
  page.setDefaultTimeout(5000);
  const errors = [], requests = [];
  const site = "https://preview.test/";
  const files = ["style.css", "personal/personal.css", "personal/tools.js", "personal/recovery.js"];
  page.on("pageerror", error => errors.push(error.message));
  page.on("console", message => { if (message.type() === "error") errors.push(message.text()); });
  await page.context().route("**/*", route => {
    const url = route.request().url();
    if (url === site) return route.fulfill({
      contentType: "text/html",
      headers: {"Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'"},
      body: "<!doctype html><html lang='uk'><meta charset='utf-8'>" +
        "<link rel='stylesheet' href='/style.css'><link rel='stylesheet' href='/personal/personal.css'>" +
        "<main class='personal'></main><script src='/personal/tools.js'></script><script src='/personal/recovery.js'></script>",
    });
    const file = files.find(file => url === site + file);
    if (file) return route.fulfill({
      path: path.resolve(__dirname, "../../src/varta/ui/static", file),
      contentType: file.endsWith(".css") ? "text/css" : "text/javascript",
    });
    requests.push(url);
    return route.abort();
  });
  await page.goto(site);
  await page.evaluate(() => {
    window.personal = mountPersonal(document.querySelector("main"), key => personal.show(key));
    Object.defineProperty(navigator, "clipboard", {configurable: true, value: undefined});
    personal.show("");
  });
  const click = name => page.getByRole("button", {name, exact: true}).click();
  const open = () => page.locator('[data-tool="recovery"]').click();
  const controls = page.getByRole("combobox");
  const values = () => controls.evaluateAll(list => list.map(node => node.value));
  const checkWidth = async () => {
    const overflow = await page.evaluate(() => [...document.querySelectorAll("html, .tool-body, .tool-body *")]
      .filter(node => node.clientWidth && node.scrollWidth > node.clientWidth + 2)
      .map(node => node.tagName + "." + node.className));
    assert.deepEqual(overflow, []);
  };
  const screenshot = name => process.env.VARTA_PREVIEW && page.screenshot({
    path: path.join(process.env.VARTA_PREVIEW, "recovery-" + name + ".png"), fullPage: true,
  });
  const empty = ["", "", "", "", ""];
  await open();
  assert.deepEqual(await values(), empty);
  assert.equal(await page.locator("input, textarea, [contenteditable]").count(), 0);
  await click("Показати план дій");
  assert.match(await page.getByRole("alert").innerText(), /акаунта/);
  assert.ok(await controls.first().evaluate(node => node === document.activeElement));
  const responses = ["telegram", "no", "unknown", "yes", "yes"];
  for (const [i, option] of responses.entries()) await controls.nth(i).selectOption(option);
  assert.equal(await page.locator('[role="alert"]').textContent(), "");
  for (const width of [360, 390, 768, 1280, 1440, 800]) {
    await page.setViewportSize({width, height: 800});
    await page.evaluate(zoom => { document.documentElement.style.zoom = zoom; }, width === 800 ? "200%" : "100%");
    await page.emulateMedia({colorScheme: width > 400 ? "dark" : "light"});
    await checkWidth();
    if (width === 360 || width === 1280) await screenshot("questions-" + width);
    await page.getByRole("button", {name: "Показати план дій"}).press("Enter");
    assert.match(await page.locator(".panel").first().innerText(), /банком зараз/);
    assert.equal(await page.locator("h3:focus").count(), 1);
    await checkWidth();
    if (width === 360 || width === 1280) await screenshot("plan-" + width);
    await click("Змінити відповіді");
    assert.deepEqual(await values(), responses);
  }
  await click("Показати план дій");
  assert.deepEqual(await page.getByRole("link").evaluateAll(links => links.map(link =>
    [link.hostname, link.target, link.rel])), [
    ["bank.gov.ua", "_blank", "noopener noreferrer"],
    ["telegram.org", "_blank", "noopener noreferrer"],
    ["telegram.org", "_blank", "noopener noreferrer"],
  ]);
  await click("До тексту попередження");
  assert.equal(await page.locator("h3:focus").innerText(), "Попередьте знайомих");
  const message = page.getByText(/^Можливо, хтось/);
  const text = await message.innerText();
  assert.match(text, /Telegram/);
  assert.equal(await page.locator("input, textarea, [contenteditable]").count(), 0);
  await click("Копіювати попередження");
  assert.match(await page.getByRole("status").innerText(), /недоступний/);
  assert.equal(await page.evaluate(() => window.getSelection().toString()), text);
  await page.evaluate(() => {
    window.copies = [];
    Object.defineProperty(navigator, "clipboard", {value: {writeText: text => copies.push(text)}});
  });
  await click("Копіювати попередження");
  assert.match(await page.getByRole("status").innerText(), /Скопійовано/);
  await click("Почати заново");
  assert.deepEqual(await values(), empty);
  await controls.first().selectOption("google");
  await click("Очистити відповіді");
  assert.deepEqual(await values(), empty);
  await controls.first().selectOption("microsoft");
  await click("← Усі інструменти");
  await open();
  assert.deepEqual(await values(), empty);
  await controls.first().selectOption("facebook");
  await click("Очистити все");
  await open();
  assert.deepEqual(await values(), empty);
  await page.evaluate(() => dispatchEvent(new Event("pagehide")));
  assert.equal(await controls.count(), 0);
  assert.deepEqual(await page.evaluate(() => copies), [text]);
  assert.equal(await page.evaluate(() => sessionStorage.length + localStorage.length), 0);
  assert.equal(page.url(), site);
  assert.deepEqual(requests, []);
  assert.deepEqual(errors, []);
}

(async () => {
  const browser = await chromium.launch({channel: process.env.VARTA_TEST_BROWSER || "msedge"});
  try {
    await test(browser);
    console.log("OK: recovery, keyboard, 360–1440, CSS zoom 200%, themes, clipboard, cleanup, CSP, no network");
  } finally {
    await browser.close();
  }
})();
