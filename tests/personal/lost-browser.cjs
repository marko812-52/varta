// Edge з імітацією друку. Усі зовнішні запити заблоковано.
"use strict";
const {chromium} = require("playwright-core");
const assert = require("node:assert/strict");
const path = require("node:path");
const root = path.resolve(__dirname, "../..");

async function run(browser, app) {
  const page = await browser.newPage({viewport:{width:360, height:800}, reducedMotion:"reduce"});
  page.setDefaultTimeout(5500);
  const site = "https://preview.test/";
  const errors = [], requests = [];
  const files = app ? ["style.css"] : ["css/style.css", "css/personal-home.css"];
  files.push("personal/personal.css", "personal/tools.js", "personal/recovery.js", "personal/lost.js");
  const scripts = files.map(file => file.endsWith(".css")
    ? '<link rel="stylesheet" href="/' + file + '">' : '<script defer src="/' + file + '"></script>').join("");
  const main = app
    ? '<div class="app"><aside>Розмова</aside><main><section class="personal screen active"></section><div>Історія перевірок</div></main></div>'
    : '<header>Розмова</header><main><section class="container" id="personal"><div class="personal"></div></section><section>Історія перевірок</section></main>';
  page.on("pageerror", error => errors.push(error.message));
  page.on("console", message => { if (message.type()==="error") errors.push(message.text()); });
  await page.context().route("**/*", route => {
    const url = route.request().url();
    if (url === site) return route.fulfill({
      contentType:"text/html",
      headers:{"Content-Security-Policy":"default-src 'none'; style-src 'self'; script-src 'self'"},
      body:'<!doctype html><html lang="uk"><meta charset="utf-8">' + scripts + '<body>' + main + '</body></html>',
    });
    const file = files.find(file => url === site + file);
    if (file) return route.fulfill({
      path:path.resolve(root, file.startsWith("css/") ? "site" : "src/varta/ui/static", file),
      contentType:file.endsWith(".css") ? "text/css" : "text/javascript",
    });
    requests.push(url);
    return route.abort();
  });
  await page.goto(site);
  await page.evaluate(() => {
    window.prints = 0;
    window.print = () => { window.prints++; };
    window.personal = mountPersonal(document.querySelector(".personal"), key => personal.show(key));
    personal.show("");
  });
  const open = () => page.locator('[data-tool="lost"]').click();
  const click = name => page.getByRole("button", {name, exact:true}).click();
  const checkboxes = page.getByRole("checkbox");
  const mode = page.getByRole("combobox");
  const print = page.locator(".lost-print");
  await open();
  assert.equal(await print.isVisible(), false);
  assert.equal(await checkboxes.count(), 5);
  assert.equal(await page.locator("textarea, input:not([type=checkbox]), [contenteditable]").count(), 0);
  assert.equal(await page.evaluate(() => prints), 0);
  await checkboxes.first().press("Space");
  assert.match(await page.locator(".status").innerText(), /1 із 5/);
  await mode.selectOption("iphone");
  assert.equal(await page.locator("input:checked").count(), 0);
  assert.equal(await page.getByRole("link", {name:/Локатор Apple/}).getAttribute("href"), "https://www.icloud.com/find/");
  await click("Блокування екрана");
  assert.equal(await page.locator("h3:focus").getAttribute("id"), "lost-step-1");
  for (const width of [320,360,390,768,1280,1440,800]) {
    await page.setViewportSize({width, height:800});
    await page.evaluate(zoom => { document.documentElement.style.zoom = zoom; }, width === 800 ? "200%" : "100%");
    await page.emulateMedia({colorScheme:width > 400 ? "dark" : "light"});
    const overflow = await page.evaluate(() => [...document.querySelectorAll("html, .tool-body, .tool-body *")]
      .filter(node => node.clientWidth && node.scrollWidth > node.clientWidth + 2)
      .map(node => node.tagName + "." + node.className));
    assert.deepEqual(overflow, [], "width " + width + ", app=" + app + ", " + overflow.join(","));
    if (process.env.VARTA_PREVIEW && app && (width === 390 || width === 1280)) {
      await page.locator(".personal").screenshot({path:path.join(process.env.VARTA_PREVIEW, "lost-iphone-" + width + ".png")});
    }
  }
  await page.evaluate(() => { document.documentElement.style.zoom = ""; });
  await mode.selectOption("android");
  assert.equal(await page.getByRole("link", {name:/Центр пошуку Google/}).getAttribute("href"), "https://www.google.com/android/find/");
  assert.ok(await page.getByRole("link").evaluateAll(links => links.every(link =>
    link.target === "_blank" && link.rel === "noopener noreferrer")));
  const blankPrint = await print.textContent();
  for (const checkbox of await checkboxes.all()) await checkbox.check();
  assert.match(await page.locator(".status").innerText(), /5 із 5/);
  assert.equal(await print.textContent(), blankPrint);
  assert.equal(await page.evaluate(() => prints), 0);
  await click("Друкувати список");
  assert.equal(await page.evaluate(() => prints), 1);
  await page.emulateMedia({media:"print"});
  assert.ok(await print.isVisible());
  assert.equal(await page.locator(".lost-guide").isVisible(), false);
  const printed = await page.locator("body").innerText();
  assert.match(printed, /android\/find/);
  assert.doesNotMatch(printed, /Розмова|Історія перевірок|Позначено|переглянуто|iCloud|Очистити все|Друкувати список/);
  assert.equal(await print.locator("li").count(), 5);
  if (process.env.VARTA_PREVIEW) await page.screenshot({
    path:path.join(process.env.VARTA_PREVIEW, "lost-print-" + (app ? "app" : "site") + ".png"), fullPage:true,
  });
  await page.emulateMedia({media:"screen"});
  await click("Скинути позначки");
  assert.equal(await page.locator("input:checked").count(), 0);
  await checkboxes.first().check();
  await click("До відновлення акаунта");
  assert.equal(await print.count(), 0);
  await page.getByText("Показати план дій", {exact:true}).waitFor();
  await click("← Усі інструменти");
  await open();
  assert.equal(await page.locator("input:checked").count(), 0);
  assert.equal(await mode.inputValue(), "all");
  await page.evaluate(() => { window.print = () => { throw new Error("blocked"); }; });
  await click("Друкувати список");
  await page.getByText(/Друк недоступний/).waitFor();
  await page.evaluate(() => { Object.defineProperty(CSS, "supports", {value:() => false}); });
  await click("Друкувати список");
  await page.getByText(/Не вдалося відокремити/).waitFor();
  await page.evaluate(() => dispatchEvent(new Event("pagehide")));
  assert.equal(await print.count(), 0);
  assert.equal(await page.evaluate(() => sessionStorage.length + localStorage.length), 0);
  assert.equal(page.url(), site);
  assert.deepEqual(requests, []);
  assert.deepEqual(errors, []);
  await page.close();
}

(async () => {
  const browser = await chromium.launch({channel:process.env.VARTA_TEST_BROWSER || "msedge"});
  try {
    for (const app of [true,false]) await run(browser, app);
    console.log("OK: lost device, CSP, no network, local state, keyboard, zoom, print CSS, recovery");
  } finally {
    await browser.close();
  }
})();
