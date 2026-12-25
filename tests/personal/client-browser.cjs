// Усі відповіді створені тут. Жодного звернення до профілю Varta або мережі.
"use strict";
const {chromium} = require("playwright-core");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const assets = path.resolve(__dirname, "../../src/varta/ui/static");
const site = "https://preview.test/";
const secret = "DATA_70221@example.test";

async function test(browser) {
  const page = await browser.newPage({reducedMotion:"reduce"});
  page.setDefaultTimeout(5000);
  const errors = [], requests = [], downloads = [];
  page.on("pageerror", e => errors.push(e.message));
  page.on("console", m => { if (m.type() === "error") errors.push(m.text()); });
  page.on("download", d => downloads.push(d.suggestedFilename()));
  await page.context().route("**/*", route => {
    const url = route.request().url();
    if (url === site) return route.fulfill({
      contentType:"text/html",
      headers:{"Content-Security-Policy":"default-src 'none'; style-src 'self'; script-src 'self'"},
      body:"<!doctype html><html lang=uk><meta charset=utf-8>" +
        "<link rel=stylesheet href='/style.css'><main id='result-view'><div id='r-client'></div></main>" +
        "<script src='/client-summary.js'></script>",
    });
    if (url === site + "client-summary.js" || url === site + "style.css") {
      return route.fulfill({path:path.join(assets, path.basename(url)),
        contentType:url.endsWith(".css") ? "text/css" : "text/javascript"});
    }
    requests.push(url);
    return route.abort();
  });
  await page.goto(site);
  await page.evaluate(raw => {
    const root = document.querySelector("#r-client");
    const finding = (category, check_id, severity) => ({
      category, check_id, severity, evidence_level:"detected", fingerprint:raw,
      title:"<img src='https://example.test/'>" + raw, location:raw, evidence:[{summary:raw}],
    });
    window.urlsRevoked = 0;
    const revoke = URL.revokeObjectURL.bind(URL);
    URL.revokeObjectURL = url => { urlsRevoked++; revoke(url); };
    window.report = {
      scan_id:raw, started_at:raw, targets:[raw], report_dir:raw, executive_summary:raw,
      overall:{incomplete:true, grade:raw}, not_checked:[[raw, raw]],
      checks:[{status:"failed",coverage:"complete"}, {status:"error",coverage:"interrupted"}],
      findings:[
        finding("tls","tls.certificate","high"), finding("code","code.secrets","critical"),
        finding("web","web.cookies","medium"),
      ],
    };
    window.VartaClientSummary(root, window.report);
    window.firstButton = root.querySelector("button");
    window.firstButton.click();
  }, secret);
  const save = page.getByRole("button",{name:"Завантажити підсумок TXT",exact:true});
  const preview = page.locator(".client-preview");
  assert(await preview.isHidden());
  await page.locator("summary").press("Enter");
  await preview.waitFor();
  const expected = await preview.textContent();
  assert.equal(await preview.innerText(), expected);
  assert(!expected.includes(secret));
  assert.match(expected, /Перевірка неповна/);
  assert.match(expected, /1\. Можливе розкриття ключів · Власник/);
  assert.equal(await page.locator("a,img,iframe").count(), 0);
  for (const width of [320,390,768,1280,1440,740]) {
    await page.setViewportSize({width, height:900});
    await page.evaluate(zoom => { document.documentElement.style.zoom = zoom; },width===740 ? "200%" : "100%");
    await page.emulateMedia({colorScheme:width > 480 ? "dark" : "light"});
    const wide = await page.evaluate(() => [...document.querySelectorAll("html, #r-client *")]
      .filter(node => node.clientWidth && node.scrollWidth > node.clientWidth + 2)
      .map(node => node.tagName + "." + node.className));
    assert.deepEqual(wide, [], "Ширина " + width + " " + JSON.stringify(wide));
    if (process.env.VARTA_PREVIEW && [390,1280].includes(width)) {
      await page.screenshot({fullPage:true, path:path.join(process.env.VARTA_PREVIEW, "client-" + width + ".png")});
    }
  }
  assert.deepEqual(downloads, []);
  const [file] = await Promise.all([page.waitForEvent("download"),save.click()]);
  assert.equal(file.suggestedFilename(),"varta-summary.txt");
  assert.equal(fs.readFileSync(await file.path(),"utf8"),expected);
  await page.waitForFunction(() => window.urlsRevoked === 1);
  await page.evaluate(() => {
    window.VartaLocale = {lang:"en"};
    window.VartaClientSummary(document.querySelector("#r-client"), window.report);
  });
  await page.getByText("Client summary", {exact:true}).click();
  const english = await preview.textContent();
  assert.match(english, /1\. Possible key exposure · Owner/);
  assert.doesNotMatch(english, /\p{Script=Cyrillic}|DATA_70221/u);
  const [enFile] = await Promise.all([
    page.waitForEvent("download"), page.getByRole("button", {name:"Download summary (TXT)"}).click(),
  ]);
  assert.equal(fs.readFileSync(await enFile.path(),"utf8"), english);
  await page.getByText(/The file is unencrypted/).waitFor();
  await page.waitForFunction(() => window.urlsRevoked === 2);
  await page.evaluate(() => {
    window.VartaLocale.lang = "uk";
    window.VartaClientSummary(document.querySelector("#r-client"), {findings:[]});
    window.firstButton.click();
  });
  assert.equal(await page.locator("details").count(),1);
  assert(await preview.isHidden());
  await page.locator("summary").click();
  assert.doesNotMatch(await preview.textContent(), /Можливе розкриття ключів/);
  await page.evaluate(() => { URL.createObjectURL = () => { throw new Error("test"); }; });
  await save.click();
  await page.getByText(/Не вдалося створити файл/).waitFor();
  assert.deepEqual(downloads, ["varta-summary.txt", "varta-summary.txt"]);
  assert.deepEqual(await page.evaluate(() => [localStorage.length,sessionStorage.length]),[0,0]);
  assert.deepEqual(requests, []);
  assert.deepEqual(errors, []);
  console.log("Підсумок для замовника, TXT, CSP, клавіатура, 320–1440 px і 200% — OK");
}

(async () => {
  const browser = await chromium.launch({channel:"msedge",headless:true});
  try { await test(browser); }
  finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
