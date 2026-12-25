// Лише статичні файли сайту в тимчасовому профілі Edge. Без API та звернень до мережі.
"use strict";
const {chromium} = require("playwright-core");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const origin = "https://preview.test";
const site = path.resolve(__dirname, "../../site");
const csp = fs.readFileSync(path.join(site, "_headers"), "utf8")
  .match(/^\s*Content-Security-Policy: (.+)$/m)[1];

function snapshot(second) {
  const fields = {
    antivirus:"good", realtime:"on", firewall:second ? "good" : "poor", updates:"good",
    disk:"on", remote:"off", uac:"good", reboot:"off", signature_age:"1",
    secure_boot:"on", vbs:"on", memory_integrity:"on", services_auto:"50/55",
  };
  const data = {
    schema:"varta.windows/1",
    observed_at:second ? "2026-03-02T18:00:00.000Z" : "2026-03-01T18:00:00.000Z",
    entries:Object.entries(fields).map(([key,value]) => ({key,value})),
  };
  return {name:"snapshot.json", mimeType:"application/json", buffer:Buffer.from(JSON.stringify(data))};
}

async function test(browser) {
  const page = await browser.newPage({reducedMotion:"reduce", serviceWorkers:"block"});
  const errors = [], requests = new Set();
  page.setDefaultTimeout(6000);
  page.on("pageerror", e => errors.push(e.message));
  page.on("console", m => { if (m.type() === "error") errors.push(m.text()); });
  await page.context().route("**/*", route => {
    const req = route.request(), url = new URL(req.url());
    const name = url.pathname.endsWith("/") ? url.pathname + "index.html" : url.pathname;
    const file = path.resolve(site, "." + name);
    if (url.origin !== origin || req.method() !== "GET" || url.search ||
        !file.startsWith(site + path.sep) || !fs.existsSync(file)) {
      errors.push(req.method() + " " + url);
      return route.abort();
    }
    requests.add(name);
    return route.fulfill({path:file, headers:{"Content-Security-Policy":csp}});
  });
  await page.addInitScript(() => { delete window.BarcodeDetector; });
  const button = name => page.getByRole("button", {name, exact:true});
  const lang = page.locator(".site-lang");
  const tools = page.locator("#tools");
  const checkWidth = async label => {
    const overflow = await page.evaluate(() => {
      const nodes = document.querySelectorAll(".header-inner, .header-actions, .personal button, .tool-body, .panel");
      return [document.documentElement, ...nodes].filter(n => n.clientWidth && n.scrollWidth > n.clientWidth + 2)
        .map(n => [n.className || n.tagName, n.scrollWidth, n.clientWidth]);
    });
    assert.deepEqual(overflow, [], label + " " + JSON.stringify(overflow));
  };
  await page.goto(origin + "/en/");
  const ids = await tools.locator("[data-tool]").evaluateAll(nodes => nodes.map(n => n.dataset.tool));
  assert.equal(ids.length,15);
  assert.equal(await page.locator('a[href="/report/lab.html"][hreflang="uk"]').count(),1);
  assert.ok(fs.existsSync(path.join(site,"report/lab.html")));
  assert.equal(await page.getByText("GitHub Releases").getAttribute("href"),"https://github.com/marko812-52/varta/releases/latest");
  for (const width of [1280,768,390,320]) {
    await page.setViewportSize({width,height:900});
    await checkWidth("home " + width);
    if (process.env.VARTA_PREVIEW && [1280,390].includes(width)) {
      await page.screenshot({path:path.join(process.env.VARTA_PREVIEW, "site-en-" + width + ".png")});
    }
  }
  await page.keyboard.press("Tab");
  assert.equal(await page.locator(":focus").innerText(), "Skip to content");
  await page.keyboard.press("Enter");
  await button("Light theme").press("Enter");
  await page.reload();
  await page.waitForSelector('html[data-theme="light"]');
  assert.equal(await button("Light theme").getAttribute("aria-pressed"), "true");
  assert.equal(await page.locator('meta[name="theme-color"]').getAttribute("content"), "#f7f7f5");
  await page.getByText("Open browser tools").press("Enter");
  await tools.locator("h2:focus").waitFor();
  for (const id of ids) {
    await tools.locator('[data-tool="' + id + '"]').press("Enter");
    const body = tools.locator('.tool-body[lang="en"]');
    await body.waitFor();
    assert.doesNotMatch(await body.innerText(), /[а-яіїєґ]/i, id);
    await checkWidth(id);
    await button("← All tools").press("Enter");
  }
  assert(!requests.has("/qr/read.js"));
  await tools.locator('[data-tool="messages"]').click();
  await tools.getByText("Read a QR code from an image").press("Enter");
  await button("Try a sample QR code").click();
  await tools.getByText(/Review the text/).first().waitFor();
  assert.equal(await tools.getByLabel("QR code content",{exact:true}).inputValue(),"https://parcel.example/qr?order=42");
  assert(requests.has("/qr/read.js") && requests.has("/qr/jsQR.js"));
  await button("← All tools").click();
  await tools.locator('[data-tool="device"]').click();
  await tools.getByText("Compare saved snapshots", {exact:true}).press("Enter");
  const files = tools.locator('input[type="file"]');
  for (const i of [0,1]) await files.nth(i).setInputFiles(snapshot(i));
  await tools.getByText("First file → second file · 1").waitFor();
  await tools.getByText(/Unchanged 12/).waitFor();
  await checkWidth("snapshot comparison");
  await lang.press("Enter");
  await page.waitForSelector('html[lang="uk"][data-theme="light"].js-ready .tool-body[lang="uk"]');
  assert.equal(page.url(), origin + "/#personal/device");
  for (const width of [320,390,768,1200,1280]) {
    await page.setViewportSize({width,height:900});
    await checkWidth("uk " + width);
    assert(await lang.isVisible());
  }
  await lang.press("Enter");
  await page.waitForSelector('html[lang="en"] .tool-body[lang="en"]');
  assert.equal(page.url(), origin + "/en/#personal/device");
  assert.equal(await files.nth(0).inputValue(), "");
  await page.goto(origin + "/en/#personal/unknown");
  await tools.locator("[data-tool]").first().waitFor();
  assert.equal(await lang.getAttribute("href"),"/#personal");
  assert.deepEqual(errors, []);
}

(async () => {
  const browser = await chromium.launch({channel:"msedge",headless:true});
  try {
    await test(browser);
    console.log("OK: UK/EN navigation, themes, keyboard, 15 web tools, QR worker, Windows comparison, no external requests");
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
