"use strict";
const {chromium} = require("playwright-core");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs/promises");

const baseline = {
  system:"windows", vpn_total:1, vpn_active:0, vpn_split:0, tunnel_up:0,
  route4:"wifi", route4_count:1, route6:"wifi", route6_count:1,
  wifi_auth:"sae", wifi_cipher:"ccmp", dns_total:2, dns_configured:1, proxy:1,
};

(async () => {
  const browser = await chromium.launch({channel:process.env.VARTA_TEST_BROWSER || "msedge"});
  try {
    const page = await browser.newPage({viewport:{width:360,height:800}, reducedMotion:"reduce"});
    const requests = [], errors = [];
    page.setDefaultTimeout(5000);
    page.on("pageerror", error => errors.push(error.message));
    page.on("console", message => { if (message.type() === "error") errors.push(message.text()); });
    const origin = "https://preview.test/";
    const files = ["style.css", "personal/personal.css", "personal/tools.js",
      "personal/network-status.js", "personal/vpn.js", "personal/connection.js"];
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
        path:path.resolve(__dirname,"../../src/varta/ui/static",file),
        contentType:file.endsWith(".css") ? "text/css" : "text/javascript",
      });
      requests.push(url);
      return route.abort();
    });
    await page.goto(origin);
    await page.evaluate(() => {
      const root = document.querySelector("main");
      window.calls = [];
      const api = (url, options) => {
        calls.push([url, options]);
        return new Promise((resolve, reject) => {
          window.respond = resolve;
          window.fail = reject;
        });
      };
      VartaTools.networkStatus(root, {})();
      if (root.childElementCount) throw Error("missing API should hide diagnostics");
      const web = mountPersonal(root, () => {});
      web.show("vpn");
      if (root.querySelector(".network-status")) throw Error("web must not mount diagnostics");
      web.reset();
      window.personal = mountPersonal(root, key => personal.show(key), api);
      personal.show("vpn");
    });
    const panel = page.locator(".network-status");
    const check = panel.getByRole("button",{name:/^Перевірити|^Check/});
    const download = panel.getByRole("button",{name:/^(Завантажити|Download) TXT$/});
    const exportText = async () => {
      const ready = page.waitForEvent("download");
      await download.click();
      const file = await ready;
      assert.equal(file.suggestedFilename(), "varta-network.txt");
      const text = await fs.readFile(await file.path(), "utf8");
      assert.doesNotMatch(text, /secret|__proto__|constructor|true|private|example\.test|192\.0\.2|\d\d:\d\d/i);
      return text;
    };
    const submit = async snapshot => {
      await check.click();
      assert.equal(await check.isDisabled(), true);
      await page.evaluate(data => window.respond(data), snapshot);
      assert.equal(await check.isEnabled(), true);
    };
    const fits = async () => {
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    };
    assert.deepEqual(await page.evaluate(() => calls), []);
    assert.equal(await check.innerText(), "Перевірити мережу Windows");
    assert.equal(await download.count(), 0);
    await submit(baseline);
    assert.deepEqual(await page.evaluate(() => calls), [["/api/personal/network-status",{method:"POST"}]]);
    assert.match(await panel.innerText(), /не перевіряє витоки/);
    assert.doesNotMatch(await panel.innerText(), /Зміни від/);
    const first = await exportText();
    assert.match(first, /Захист Wi-Fi · WPA3 SAE · CCMP/);
    assert.doesNotMatch(first, /Попередній вимір/);
    await panel.locator("summary").click();
    assert.match(await panel.innerText(), /WPA3 SAE · CCMP/);
    assert.match(await panel.innerText(), /автовиявлення/);
    await fits();
    await submit({system:"busy"});
    assert.equal(await download.count(), 0);
    assert.match(await panel.innerText(), /вже триває/);
    assert.doesNotMatch(await panel.innerText(), /маршрутів/);
    await submit({system:"windows", profile:"private"});
    assert.match(await panel.innerText(), /Не вдалося/);
    assert.equal(await download.count(), 0);
    await check.click();
    await page.evaluate(() => window.fail(Error("secret")));
    assert.match(await panel.innerText(), /Не вдалося/);
    const active = {...baseline, vpn_active:1, vpn_split:1, route4:"ppp", route4_count:2,
      dns_total:3, dns_configured:2, proxy:6};
    await submit(active);
    assert.match(await panel.innerText(), /Підключено VPN · 0 → 1/);
    assert.match(await panel.innerText(), /IPv4 · Wi-Fi · маршрутів 1 → PPP · маршрутів 2/);
    assert.match(await panel.innerText(), /розділеним тунелюванням/);
    assert.match(await panel.innerText(), /різні типи/);
    assert.match(await panel.innerText(), /сценарій PAC, ручне налаштування/);
    const changed = await exportText();
    assert.match(changed, /Попередній вимір → поточний/);
    assert.match(changed, /IPv4 · Wi-Fi · маршрутів 1 → PPP · маршрутів 2/);
    assert.match(changed, /не перевіряє витоки/);
    await fits();
    if (process.env.VARTA_NETWORK_PREVIEW) {
      await page.setViewportSize({width:1024,height:960});
      await panel.screenshot({path:process.env.VARTA_NETWORK_PREVIEW});
    }
    await page.setViewportSize({width:320,height:720});
    await submit(active);
    assert.match(await panel.innerText(), /Показники без змін/);
    assert.match(await exportText(), /Показники без змін/);
    await submit({...baseline, wifi_cipher:"wep", route4:"tie", route4_count:2, route6:"none", route6_count:0});
    assert.match(await panel.innerText(), /Однакові мінімальні метрики/);
    assert.match(await panel.innerText(), /Немає маршруту/);
    assert.match(await panel.innerText(), /застаріле/);
    await fits();
    await submit({...baseline, wifi_auth:"secret", vpn_total:"secret", wifi_cipher:"__proto__",
      dns_configured:true, route6:"constructor", route4:"denied", proxy:"secret", ip:"192.0.2.1", profile:"private"});
    await panel.locator("summary").click();
    assert.match(await panel.innerText(), /немає доступу/);
    assert.doesNotMatch(await page.locator("body").textContent(), /secret|__proto__|constructor|true/);
    assert.match(await exportText(), /немає доступу/);
    await check.click();
    await page.evaluate(data => {
      personal.reset();
      window.respond(data);
      personal.show("vpn");
    }, active);
    assert.doesNotMatch(await panel.innerText(), /маршрутів/);
    await submit(baseline);
    assert.doesNotMatch(await panel.innerText(), /Зміни від/);
    await page.evaluate(() => {
      for (const name of ["vpn","connection"]) {
        const widget = VartaTools[name];
        VartaTools[name] = (root, ui) => widget(root, {...ui, lang:"en"});
      }
      document.documentElement.lang = "en";
      personal.show("vpn");
    });
    const body = page.locator(".tool-body");
    const english = async () => assert.doesNotMatch(await body.textContent(), /\p{Script=Cyrillic}/u);
    assert.equal(await check.innerText(), "Check Windows network");
    assert.match(await body.innerText(), /How to check a VPN/);
    await english();
    for (const system of ["busy","denied","timeout","version","unsupported","unknown","constructor"]) {
      await submit({system});
      await english();
      assert.equal(await download.count(), 0);
    }
    await submit(baseline);
    await submit({...active, ssid:"private", address:"192.0.2.2", hostname:"example.test"});
    await panel.locator("summary").click();
    await english();
    const report = await exportText();
    assert.match(report, /Previous check → current check/);
    assert.match(report, /Connected VPN profiles · 0 → 1/);
    assert.match(report, /IPv4 · Wi-Fi · routes 1 → PPP · routes 2/);
    assert.match(report, /cannot detect IP or DNS leaks/);
    assert.doesNotMatch(report, /\p{Script=Cyrillic}/u);
    await fits();
    await submit({...baseline, vpn_active:2, vpn_split:2, route4:"none", route6:"tie", dns_configured:5});
    const inconsistent = await exportText();
    assert.match(inconsistent, /Connected VPN profiles · unknown/);
    assert.match(inconsistent, /Interfaces with DNS · unknown of 2/);
    assert.doesNotMatch(inconsistent, /No default route|Tied lowest metrics|profile uses split tunneling/);
    await page.evaluate(() => personal.show("connection"));
    await english();
    const profiles = body.getByRole("button", {name:"Check Windows"});
    await profiles.click();
    await page.evaluate(() => respond([{kind:"wifi", profile:"Public", firewall:"False", ssid:"private"},
      {kind:"constructor", profile:"bad", firewall:"True"}]));
    assert.match(await body.innerText(), /Public.+Microsoft Defender Firewall — off/);
    assert.match(await body.innerText(), /unknown.+Microsoft Defender Firewall — unknown/);
    assert.doesNotMatch(await body.innerText(), /private|constructor|bad/);
    await english();
    await fits();
    await profiles.click();
    await page.evaluate(() => {
      personal.reset();
      respond([{kind:"ethernet", profile:"Private", firewall:"False"}]);
      const web = mountPersonal(document.querySelector("main"), () => {});
      web.show("connection");
    });
    assert.match(await body.innerText(), /Desktop app required/);
    assert.equal(await profiles.count(), 0);
    await english();
    assert(!await body.getByText("Connection 1", {exact:false}).count());
    assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
    assert.deepEqual(requests, []);
    assert.deepEqual(errors, []);
    console.log("OK: network opt-in, routes, Wi-Fi, proxy, profiles, comparison, UK/EN, TXT, privacy, mobile, failures and cleanup");
  } finally {
    await browser.close();
  }
})();
