// NODE_PATH має вказувати на playwright-core. Запуск: node tests/personal/qr.cjs
"use strict";
const assert = require("node:assert/strict");
const path = require("node:path");
const { chromium } = require("playwright-core");
const resources = path.resolve(__dirname, "../../src/varta/ui/static/personal");

async function test(page) {
  page.setDefaultTimeout(5000);
  const errors = [], requests = [];
  const scripts = ["tools", "privacy", "qr", "messages"].map(name => name + ".js");
  const origin = "https://preview.test/";
  page.on("pageerror", error => errors.push(error.message));
  page.on("console", entry => { if (entry.type() === "error") errors.push(entry.text()); });
  page.on("popup", () => errors.push("popup"));
  await page.route("**/*", route => {
    const url = route.request().url();
    if (url === origin) return route.fulfill({
      contentType: "text/html",
      headers: { "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; worker-src 'self'" },
      body: "<!doctype html><meta charset=utf-8><link rel=stylesheet href=/personal.css><main class=personal></main>" +
        scripts.map(name => "<script src='/" + name + "'></script>").join(""),
    });
    if ([...scripts, "personal.css", "qr-local.js"].some(name => url === origin + name)) {
      return route.fulfill({ path: path.join(resources, path.basename(url)) });
    }
    if (["qr/read.js", "qr/jsQR.js"].some(name => url === origin + name)) {
      return route.fulfill({ path: path.join(resources, "../qr", path.basename(url)) });
    }
    requests.push(url);
    return route.abort();
  });
  await page.goto(origin);
  const native = await page.evaluate(async () => {
    window.personal = mountPersonal(document.querySelector("main"), key => personal.show(key));
    window.camera = 0;
    if (navigator.mediaDevices) navigator.mediaDevices.getUserMedia = () => { camera++; throw new Error("camera"); };
    try { return !!(await window.BarcodeDetector?.getSupportedFormats())?.includes("qr_code"); }
    catch { return false; }
  });
  console.log("Native qr_code support:", native);
  const file = page.locator("input[type=file]");
  const form = page.getByLabel("Повідомлення або посилання");
  const preview = page.getByLabel("Вміст QR-коду", { exact: true });
  const click = name => page.getByRole("button", { name, exact: true }).click();
  const expectText = pattern => page.getByText(pattern).first().waitFor();
  const open = () => page.locator("summary").click();
  const mock = mode => page.evaluate(mode => {
    class MockDetector {
      static async getSupportedFormats() {
        if (mode === "denied") throw new Error("unsupported");
        return mode === "other" ? ["ean_13"] : ["qr_code"];
      }
      constructor(options) {
        if (mode === "broken") throw new Error("unavailable");
        window.options = options;
      }
      async detect(image) {
        if (!(image instanceof ImageBitmap) || image.width !== 160 || image.height !== 120) throw new Error("image");
        window.calls++;
        window.decoded = image;
        if (window.delay) return new Promise(resolve => { window.resume = () => resolve([{ format: "qr_code", rawValue: "STALE" }]); });
        if (!window.result) throw new Error("DO_NOT_SHOW");
        return window.result.map(rawValue => ({ format: "qr_code", rawValue }));
      }
    }
    window.calls = 0;
    Object.defineProperty(window, "BarcodeDetector", {
      value: mode === "missing" ? undefined : MockDetector, configurable: true,
    });
    personal.show("messages");
  }, mode);
  await page.evaluate(() => personal.show("messages"));
  if (!native) await expectText(/Читання QR-кодів у цьому браузері недоступне/);
  for (const mode of ["missing", "other", "denied", "broken"]) {
    await mock(mode);
    await expectText(/Читання QR-кодів у цьому браузері недоступне/);
    assert.equal(await file.count(), 0);
  }
  await form.fill("https://manual.example");
  await click("Перевірити");
  assert.equal(await page.locator(".host").innerText(), "manual.example");

  await mock("supported");
  await open();
  assert.deepEqual(await page.evaluate(() => options.formats), ["qr_code"]);
  assert.equal(await page.evaluate(() => calls), 0);
  assert.equal(await file.getAttribute("capture"), null);
  await expectText(/QR-коди можуть містити секрети/);
  const png = Buffer.from(await page.evaluate(async () => {
    const canvas = document.createElement("canvas");
    canvas.width = 160;
    canvas.height = 120;
    const blob = await new Promise(resolve => canvas.toBlob(resolve));
    return [...new Uint8Array(await blob.arrayBuffer())];
  }));
  const upload = (buffer = png, mimeType = "image/png") => file.setInputFiles({
    name: "synthetic.png", buffer, mimeType,
  });
  const result = values => page.evaluate(values => { window.result = values; }, values);
  const note = pattern => page.locator("details .status").filter({ hasText: pattern }).waitFor();
  await upload(Buffer.from("<svg></svg>"));
  await note(/Не вдалося прочитати/);
  await upload(png, "image/jpeg");
  await note(/Статичне JPEG/);
  const huge = Buffer.from(png);
  huge.writeUInt32BE(4096, 16);
  huge.writeUInt32BE(3072, 20);
  await upload(huge);
  await note(/12 Мп/);
  await page.evaluate(() => {
    const list = new DataTransfer();
    list.items.add(new File([new Uint8Array(8 * 1024 * 1024 + 1)], "synthetic.png", { type: "image/png" }));
    const picker = document.querySelector("input[type=file]");
    picker.files = list.files;
    picker.dispatchEvent(new Event("change"));
  });
  await note(/8 МіБ/);
  assert.equal(await page.evaluate(() => calls), 0);
  for (const [values, message] of [
    [[], /не знайдено/], [["a", "b"], /кілька QR/], [null, /Не вдалося прочитати/],
    [["WIFI:T:WPA;P:DO_NOT_SHOW;;"], /приховано/], [["otpauth://totp/DO_NOT_SHOW"], /приховано/],
    [["a\u202Etest"], /керівні символи/], [["a".repeat(12001)], /задовгий/],
  ]) {
    await result(values);
    await upload();
    await note(message);
    assert.equal(await preview.count(), 0);
    assert.doesNotMatch(await page.locator("main").innerText(), /DO_NOT_SHOW/);
    assert.equal(await page.evaluate(() => decoded.width), 0);
  }
  const text = "<img src='https://leak.example/'> https://safe.example/pay?utm_source=demo";
  await form.fill("старий текст");
  await result([text]);
  await upload();
  await preview.waitFor();
  assert.equal(await preview.inputValue(), text);
  assert.equal(await form.inputValue(), "старий текст");
  assert.equal(await page.locator("img,a,.host").count(), 0);
  await click("Вставити у форму");
  assert.equal(await form.inputValue(), text);
  assert.equal(await preview.count(), 0);
  assert.equal(await page.locator(".host").count(), 0);
  await click("Перевірити");
  assert.equal(await page.locator(".host").innerText(), "safe.example");

  await open();
  for (const action of ["replace", "cancel", "clear", "collapse", "leave"]) {
    await page.evaluate(() => { window.delay = true; window.resume = null; });
    await upload();
    await page.waitForFunction(() => !!window.resume);
    if (action === "replace") {
      await page.evaluate(() => { window.delay = false; });
      await result(["new.example"]);
      await upload();
      await preview.waitFor();
    } else if (action === "cancel") await click("Очистити QR");
    else if (action === "clear") await click("Очистити");
    else if (action === "collapse") {
      await open();
      await page.waitForFunction(() => decoded.width === 0);
      await open();
    } else await page.evaluate(() => personal.show("messages"));
    await page.evaluate(() => resume());
    assert.equal(await page.evaluate(() => decoded.width), 0);
    if (action === "replace") assert.equal(await preview.inputValue(), "new.example");
    else assert.equal(await preview.count(), 0);
    assert.doesNotMatch(await form.inputValue(), /STALE/);
  }
  await page.evaluate(() => {
    personal.reset();
    window.delay = false;
    window.personal = mountPersonal(document.querySelector("main"), key => personal.show(key), null, "en");
    personal.show("demo");
  });
  const en = page.getByLabel("Message or link", {exact:true});
  await expectText("Signals to review · 5");
  assert.match(await en.inputValue(),/^Nova Post/);
  assert.equal(await page.locator(".host").innerText(),"parcel.example");
  await click("Remove tracking parameters");
  assert.equal(await page.getByLabel("Without tracking parameters").inputValue(),"http://parcel.example/pay?order=42");
  await click("I already clicked");
  for (const label of ["I only opened the page","I entered a password","I shared a code","I made a payment"]) {
    await click(label);
    assert.doesNotMatch(await page.locator("main").innerText(),/\p{Script=Cyrillic}/u);
    assert.equal(await page.locator("main a").getAttribute("rel"),"noopener noreferrer");
  }
  await click("Clear");
  await click("Check");
  await expectText("Paste a message or address.");
  await en.fill("https://sample.example/login?token=PRIVATE&utm_source=demo");
  await click("Check");
  await expectText("parameter removal is disabled");
  assert.doesNotMatch(await page.locator("main").innerText(), /PRIVATE/);
  await mock("supported");
  await open();
  await expectText("QR codes may contain secrets");
  for (const [values, pattern] of [
    [[], /No QR code/], [["a","b"], /Multiple QR/], [null,/Could not read/],
    [["WIFI:T:WPA;P:PRIVATE;;"], /hidden/], [["abc\u202E"], /control characters/],
  ]) {
    await result(values);
    await upload();
    await note(pattern);
    assert.doesNotMatch(await page.locator("main").innerText(), /PRIVATE|DO_NOT_SHOW|\p{Script=Cyrillic}/u);
  }
  await mock("missing");
  await expectText("QR scanning is unavailable");
  // Примусово перевіряємо резервний локальний декодер на вбудованій матриці.
  await page.addScriptTag({url:origin+"qr-local.js"});
  await page.evaluate(() => personal.show("messages"));
  await open();
  await click("Try a sample QR code");
  await note(/Review the text/);
  assert.equal(await page.getByLabel("QR code content", {exact:true}).inputValue(),"https://parcel.example/qr?order=42");
  assert.equal(await en.inputValue(),"");
  await click("Insert into form");
  await click("Check");
  assert.equal(await page.locator(".host").innerText(), "parcel.example");
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true);
  assert.equal(await page.evaluate(() => camera + sessionStorage.length + localStorage.length), 0);
  assert.equal(page.url(), origin);
  assert.deepEqual(errors, []);
  assert.deepEqual(requests, []);
}

(async () => {
  const browser = await chromium.launch({ channel: process.env.VARTA_TEST_BROWSER || "msedge" });
  try {
    await test(await browser.newPage({ viewport: { width: 390, height: 844 }, reducedMotion: "reduce" }));
    console.log("OK: UK/EN messages, QR worker, mock detection, preview, limits, private QR, stale operations, no navigation/camera/network");
  } finally {
    await browser.close();
  }
})();
