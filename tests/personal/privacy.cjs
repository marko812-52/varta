// NODE_PATH має вказувати на каталог із playwright-core. Запуск: node tests/personal/privacy.cjs
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require("playwright-core");
const resources = path.resolve(__dirname, "../../src/varta/ui/static/personal");

async function test(page) {
  page.setDefaultTimeout(5000);
  const errors = [];
  const requests = [];
  page.on("pageerror", err => errors.push(err.message));
  page.on("console", msg => { if (msg.type() === "error") errors.push(msg.text()); });
  await page.route("**/*", route => {
    const url = route.request().url();
    if (url === "https://preview.test/") {
      return route.fulfill({
        contentType: "text/html",
        headers: { "Content-Security-Policy": "default-src 'none'; script-src 'self'; img-src 'self'; style-src 'self'" },
        body: "<!doctype html><meta charset=utf-8><link rel=stylesheet href='/personal.css'><main class='personal'></main>" +
          "<script src='/tools.js'></script><script src='/privacy.js'></script>",
      });
    }
    if (url === "https://preview.test/personal.css") {
      return route.fulfill({ path: path.join(resources, "personal.css"), contentType: "text/css" });
    }
    if (["https://preview.test/tools.js", "https://preview.test/privacy.js"].includes(url)) {
      return route.fulfill({ path: path.join(resources, path.basename(url)), contentType: "text/javascript" });
    }
    requests.push(url);
    return route.abort();
  });
  await page.goto("https://preview.test/");
  await page.evaluate(() => {
    window.personal = mountPersonal(document.querySelector("main"), key => personal.show(key));
    Object.defineProperty(navigator, "clipboard", { value: undefined });
  });
  const open = tool => page.evaluate(key => personal.show(key), tool);
  const click = name => page.getByRole("button", { name, exact: true }).click();
  const status = () => page.getByRole("status").innerText();
  const language = lang => page.evaluate(value => personal.setLanguage(value), lang);
  const english = async () => {
    assert.doesNotMatch(await page.locator(".tool-body").innerText(), /[а-яіїєґ]/i);
    assert.equal(await page.locator(".tool-body").getAttribute("lang"), "en");
  };
  await open("text");
  const source = page.locator("textarea").first();
  const output = page.locator("textarea").last();
  const lines = [
    ["Привіт 👋 <i>ольга@пошта.укр</i>", "Привіт 👋 <i>[пошта]</i>"],
    ["+380 (50) 000 00 00, 050-000-00-00, (050) 000 00 00", "[телефон], [телефон], [телефон]"],
    ["+1 (202) 555-0100", "[телефон]"],
    ["0044 20 7946 0000, 0 67 000 00 00", "[телефон], [телефон]"],
    ["UA00 0000 0000 0000 0000 0000 0000 0", "[IBAN]"],
    ["0000000000000000@shop.example", "[пошта]"],
    ["4000 0000 0000 0000 / 4000000000000000", "[картка] / [картка]"],
    ["№1234567890123456, замовлення 0123456789, 2026-04-02"],
    ["2026-12-01 2026-12-02 0500000000", "2026-12-01 2026-12-02 [телефон]"],
    ["https://shop.example/4000000000000000?to=test@shop.example"],
    ["shop.example/0500000000"],
    ["shop.example?phone=0500000000"],
  ];
  await source.fill(lines.map(([input]) => input).join("\n"));
  await click("Приховати дані");
  assert.equal(await output.inputValue(), lines.map(([input, expected]) => expected || input).join("\n"));
  await page.getByLabel("Пошта").uncheck();
  assert.equal(await output.inputValue(), "");
  await click("Приховати дані");
  assert.match(await output.inputValue(), /0000000000000000@shop.example/);
  await output.fill("Тест");
  await click("Копіювати результат");
  assert.match(await status(), /Буфер недоступний/);
  await source.fill("x".repeat(30001));
  await click("Приховати дані");
  assert.match(await status(), /задовгий/);
  await click("Очистити");
  assert.equal(await source.inputValue(), "");
  await click("Приховати дані");
  assert.match(await status(), /Додайте текст/);

  await language("en");
  await open("text");
  await click("Try an example");
  await english();
  assert.match(await output.inputValue(), /Order #1234567890123/);
  const unchanged = "Текст [телефон] Очистити 👋 <i>Копіювати результат</i>\n";
  await source.fill(unchanged + "ольга@пошта.укр +38 (050) 000-00-00 4000 0000 0000 0000\nUA00 0000 0000 0000 0000 0000 0000 0");
  await click("Redact text");
  assert.equal(await output.inputValue(), unchanged + "[email] [phone] [card]\n[IBAN]");
  await click("Copy result");
  assert.match(await status(), /Clipboard unavailable/);
  await page.getByLabel("Email", {exact:true}).uncheck();
  assert.equal(await output.inputValue(), "");
  await click("Redact text");
  assert.match(await output.inputValue(),/ольга@пошта.укр/);
  await click("Clear");
  await click("Redact text");
  assert.match(await status(), /Add text/);
  await open("password");
  await click("Generate password");
  const englishPassword = page.getByLabel("New password");
  assert.equal((await englishPassword.inputValue()).length, 24);
  await click("Show");
  assert.equal(await englishPassword.getAttribute("type"), "text");
  await click("Hide");
  assert.equal(await englishPassword.getAttribute("type"), "password");
  await click("Copy password");
  assert.match(await status(), /Clipboard unavailable/);
  await english();
  await click("Clear");
  assert.equal(await englishPassword.inputValue(), "");
  await language("uk");
  await open("password");
  const password = page.getByLabel("Новий пароль");
  const length = page.locator("input[type=number]");
  await click("Створити пароль");
  const first = await password.inputValue();
  assert.equal(first.length, 24);
  for (const pattern of [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/]) assert.ok(pattern.test(first));
  assert.equal(await password.getAttribute("type"), "password");
  await click("Показати");
  assert.equal(await password.getAttribute("type"), "text");
  await click("Приховати");
  await click("Створити пароль");
  assert.ok(first !== await password.inputValue());
  await click("Очистити");
  assert.equal(await password.inputValue(), "");
  for (const n of ["15", "64.5", "65", ""]) {
    await length.fill(n);
    await click("Створити пароль");
    assert.equal(await password.inputValue(), "");
  }
  for (const label of ["Малі a–z", "Великі A–Z", "Спецсимволи"]) await page.getByLabel(label).uncheck();
  for (const n of [16, 64]) {
    await length.fill(String(n));
    await click("Створити пароль");
    assert.ok(/^\d+$/.test(await password.inputValue()));
    assert.equal((await password.inputValue()).length, n);
  }
  await page.getByLabel("Цифри").uncheck();
  await click("Створити пароль");
  assert.match(await status(), /хоча б один набір/);
  await page.getByLabel("Цифри").check();
  await page.evaluate(() => Object.defineProperty(crypto, "getRandomValues", { value: undefined }));
  await click("Створити пароль");
  assert.match(await status(), /Web Crypto недоступний/);
  assert.equal(await password.inputValue(), "");

  await open("photo");
  const picker = page.locator("input[type=file]");
  const link = page.locator("a[download]");
  const upload = (buffer, mimeType = "image/jpeg") => picker.setInputFiles({ buffer, mimeType, name: "synthetic." + mimeType.split("/")[1] });
  const bad = async name => {
    await page.getByRole("status").filter({ hasText: name }).waitFor();
    assert.equal(await link.count(), 0);
  };
  await page.evaluate(() => {
    const create = window.createImageBitmap;
    window.decode = create;
    window.createImageBitmap = (source, args) => {
      window.original = source;
      return create(source, args);
    };
    const allocate = URL.createObjectURL, release = URL.revokeObjectURL;
    window.copies = new Map();
    URL.createObjectURL = file => {
      const url = allocate(file);
      window.copies.set(url, file);
      return url;
    };
    URL.revokeObjectURL = url => { copies.delete(url); release(url); };
  });
  await click("Спробувати фото з GPS");
  await link.waitFor();
  assert.match(await page.locator("main").innerText(), /Є блок EXIF із міткою GPS/);
  const raw = Buffer.from(await page.evaluate(async () => [...new Uint8Array(await original.arrayBuffer())]));
  assert.equal(raw.indexOf("Exif\0\0"), 6);
  const download = page.waitForEvent("download");
  await link.click();
  const file = await download;
  assert.equal(file.suggestedFilename(), "varta-copy.jpg");
  const copy = fs.readFileSync(await file.path());
  assert.equal(copy.indexOf("Exif\0\0"), -1);
  assert.equal(copy.readUInt16BE(0), 0xffd8);
  if (process.env.VARTA_TEST_EXIF_DIR) {
    // За потреби перевірити синтетичні дані незалежним декодером EXIF.
    fs.writeFileSync(path.join(process.env.VARTA_TEST_EXIF_DIR, "before.jpg"), raw, { flag: "wx" });
    fs.writeFileSync(path.join(process.env.VARTA_TEST_EXIF_DIR, "after.jpg"), copy, { flag: "wx" });
  }
  raw.writeUInt16BE(6, 30); // Орієнтація за EXIF, поворот на 90 градусів.
  await upload(raw);
  await page.getByText(/360 × 640/).waitFor();
  assert.equal(await page.evaluate(() => copies.size), 1);
  const inspectCopy = points => page.evaluate(async samples => {
    const bitmap = await decode(copies.values().next().value);
    const canvas = document.createElement("canvas");
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;
    const ctx = canvas.getContext("2d");
    ctx.drawImage(bitmap, 0, 0);
    bitmap.close();
    return samples.map(([x, y]) => [...ctx.getImageData(x, y, 1, 1).data]);
  }, points);
  const black = [0, 0, 0, 255];
  const edit = page.locator("canvas.photo-mask");
  const viaKey = name => page.getByRole("button", { name, exact: true }).press("Enter");
  const fields = page.getByRole("spinbutton");
  const coords = async numbers => {
    for (const [i, value] of numbers.entries()) await fields.nth(i).fill(String(value));
  };
  await viaKey("Замалювати ділянки");
  assert.equal(await link.count(), 0);
  assert.equal(await page.evaluate(() => copies.size), 0);
  await viaKey("Задати координати");
  await coords([350, 638, 11, 2]);
  await viaKey("Додати ділянку");
  assert.match(await page.getByRole("alert").innerText(), /вміщатися/);
  await fields.nth(2).fill("10");
  await viaKey("Додати ділянку");
  await viaKey("Задати координати");
  await coords([0, 0, 50, 50]);
  await viaKey("Додати ділянку");
  await viaKey("Скасувати останню ділянку");
  await page.getByText(/Замальовано ділянок — 1 із/).waitFor();
  await edit.scrollIntoViewIfNeeded();
  const box = await edit.boundingBox();
  assert.ok(box.width < 360 && box.height < 640);
  await page.mouse.move(box.x + box.width * .75, box.y + box.height * .75);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width * .25, box.y + box.height * .25, { steps: 5 });
  await page.mouse.up();
  await page.getByText(/Замальовано ділянок — 2 із/).waitFor();
  await viaKey("Підготувати копію");
  await link.waitFor();
  assert.match(await status(), /360 × 640/);
  assert.equal(await page.evaluate(() => copies.size), 1);
  const result = await inspectCopy([[349, 638], [350, 638], [359, 639], [20, 20], [94, 164], [266, 476], [180, 320], [80, 160]]);
  assert.deepEqual(result.map(pixel => pixel.join() === black.join()), [false, true, true, false, true, true, true, false]);
  const maskedDownload = page.waitForEvent("download");
  await link.click();
  const maskedFile = await maskedDownload;
  assert.equal(maskedFile.suggestedFilename(), "varta-copy.png");
  const masked = fs.readFileSync(await maskedFile.path());
  assert.equal(masked.indexOf("PNG"), 1);
  assert.equal(masked.indexOf("eXIf"), -1);
  assert.equal(masked.indexOf("Exif\0\0"), -1);
  if (process.env.VARTA_TEST_EXIF_DIR) {
    fs.writeFileSync(path.join(process.env.VARTA_TEST_EXIF_DIR, "masked.png"), masked, { flag: "wx" });
  }
  await click("Змінити ділянки");
  await click("Скасувати останню ділянку");
  await click("Скасувати останню ділянку");
  await click("Повернутися без замальовування");
  await link.waitFor();
  assert.equal(await link.getAttribute("download"), "varta-copy.jpg");
  assert.notDeepEqual((await inspectCopy([[180, 320]]))[0], black);

  // Реальна послідовність touch/pointer, включно зі скасованим жестом.
  await click("Спробувати фото з GPS");
  await click("Замалювати ділянки");
  await edit.scrollIntoViewIfNeeded();
  const touchBox = await edit.boundingBox();
  assert.ok(touchBox.width < 640);
  const session = await page.context().newCDPSession(page);
  const touch = (type, ratio) => session.send("Input.dispatchTouchEvent", {
    type, touchPoints: ratio ? [{ x: touchBox.x + touchBox.width * ratio, y: touchBox.y + touchBox.height * ratio }] : [],
  });
  await touch("touchStart", .2);
  await touch("touchMove", .6);
  await touch("touchCancel");
  await page.getByText(/Виділення скасовано/).waitFor();
  await touch("touchStart", .3);
  await touch("touchMove", .7);
  await touch("touchEnd");
  await session.detach();
  await click("Підготувати копію");
  await link.waitFor();
  const touched = await inspectCopy([[320, 180], [10, 10]]);
  assert.deepEqual(touched[0], black);
  assert.notDeepEqual(touched[1], black);
  await upload(Buffer.from("<svg></svg>"));
  await bad(/Не вдалося прочитати/);
  assert.equal(await page.evaluate(() => copies.size), 0);
  await upload(raw, "image/png");
  await bad(/не збігається/);
  const tooLarge = Buffer.alloc(33);
  tooLarge.set([137,80,78,71,13,10,26,10,0,0,0,13,73,72,68,82]);
  tooLarge.writeUInt32BE(6000, 16);
  tooLarge.writeUInt32BE(6000, 20);
  await upload(tooLarge, "image/png");
  await bad(/Завелике/);
  await page.evaluate(() => {
    const list = new DataTransfer();
    list.items.add(new File([new Uint8Array(16 * 1024 * 1024 + 1)], "test.jpg", { type: "image/jpeg" }));
    document.querySelector("input").files = list.files;
    document.querySelector("input").dispatchEvent(new Event("change"));
  });
  await bad(/розмір файлу/);
  for (const type of ["image/png", "image/webp"]) {
    const pixels = await page.evaluate(async mime => {
      const canvas = document.createElement("canvas");
      canvas.width = 100;
      canvas.height = 20;
      canvas.getContext("2d").fillRect(1, 1, 10, 10);
      const blob = await new Promise(resolve => canvas.toBlob(resolve, mime));
      return [...new Uint8Array(await blob.arrayBuffer())];
    }, type);
    await upload(Buffer.from(pixels), type);
    await link.waitFor();
    assert.equal(await link.getAttribute("download"), "varta-copy." + type.slice(6));
    assert.ok(await page.evaluate(async () => {
      const bitmap = await decode(copies.values().next().value);
      const ctx = document.createElement("canvas").getContext("2d");
      ctx.drawImage(bitmap, 0, 0);
      bitmap.close();
      return ctx.getImageData(0, 0, 1, 1).data[3] === 0 && ctx.getImageData(4, 4, 1, 1).data[3] === 255;
    }));
    await click("Замалювати ділянки");
    await click("Задати координати");
    await coords([70, 12, 3, 2]);
    await click("Додати ділянку");
    await click("Підготувати копію");
    await link.waitFor();
    assert.equal(await link.getAttribute("download"), "varta-copy.png");
    assert.deepEqual(await inspectCopy([[70, 12], [72, 13], [73, 13]]), [black, black, [0, 0, 0, 0]]);
  }
  // Ліміт історії, звільнення URL та запізніле завершення кодування.
  await click("Змінити ділянки");
  await page.evaluate(() => {
    const buttons = [...document.querySelectorAll("button")];
    const press = text => buttons.find(b => b.textContent === text).click();
    for (let i = 1; i < 50; i++) {
      press("Задати координати");
      press("Додати ділянку");
    }
  });
  await page.getByText(/Досягнуто ліміту/).waitFor();
  assert.ok(await page.getByRole("button", { name: "Задати координати" }).isDisabled());
  await click("Скасувати останню ділянку");
  assert.ok(await page.getByRole("button", { name: "Задати координати" }).isEnabled());
  await page.evaluate(() => {
    const original = HTMLCanvasElement.prototype.toBlob;
    HTMLCanvasElement.prototype.toBlob = function (callback, ...args) {
      HTMLCanvasElement.prototype.toBlob = original;
      original.call(this, blob => { window.releaseEncode = () => callback(blob); }, ...args);
    };
  });
  await click("Підготувати копію");
  await page.waitForFunction(() => !!window.releaseEncode);
  await click("Скасувати");
  await page.evaluate(() => releaseEncode());
  assert.equal(await page.locator("[role=status]").textContent(), "");
  assert.equal(await page.evaluate(() => copies.size), 0);
  assert.equal(await page.locator("canvas").count(), 0);
  await page.evaluate(() => {
    window.createImageBitmap = (...args) => new Promise(resolve => {
      window.releaseDecode = () => resolve(decode(...args));
    });
  });
  await click("Спробувати фото з GPS");
  await page.waitForFunction(() => !!window.releaseDecode);
  await click("Скасувати");
  assert.equal(await page.evaluate(() => copies.size), 0);
  await page.evaluate(() => { window.createImageBitmap = decode; });
  await upload(raw);
  await page.getByText(/360 × 640/).waitFor();
  await page.evaluate(() => { releaseDecode(); });
  await page.waitForTimeout(100);
  assert.match(await status(), /360 × 640/);
  await language("en");
  await open("photo");
  await upload(raw, "image/png");
  await bad(/does not match/);
  await upload(Buffer.from("invalid"));
  await bad(/Could not read the image/);
  await upload(tooLarge, "image/png");
  await bad(/Image too large/);
  await click("Try a photo with GPS");
  await link.waitFor();
  await page.getByText("EXIF contains a GPS tag.").waitFor();
  await english();
  await viaKey("Redact areas");
  await viaKey("Enter coordinates");
  await coords([639,359,2,2]);
  await viaKey("Add area");
  assert.match(await page.getByRole("alert").innerText(), /must fit inside/);
  await english();
  await coords([20,40,10,10]);
  await viaKey("Add area");
  await viaKey("Prepare copy");
  await link.waitFor();
  assert.equal(await link.getAttribute("download"), "varta-copy.png");
  assert.deepEqual(await inspectCopy([[20,40]]), [black]);
  await english();
  for (const width of [320,390,768,1280]) {
    await page.setViewportSize({width,height:900});
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
  }
  await click("Clear");
  await open("text");
  assert.equal(await page.evaluate(() => copies.size), 0);
  assert.equal(await page.evaluate(() => sessionStorage.length + localStorage.length), 0);
  assert.deepEqual(errors, []);
  assert.deepEqual(requests, []);
}

(async () => {
  const browser = await chromium.launch({ channel: process.env.VARTA_TEST_BROWSER || "msedge" });
  try {
    await test(await browser.newPage({ viewport: { width: 390, height: 844 }, hasTouch: true, reducedMotion: "reduce" }));
    console.log("OK: uk/en text, password, JPEG EXIF/GPS, orientation, masked PNG pixels, touch, keyboard, undo, PNG/WebP transparency, limits, cleanup, CSP, no network");
  } finally {
    await browser.close();
  }
})();
