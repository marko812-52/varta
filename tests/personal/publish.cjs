// NODE_PATH вказує на тестовий playwright-core. Запуск: node tests/personal/publish.cjs
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require("playwright-core");
const directory = path.resolve(__dirname, "../../src/varta/ui/static/personal");
async function test(page) {
  const errors = [], requests = [];
  const styles = ["personal.css"], scripts = ["tools.js", "privacy.js", "publish.js"];
  const origin = "https://preview.test/";
  page.setDefaultTimeout(5500);
  page.on("pageerror", e => errors.push(e.message));
  page.on("console", m => { if (m.type() === "error") errors.push(m.text()); });
  await page.route("**/*", route => {
    const url = route.request().url();
    if (url === origin) return route.fulfill({
      contentType:"text/html",
      headers:{"Content-Security-Policy":"default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'"},
      body:"<!doctype html><meta charset=utf-8><link rel=stylesheet href=/style.css><link rel=stylesheet href=/personal.css><main class=personal></main>" +
        scripts.map(f => "<script src='/" + f + "'></script>").join(""),
    });
    if (url === origin + "style.css") return route.fulfill({path:path.resolve(directory,"../style.css")});
    if ([...styles, ...scripts].some(f => url === origin + f)) {
      return route.fulfill({path:path.join(directory, path.basename(url))});
    }
    requests.push(url);
    return route.abort();
  });
  await page.goto(origin);
  await page.evaluate(() => {
    Object.defineProperty(navigator, "clipboard", {value:undefined});
    window.activeUrls = new Set();
    const create = URL.createObjectURL.bind(URL), revoke = URL.revokeObjectURL.bind(URL);
    URL.createObjectURL = obj => { const id = create(obj); activeUrls.add(id); return id; };
    URL.revokeObjectURL = id => { activeUrls.delete(id); revoke(id); };
    window.personal = mountPersonal(document.querySelector("main"), key => personal.show(key));
    personal.show("");
  });
  await page.locator('[data-tool="publish"]').click();
  const button = name => page.getByRole("button",{name,exact:true});
  const click = name => button(name).click();
  const has = text => page.getByText(text,{exact:false}).first().waitFor();
  const source = page.locator("textarea").first(), output = page.locator("textarea").last();
  const picture = page.locator("a[download^=varta-copy]");
  const txt = page.locator("a[download$='.txt']");
  const download = async link => {
    const wait = page.waitForEvent("download");
    await link.click();
    const file = await wait;
    return fs.readFileSync(await file.path());
  };
  await click("Підготувати текст");
  await has("Додайте текст");
  await click("Спробувати оголошення");
  await picture.waitFor();
  await has("Підготовлено 2 з 2 копій");
  await has("Є блок EXIF із міткою GPS");
  assert.match(await output.inputValue(), /\[телефон\]/);
  assert.match(await output.inputValue(), /\[пошта\]/);
  assert.equal((await download(txt)).toString("utf8"), await output.inputValue());
  assert(!(await download(picture)).includes(Buffer.from("Exif\0\0")));
  for (const width of [320,360,390,768,1280,1440]) {
    await page.setViewportSize({width,height:900});
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), "overflow " + width);
    if (process.env.VARTA_PREVIEW && [390,1280].includes(width)) {
      await page.screenshot({path:path.join(process.env.VARTA_PREVIEW, "publish-" + width + ".png"),fullPage:true});
    }
  }
  await click("Замалювати ділянки");
  await has("Підготовлено 1 з 2 копій");
  const canvas = page.locator("canvas.photo-mask");
  const bounds = await canvas.boundingBox();
  await page.mouse.move(bounds.x+2,bounds.y+2);
  await page.mouse.down();
  await page.mouse.move(bounds.x+90,bounds.y+95);
  await page.mouse.up();
  await click("Підготувати копію");
  await has("Підготовлено 2 з 2 копій");
  assert.equal(await picture.getAttribute("download"),"varta-copy.png");
  assert((await download(picture)).subarray(1,4).equals(Buffer.from("PNG")));
  const mark = "VARTA_PRIVATE_MARK";
  await source.fill("<b>🪶</b> " + mark + "@shop.example https://shop.example/?" + mark + " 4000 0000 0000 0000");
  assert(await txt.isHidden());
  await click("Підготувати текст");
  assert.equal((await download(txt)).toString("utf8"), "<b>🪶</b> [пошта] [посилання] [картка]");
  assert.equal(await page.locator("main b").count(),0);
  await click("Копіювати текст");
  await has("Буфер недоступний");
  page.once("dialog", dialog => dialog.dismiss());
  await click("Спробувати оголошення");
  assert((await source.inputValue()).includes(mark));
  assert.equal(await picture.getAttribute("download"), "varta-copy.png");
  const invalid = {name:"invalid.jpg",mimeType:"image/jpeg",buffer:Buffer.from("not-image")};
  await page.locator("input[type=file]").setInputFiles(invalid);
  await has("Не вдалося прочитати зображення");
  await has("Підготовлено 1 з 2 копій");
  assert.equal(await picture.count(),0);
  assert.equal(await page.evaluate(() => activeUrls.size),1);
  await source.fill("x".repeat(30001));
  await click("Підготувати текст");
  await has("30 000");
  await has("Підготовлено 0 з 2 копій");
  assert(await txt.isHidden());
  await click("Очистити оголошення");
  assert.equal(await source.inputValue(),"");
  assert.equal(await output.inputValue(),"");
  assert.equal(await page.evaluate(() => activeUrls.size),0);
  await page.evaluate(() => { personal.setLanguage("en"); personal.show("publish"); });
  await click("Try a sample listing");
  await picture.waitFor();
  await has("Ready · 2 of 2 copies");
  await has("Removed the EXIF block containing a GPS tag");
  assert.doesNotMatch(await page.locator(".tool-body").innerText(), /[а-яіїєґ]/i);
  assert.match(await output.inputValue(),/\[phone\] or \[email\]/);
  assert(!(await download(picture)).includes(Buffer.from("Exif\0\0")));
  const kept = "Очистити оголошення [пошта] · 🪶 <b>Текст</b>\n";
  const input = kept + "hello@shop.example https://site.example/" + mark + " 4000 0000 0000 0000";
  await source.fill(input);
  await click("Prepare text");
  await has("Email · Links · Card numbers");
  assert.equal(await source.inputValue(), input);
  assert.equal((await download(txt)).toString("utf8"), kept + "[email] [link] [card]");
  await click("Copy text");
  await has("Clipboard unavailable");
  for (const width of [320,390,768,1280]) {
    await page.setViewportSize({width,height:900});
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
    if (process.env.VARTA_PREVIEW && width === 1280) {
      await page.screenshot({path:path.join(process.env.VARTA_PREVIEW, "publish-en.png"),fullPage:true});
    }
  }
  await click("Clear listing");
  assert.equal(await page.evaluate(() => activeUrls.size),0);
  await page.evaluate(() => { personal.setLanguage("uk"); personal.show("publish"); });
  await page.evaluate(() => {
    const create = window.createImageBitmap;
    window.createImageBitmap = (...args) => new Promise(resolve => {
      window.resumeBitmap = () => resolve(create(...args));
    });
  });
  await click("Спробувати оголошення");
  await page.waitForFunction(() => !!window.resumeBitmap);
  await click("← Усі інструменти");
  await page.evaluate(() => resumeBitmap());
  await page.waitForTimeout(80);
  assert.equal(await page.evaluate(() => activeUrls.size),0);
  await page.locator('[data-tool="publish"]').click();
  assert.equal(await source.inputValue(),"");
  assert(!await page.evaluate(marker => JSON.stringify([sessionStorage,localStorage]).includes(marker),mark));
  assert.deepEqual(errors,[]);
  assert.deepEqual(requests,[]);
}
(async () => {
  const browser = await chromium.launch({channel:"msedge",headless:true});
  try { await test(await browser.newPage({reducedMotion:"reduce"})); console.log("publish OK"); }
  finally { await browser.close(); }
})().catch(e => { console.error(e); process.exitCode=1; });
