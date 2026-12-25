// Запуск тільки з ізольованим профілем тестового сервера. Див. docs/personal.md.
"use strict";
const {chromium} = require("playwright-core");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const out = process.env.VARTA_PREVIEW;
const token = fs.readFileSync(0, "utf8");
const domains = process.argv.slice(2).map(port => "http://127.0.0.1:" + Number(port));
async function run(browser, app) {
  const page = await browser.newPage({viewport:{width:1440,height:960},colorScheme:"dark", reducedMotion:"reduce"});
  page.setDefaultTimeout(5500);
  const errors = [], calls = [];
  const prefix = app ? "app" : "site";
  const save = name => out && page.screenshot({path:path.join(out, prefix + "-" + name + ".png")});
  page.on("pageerror", e => errors.push(e.message));
  page.on("console", m => { if (m.type()==="error") errors.push(m.text()); });
  await page.route("**/*", route => {
    const req = route.request(), url = new URL(req.url());
    calls.push(url.pathname + url.search + (req.postData() || ""));
    if (url.origin === domains[+app]) return route.continue();
    errors.push("Сторонній запит");
    return route.abort();
  });
  await page.goto(domains[+app] + "/" + (app ? "#token=" + token : ""));
  const tap = selector => page.locator(selector).click();
  const click = name => page.getByRole("button",{name, exact:true}).click();
  const tools = page.locator(".personal");
  const has = async text => { await tools.getByText(text, {exact:false}).first().waitFor(); };
  const checkWidth = async id => {
    const widths = await page.evaluate(() => [document.documentElement.scrollWidth, innerWidth,
      ...Array.from(document.querySelectorAll(".personal .panel,.personal .tool-body,.personal button,.personal label"))
        .filter(el=>el.clientWidth && el.scrollWidth>el.clientWidth+2).map(el=>el.tagName+"."+el.className)]);
    assert(widths[0]<=widths[1]+1 && widths.length===2, prefix+" "+id+" "+JSON.stringify(widths));
  };
  if (app) {
    await page.waitForSelector("#version:not(:empty)");
    await page.waitForSelector("#screen-overview.active .ov-empty");
    const change = page.waitForResponse(r=>r.url().endsWith("/api/personal/appearance"));
    await tap(".ov-language");
    assert.equal((await change).status(),200);
    await page.locator("#screen-overview").getByText("Security overview").waitFor();
    await page.reload();
    await page.waitForSelector('html[lang="en"] .ov-empty');
    await save("overview-en");
    await page.keyboard.press("Control+k");
    await page.locator("#jump-dialog input").fill("BitLocker");
    await page.keyboard.press("Enter");
    await page.getByRole("button",{name:"Check Windows protection",exact:true}).waitFor();
    await tap(".personal-head button:first-child");
    assert.equal(await tools.locator("[data-tool]").count(),15);
    for (const tool of await tools.locator("[data-tool]").evaluateAll(nodes=>nodes.map(n=>n.dataset.tool))) {
      await tap('[data-tool="'+tool+'"]');
      await page.locator('.tool-body[lang="en"]').waitFor();
      const body = await tools.locator(".tool-body").innerText();
      assert(body.trim().length>10 && !body.includes("undefined"),tool);
      await page.setViewportSize({width:360,height:840});
      await checkWidth("English "+tool);
      await tap(".personal-head button:first-child");
    }
    await page.setViewportSize({width:1440,height:960});
    await tap('[data-screen="settings"]');
    const saved = page.waitForResponse(r=>r.url().endsWith("/api/personal/appearance"));
    await page.locator("#lang-select").selectOption("uk");
    assert.equal((await saved).status(),200);
    await tap('[data-screen="overview"]');
    await page.waitForSelector('html[lang="uk"] .ov-empty');
    await save("overview");
    assert(!calls.some(x => x.includes("/api/personal/") && !x.includes("/recent") && !x.includes("/appearance")));
    for (const width of [320,390,600,768,1280,1440]) {
      await page.setViewportSize({width,height:900});
      await checkWidth("overview " + width);
      if (width===390) await save("overview-390");
    }
    await tap(".ov-sample");
    await click("Закрити");
    await tap('[data-screen="chat"]');
    await save("start");
    await tap(".first-examples summary");
    assert.equal(await page.locator(".first-examples button:visible").count(),3);
    await tap(".first-examples summary");
    for (const width of [320,390,600,768,1280,1440]) {
      await page.setViewportSize({width,height:900});
      await checkWidth("start " + width);
      const nav = await page.locator(".nav nav").evaluate(n => n.scrollWidth - n.clientWidth);
      assert(nav <= 1, "nav " + width + " overflow " + nav);
      if (width===390) await save("start-390");
    }
    await tap('[data-personal="device"]');
    assert(!calls.some(x => x.includes("/api/personal/device")));
    await page.goBack();
    await tap(".personal-start");
    assert.equal(await page.locator('[aria-current="page"]').getAttribute("data-screen"), "personal");
  }
  else {
    await page.waitForSelector(".js-ready");
    await has("Де перевірити захист вручну");
    await has("Офіційні клієнти та інструкція");
    await has("Каталог HIBP і підписка на його сайті");
  }
  await save("1440");
  if (app) await tap('[data-tool="demo"]');
  else await tap(".try-example");
  await has("parcel.example");
  await click("Прибрати рекламні параметри");
  await save("demo");
  await click("Я вже натиснув");
  await click("Відновити доступ до акаунта");
  await has("Якщо гроші під загрозою");
  await page.goBack();
  await has("parcel.example");
  await click("Очистити");
  assert.equal(await tools.locator("textarea").inputValue(), "");
  const sample = "SYNTHETIC_PRIVACY_MARK";
  const before = calls.length;
  await tools.locator("textarea").fill("<b>" + sample + "</b> https://a@b@shop.test/" + "x".repeat(3000));
  await click("Перевірити");
  await has("shop.test");
  assert.equal(calls.length,before);
  assert(!await page.evaluate(s=>JSON.stringify([localStorage,sessionStorage]).includes(s), sample));
  await page.goBack();
  if (app) {
    await tap('[data-screen="chat"]');
    await click("Зразок звіту");
    await page.locator("#sample-dialog[open] li").first().waitFor();
    await tap("#sample-dialog .changes summary");
    await page.getByText("Виправлено · Заголовки відповіді").waitFor();
    await page.getByText("Виправлення не підтверджено · Атрибути cookies").waitFor();
    await save("sample");
    await click("Закрити");
    for (const id of ["progress","result","permits","history","settings","personal"]) {
      await tap('[data-screen="'+id+'"]');
      await page.waitForSelector("#screen-"+id+".active");
    }
  } else {
    await tap('.local-help a[href="#download"]');
    await page.waitForURL("**/#download");
    await tap('#quickstart a[href="#personal/checksum"]');
    await has("Візьміть контрольну суму");
    await click("← Усі інструменти");
    await tap("[data-theme-toggle]");
    await page.waitForSelector('[data-theme="light"]');
    await page.evaluate(()=>scrollTo({top:0,behavior:"instant"}));
    await save("light");
    await tap("[data-theme-toggle]");
  }
  for (const width of [360,390,768,1280,1440,640]) {
    await page.setViewportSize({width,height:900});
    if (width===390) {
      await page.evaluate(()=>scrollTo({top:0,behavior:"instant"}));
      await save("390");
    }
    await checkWidth("home");
    for (const id of ["messages","footprint","photo","text","connection","password","plan","device","recovery","lost","publish","vpn","breaches","checksum"]) {
      await tap('[data-tool="'+id+'"]');
      if (id==="messages") {
        if (width===390) {
          await tools.getByText("Зчитати QR-код із зображення").click();
          await click("Спробувати QR");
          await has("Вміст QR-коду зчитано");
          const decoded = tools.getByLabel("Вміст QR-коду",{exact:true});
          assert.equal(await decoded.inputValue(),"https://parcel.example/qr?order=42");
          assert.equal(await tools.locator("textarea").first().inputValue(),"");
          await save("qr");
          await click("Вставити у форму");
          await click("Перевірити");
          await has("parcel.example");
          await click("Очистити");
          assert.equal(await decoded.count(),0);
        }
        await click("Приклад доставки");
        await has("parcel.example");
      } else if (id==="footprint") {
        await click("Спробувати приклад");
        await has("Точних — 1. Приблизних — 1");
        if (width===390) {
          const file = tools.locator("input[type=file]");
          await file.setInputFiles({name:"demo.txt", mimeType:"text/plain", buffer:Buffer.from("ЛАСТІВКА 🪶")});
          await has("готово до пошуку");
          await click("Знайти збіги");
          await has("Точних — 1. Приблизних — 0");
          await file.setInputFiles({name:"bad.txt", mimeType:"text/plain",buffer:Buffer.from([0xff])});
          await has("Не вдалося прочитати текст");
          await tools.locator("summary").first().click();
          await tools.locator("select").first().selectOption({index:1});
          await has("Перевірено користувачем");
          await tools.getByText("Що бачать сторонні в моєму профілі?").click();
          await tools.locator("details details select").first().selectOption({index:1});
          await has("Видно без входу — 1 із 5");
          await click("Скинути огляд");
          await has("Видно без входу — 0 із 5");
        }
        await tools.locator("summary").last().click();
        await tools.locator("input[placeholder^=Адреса]").fill("https://demo.test/" + sample);
        await click("Шаблон українською");
        if (width===390) {
          assert((await tools.locator("textarea").last().inputValue()).includes(sample));
          await click("English");
          assert((await tools.locator("textarea").last().inputValue()).includes("Hello"));
          const downloaded = page.waitForEvent("download");
          await click("Завантажити перелік дій");
          const data = fs.readFileSync(await (await downloaded).path(), "utf8");
          assert(!data.includes(sample) && !data.includes("Hello") && data.includes("Потрібна дія"));
        }
      } else if (id==="photo") {
        await click("Спробувати фото з GPS");
        await tools.locator("a[download]").waitFor();
      } else if (id==="connection" && app && width===1280) {
        await click("Перевірити Windows");
        await tools.getByText(/Підключення 1|Невідомо. Потрібна Windows/).first().waitFor({timeout:14000});
      } else if (id==="connection" && width===390) {
        await page.context().setOffline(true);
        await has("Мережа · Офлайн");
        await page.context().setOffline(false);
        await has("Мережа · Ймовірно доступна");
      } else if (id==="checksum" && width===390) {
        const input = tools.locator('input[type="file"]');
        const expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        const local = (name,s) => ({name,mimeType:"application/octet-stream",buffer:Buffer.from(s)});
        await input.first().setInputFiles(local(sample + ".txt","abc"));
        await input.last().setInputFiles(local("demo.sha256", expected+"  demo.txt\n"));
        await has("Еталон прочитано");
        await click("Звірити файл");
        await has("Суми SHA-256 збігаються");
        await has("Назва файла в еталоні інша");
        await save("checksum");
        await input.first().setInputFiles(local("demo.txt","abcd"));
        assert.equal(await tools.locator("textarea").count(),1);
        await click("Звірити файл");
        await has("Суми SHA-256 різні");
        await click("Очистити");
        assert.equal(await input.first().inputValue(),"");
        assert.equal(await tools.locator("textarea").inputValue(),"");
        assert(!calls.some(x=>x.includes(expected)));
      } else if (id==="publish") {
        await click("Спробувати оголошення");
        await tools.locator("a[download]").nth(1).waitFor();
        const text = await tools.getByLabel("Копія для перегляду").inputValue();
        assert(text.includes("картину") && !text.includes("shop.example"));
        if (width===1280) await save("publish");
      } else if (id==="lost") {
        await tools.locator("select").selectOption("android");
        await tools.locator('input[type="checkbox"]').first().check();
        await has("Позначено 1 із");
        if (width===390) {
          await page.emulateMedia({media:"print"});
          assert(await tools.locator(".lost-print").isVisible());
          assert.equal(await page.locator("button:visible,input:visible,nav:visible,select:visible").count(),0);
          await page.emulateMedia({media:"screen"});
          assert(await tools.locator(".lost-print").isHidden());
        }
        await tools.locator("select").selectOption("iphone");
        await has("Позначено 0 із");
        if (width===1280) await save("lost");
      } else if (id==="vpn") {
        await has("Як перевірити VPN");
        const count = await tools.getByRole("button",{name:"Перевірити мережу Windows"}).count();
        assert.equal(count, app ? 1 : 0);
        assert(!calls.some(x => x.includes("/api/personal/network-status")));
        if (app && width===1280) {
          await page.route("**/api/personal/network-status", route=>route.fulfill({json:{
            system:"windows",vpn_total:2,vpn_active:1,vpn_split:1,tunnel_up:1,route4:"ppp",route6:"none",
            route4_count:1,route6_count:0,dns_total:2,dns_configured:1,proxy:0
          }}),{times:1});
          await click("Перевірити мережу Windows");
          await has("Маршрути за замовчуванням");
          await save("vpn");
        }
      } else if (id==="breaches") {
        assert(!calls.some(x => x.includes("/api/personal/breaches")));
        assert.equal(await tools.getByRole("button",{name:"Оновити каталог"}).count(),app ? 1 : 0);
        if (app && width===1280) await save("breaches");
      } else if (id==="device") {
        await has("Автозапуск");
        if (!app) assert.equal(await tools.getByRole("button",{name:"Перевірити захист Windows"}).count(),0);
        if (app && width===390) {
          assert(!calls.some(x => x.includes("/api/personal/device")));
          await page.route("**/api/personal/device", route => route.fulfill({json:{
            system:"windows", antivirus:"good", firewall:"poor", realtime:"off", disk:"denied",
            updates:"unknown", remote:"timeout", uac:"unmonitored"
          }}),{times:1});
          await click("Перевірити захист Windows");
          await has("Отримано показників 3 із 7");
          for (const s of ["Бракує прав","Час очікування вичерпано","Без моніторингу","Невідомо"]) await has(s);
          await save("device");
        }
      } else if (id==="plan") {
        for (let i=0;i<3;i++) await tools.locator("select").nth(i).selectOption("done");
        await has("Виконано 3 із 7");
        if (app && width===1280) {
          await click("Зберегти на ПК");
          await has("Збережено на ПК.");
          await click("Скинути позначки");
          await click("Завантажити з ПК");
          await has("Виконано 3 із 7");
          page.once("dialog", d=>d.accept());
          await click("Видалити з ПК");
          await has("Збережену копію видалено");
        }
      }
      await checkWidth(width+" "+id);
      await click("← Усі інструменти");
    }
  }
  await click("Очистити все");
  await page.evaluate(()=>{document.documentElement.style.zoom = "200%";});
  await checkWidth("zoom");
  await page.keyboard.press("Tab");
  assert(await page.evaluate(()=>document.activeElement !== document.body));
  await page.evaluate(()=>{document.documentElement.style.zoom = "";});
  if (!app) {
    await page.setViewportSize({width:390,height:840});
    await tap("[data-nav-toggle]");
    await tap('.mobile-download a');
    await page.waitForURL("**/#download");
    await page.goto(domains[0]+"/report/lab.html");
    await page.locator("h1").first().waitFor();
  }
  assert(!calls.some(x=>x.includes(sample)));
  assert.deepEqual(errors,[]);
  if (app) {
    // Помилки API моделюємо після перевірки штатної консолі.
    let reads = 0, code = 404;
    await page.route("**/api/reports", route => route.fulfill({json:[{
      scan_id:"example",targets:["demo.test"],started_at:"2026-01-01T00:00:00Z",grade:"A",score:99,
      mode:"passive",intensity:"quick",new:0,unchanged:0,fixed:0,not_retested:3,comparable:false,
      previous_started_at:"2025-12-31T00:00:00Z",comparison_reasons:["Змінився режим або інтенсивність."],
      changes:[{status:"not_retested",label:"Заголовки <i>текст</i>",reason:"Умова не перевірена.",count:2}],changes_omitted:1
    }]}));
    await page.route("**/api/reports/example", route => {
      reads++;
      return route.fulfill({status:code,json:{detail:"Test"}});
    });
    const report = {
      scan_id:"example",review:{version:"a".repeat(64),revision:"",items:[]},
      targets:["demo.test"],started_at:"2026-01-01T00:00:00Z",mode:"passive",intensity:"quick",duration_s:1,
      requests_made:1,request_budget:10,overall:{grade:"C",score:69,caps:[],incomplete:false},
      by_category:{},good:[],not_checked:[],executive_summary:"Навчальний приклад",priorities:["demo"],
      checks:[{status:"failed",coverage:"complete"}],
      findings:[{fingerprint:"demo",title:"Заголовки",code:"TEST",category:"web",check_id:"web.headers",
        severity:"high",evidence_level:"confirmed",confidence:"high",summary:"Перевірка заголовків",
        simple:"Перевірка заголовків",location:"demo.test",evidence:[{source:"test",summary:sample}],
        remediation:{generic:"Уточнити параметри"},classification:{cwe:[],owasp:[],asvs:[],attack:[]}}],
    };
    await page.route("**/api/reports/example", route=>route.fulfill({json:report}), {times:1});
    await tap('[data-screen="history"]');
    await tap("#h-list button:first-child");
    await tap("#r-client summary");
    const preview = await page.locator(".client-preview").innerText();
    assert(preview && !preview.includes("demo.test") && !preview.includes(sample));
    const download = page.waitForEvent("download");
    await click("Завантажити підсумок TXT");
    assert.equal(fs.readFileSync(await (await download).path(),"utf8"),preview);
    let exportRequest;
    await page.route("**/api/personal/sarif/example",route=>{
      exportRequest=route.request().url();
      return route.fulfill({json:{version:"2.1.0",runs:[]}});
    });
    const sarif = page.waitForEvent("download");
    await tap("#dl-sarif");
    assert.equal((await sarif).suggestedFilename(),"varta.sarif");
    assert(exportRequest.endsWith("/example"));
    await save("client");
    await tap("#r-client summary");
    await page.getByLabel("Пошук знахідок").fill("absent");
    assert.equal(await page.locator(".finding").count(),0);
    await tap("#r-prio a");
    assert.equal(await page.locator(".finding details[open]").count(),1);
    const draft = {index:1,owner:"developer",status:"progress"};
    let posted;
    await page.route("**/api/personal/reviews/example", route => {
      posted = route.request().postDataJSON();
      return route.fulfill({json:{...posted,revision:"b".repeat(32)}});
    });
    await page.getByLabel("Роль для знахідки 1").selectOption("developer");
    await page.getByLabel("Стан знахідки 1").selectOption("progress");
    assert(!posted);
    await click("Зберегти зміни");
    await page.locator("#r-review").getByText("Збережено на ПК").waitFor();
    assert.deepEqual(posted,{version:report.review.version,revision:"",items:[draft]});
    const csv = page.waitForEvent("download");
    await click("Реєстр CSV");
    assert.equal(fs.readFileSync(await (await csv).path(),"utf8"),
      "number,severity,evidence,status,role\r\n1,high,confirmed,progress,developer\r\n");
    await page.getByLabel("Фільтр за роллю").selectOption("operations");
    assert.equal(await page.locator(".finding").count(),0);
    await click("Усі знахідки");
    assert.equal(await page.getByLabel("Стан знахідки 1").inputValue(),"progress");
    await page.setViewportSize({width:360,height:840});
    await checkWidth("review");
    await page.setViewportSize({width:1280,height:900});
    await page.locator("#r-review").evaluate(e=>e.scrollIntoView());
    await save("review");
    await page.route("**/api/personal/recent", route=>route.fulfill({json:[{
      scan_id:"example",targets:["testing.example"],started_at:report.started_at,score:60,
      summary:{critical:1,high:2},work:{progress:1,recheck:2},incomplete:true
    }]}));
    await tap('[data-screen="overview"]');
    await page.getByText("Critical 1 · High 2",{exact:true}).waitFor();
    await page.getByText("У роботі 1 · Перевірити повторно 2").waitFor();
    await save("recent");
    const many = Array.from({length:65},(_,i) => ({...report.findings[0],
      fingerprint:"row"+i, title:"Запис "+i}));
    await page.route("**/api/reports/example", route=>route.fulfill({json:{...report,
      findings:many,priorities:["row64"]}}),{times:1});
    await tap(".ov-row");
    await page.locator("#f-row0").waitFor();
    assert.equal(await page.locator(".finding").count(),30);
    await page.getByRole("button",{name:"Наступні →",exact:true}).first().click();
    await page.locator("#f-row30").waitFor();
    await page.getByLabel("Пошук знахідок").fill("Запис 2");
    assert.equal(await page.locator(".finding").count(),11);
    await tap("#r-prio a");
    await page.locator("#f-row64 details[open]").waitFor();
    assert.equal(await page.locator(".finding").count(),5);
    assert.deepEqual(errors,[]);
    await page.setViewportSize({width:640,height:900});
    assert.deepEqual(errors,[]);
    const preset = {targets:["demo.test"],kinds:["web"],mode:"passive",intensity:"quick",score:80,grade:"B"};
    await page.route("**/api/reports", route=>route.fulfill({json:[3,2,1].map(day=>({...preset,
      scan_id:"audit"+day,started_at:"2026-01-0"+day+"T09:00:00Z"}))}),{times:1});
    await page.route("**/api/personal/compare/audit1/audit3",route=>route.fulfill({json:{
      comparable:true,before:62,after:80,new:0,unchanged:1,fixed:3,not_retested:1,changes:[]}}));
    await tap('[data-screen="history"]');
    await page.getByLabel("Базовий звіт").selectOption("audit1");
    await click("Порівняти");
    await page.getByText("62 → 80 / 100").waitFor();
    await checkWidth("manual comparison");
    await save("compare");
    await page.getByLabel("Новий звіт").selectOption("audit2");
    assert.equal(await page.locator(".compare-grid").count(),0);
    assert.deepEqual(errors,[]);
    for (const status of [404,413,422]) {
      code = status;
      const previous = reads;
      await tap('[data-screen="history"]');
      await tap("#h-list .changes summary");
      await page.getByText("Чому бали не порівнюються").waitFor();
      await page.getByText("Заголовки <i>текст</i> × 2").waitFor();
      assert.equal(await page.locator("#h-list i").count(), 0);
      if (status===404) {
        await checkWidth("history");
        await save("history");
      }
      await tap("#h-list button:first-child");
      await page.getByText("Не вдалося відкрити звіт",{exact:true}).waitFor();
      await page.waitForTimeout(180);
      assert.equal(previous + 1, reads);
      assert(await page.locator("#result-view").isHidden());
      assert.equal(await page.locator("#r-client details").count(),0);
    }
  }
  console.log(prefix,"OK");
  await page.close();
}
(async()=>{
  const browser = await chromium.launch({channel:"msedge",headless:true});
  try {
    for (const app of [false,true]) {
      try { await run(browser, app); } catch(e) { console.error(app?"app":"site",e); process.exitCode=1; }
    }
  } finally { await browser.close(); }
})();
