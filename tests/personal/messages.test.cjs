// node --test tests/personal/messages.test.cjs
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { analyze, DEMO, DEMO_EN } = require("../../src/varta/ui/static/personal/messages.js");

const ids = item => item.flags.map(f => f.id);
const first = value => analyze(value).links[0];

test("Доставка, оплата й код — цитати та окремі дії", () => {
  const report = analyze(DEMO);
  assert.deepEqual(ids(report), ["urgent", "code", "delivery"]);
  assert.equal(report.flags[0].title, "«Негайно сплатіть»");
  assert.equal(report.links[0].host, "parcel.example");
  assert.deepEqual(ids(report.links[0]), ["http", "brand"]);
  assert.equal(report.links[0].clean.preview, "http://parcel.example/pay?order=42");
  assert.equal(report.count, 5);
  assert.equal(report.partial, false);
  assert.ok(report.flags.every(f => f.advice.length > 20));
});

test("Мова інтерфейсу змінює пояснення, правила однакові для англійського й українського тексту", () => {
  for (const sample of [DEMO, DEMO_EN]) {
    const reports = ["uk","en"].map(lang => analyze(sample,lang));
    for (const report of reports) {
      assert.deepEqual(ids(report), ["urgent","code","delivery"]);
      assert.deepEqual(ids(report.links[0]), ["http","brand"]);
      assert.equal(report.count,5);
      assert.equal(report.links[0].host,"parcel.example");
      assert.equal(report.links[0].clean.preview, "http://parcel.example/pay?order=42");
    }
    assert.match(reports[0].flags[0].advice, /Поспіх/);
    assert.match(reports[1].flags[0].advice, /Pressure to pay/);
  }
  const report = analyze("Claim your prize. Share your screen and send me the SMS code 452172.", "en");
  assert.deepEqual(ids(report), ["code", "remote", "prize"]);
  assert.doesNotMatch(JSON.stringify(report), /452172|\p{Script=Cyrillic}/u);
  assert.equal(analyze("https://example.test/claim?offer=pay+now", "en").count,0);
  assert.equal(analyze("Please review the shipping policy.", "en").count,0);
});

test("Попередження та хибні адреси мають локалізовані пояснення", () => {
  assert.match(analyze("", "en").error,/Paste a message/);
  assert.match(analyze("x".repeat(12001),"en").error,/12,000/);
  const report = analyze("shop.test:8888 https://user:PRIVATE@192.0.2.1 https://aa.bb.cc.dd.example https://bit.ly/x?next=1 https://maгaзин.example ftp://host.example https://site.test:70001", "en");
  assert.deepEqual(report.links.map(item => item.flags ? ids(item) : []), [
    ["port"],["user","ip"],["depth"],["short","redirect"],["mixed"],[],[],
  ]);
  assert.match(report.links[5].error,/protocol/);
  assert.match(report.links[6].error,/hostname and port/);
  assert.doesNotMatch(JSON.stringify(report), /PRIVATE|\p{Script=Cyrillic}/u);
});

test("Підозрілі фрази не витягаються зі шляхів посилань, коди не відображаються", () => {
  const report = analyze("🎁 Ви виграли!\nВстановіть AnyDesk і надішліть код з SMS 123456.");
  assert.deepEqual(ids(report), ["code", "remote", "prize"]);
  assert.equal(JSON.stringify(report).includes("123456"), false);
  assert.equal(analyze("https://safe.test/anydesk?brand=ukrposhta").count, 0);
  assert.deepEqual(ids(analyze("Передоплата за доставку")), ["delivery"]);
  const payment = analyze("Оплатіть 42,50 грн за доставку");
  assert.deepEqual(ids(payment), ["delivery"]);
  assert.doesNotMatch(payment.flags[0].title, /42/);
});

test("Порожній ввід, обмеження, неповна перевірка та помилки", () => {
  assert.ok(analyze(" \t ").error);
  assert.ok(analyze("а".repeat(12001)).error);
  assert.equal(analyze("https://x.test/" + "a".repeat(4096)).partial, true);
  const report = analyze("https://shop.test ".repeat(10));
  assert.equal(report.links.length, 8);
  assert.equal(report.limited, true);
  assert.equal(report.partial, true);
  assert.match(first("ftp://files.test/a").error, /протокол/);
  assert.match(first("javascript:alert(1)").error, /протокол/);
  assert.match(first("javascript:https://site.test").error, /протокол/);
  assert.ok(first("https://test.example:70000").error);
  assert.equal(analyze("Привіт! 🎈").count, 0);
});

test("Синтаксис адреси визначає стандартний URL-парсер", () => {
  const report = analyze("Отримати (shop.test:8443/a), <https://first.test:pass@other.test@last.test>.\n[2001:db8::1]");
  const [bare, auth, ipv6] = report.links;
  assert.equal(bare.assumed, true);
  assert.equal(bare.host, "shop.test");
  assert.deepEqual(ids(bare), ["port"]);
  assert.equal(auth.host, "last.test");
  assert.deepEqual(ids(auth), ["user"]);
  assert.equal(auth.clean.blocked, true);
  assert.doesNotMatch(JSON.stringify(report), /pass|other\.test|first\.test/);
  assert.equal(ipv6.host, "[2001:db8::1]");
  assert.deepEqual(ids(ipv6), ["ip"]);
  assert.deepEqual(ids(first("https://192.0.2.1:443/")), ["ip"]);
  assert.equal(first("https://alias.test\\@end.test").host, "alias.test");
  assert.equal(first("//example.test").assumed, true);
  assert.equal(first("https://sub.novaposhta.ua/").assumed, false);
  assert.deepEqual(ids(first("Нова пошта https://sub.novaposhta.ua/")), []);
  assert.deepEqual(ids(first("Нова пошта https://novaposhta.ua.example/")), ["brand"]);
});

test("Посилання біля емодзі та розділових знаків, окремо від email", () => {
  const report = analyze("Посилання:https://one.test 📦https://two.test. anna.demo@site.test");
  assert.deepEqual(report.links.map(link => link.host), ["one.test", "two.test"]);
});

test("Хост, міжнародні назви та суміш абеток в одній мітці", () => {
  const local = first("https://магазин.укр");
  assert.equal(local.idn, true);
  assert.deepEqual(ids(local), []);
  assert.deepEqual(ids(first("xn--80aairftm.xn--j1amh")), []);
  assert.deepEqual(ids(first("https://доставка.test")), []);
  const mixed = "https://maгaзин.example";
  assert.deepEqual(ids(first(mixed)), ["mixed"]);
  assert.deepEqual(ids(first(new URL(mixed).href)), ["mixed"]);
  assert.deepEqual(ids(first("https://aa.bb.cc.dd.example")), ["depth"]);
  assert.deepEqual(ids(first("https://bit.ly/x?redirect_uri=aHR0cHM%3D")), ["short", "redirect"]);
  assert.deepEqual(ids(first("https://host.example/?next=/profile")), []);
});

test("Очищення прибирає тільки рекламні пари й зберігає байти інших компонентів", () => {
  const sample = "https://Shop.example:443/Текст/%20?x=1&u%74m_medium=sms&x=a+b%20%7e&&GCLID=1&fbclid=2&key2=3#test?utm_source=abc!";
  assert.equal(first(sample).clean.preview, "https://Shop.example:443/Текст/%20?x=1&x=a+b%20%7e&&key2=3#test?utm_source=abc!");
  assert.equal(first("site.test?utm_source=x#лист").clean.preview, "https://site.test#лист");
  assert.equal(first("site.test?utm_source=x&flag&flag=").clean.preview, "https://site.test?flag&flag=");
  assert.deepEqual(first("site.test#?utm_source=y").clean, {});
  assert.deepEqual(first("site.test?utm=5&gclid1=6").clean, {});
  assert.deepEqual(first("site.test??utm_medium=5").clean, {});
});

test("Службові адреси залишаються без змін, значення токенів приховані", () => {
  for (const suffix of [
    "?sig=secret", "?%63ode=secret", "?X-Amz-Signature=secret", "?access_token=secret",
    "reset/secret?a=b", "verify?auth=secret", "?a=1#access_token=secret",
    "?apiKey=secret", "?url=https%3A%2F%2Fshop.test%2F%3Ftoken%3Dsecret",
  ]) {
    const link = first("https://shop.example/" + suffix + "&utm_campaign=1");
    assert.deepEqual(link.clean, { blocked: true });
    assert.doesNotMatch(JSON.stringify(link), /secret/);
  }
});
