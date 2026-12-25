"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const {summary} = require("../../src/varta/ui/static/client-summary.js");

function finding(check_id, severity, evidence_level = "detected") {
  const category = check_id.split(".")[0];
  return {check_id, category, severity, evidence_level, fingerprint:"fp-" + check_id};
}

test("Англомовний підсумок містить локалізовані лічильники й рекомендації без тексту звіту", () => {
  const raw = "PRIVATE_123@example.test";
  const report = {
    targets:[raw], stopped_early:true, not_checked:[[raw, raw]],
    checks:[{status:"passed",coverage:"complete"}, {status:"error",coverage:"interrupted"}],
    findings:[
      {...finding("code.secrets","critical"), title:raw, location:raw},
      finding("mail.spf","high","confirmed"), finding("web.cookies","medium"),
      finding(raw,raw), finding("web.headers","info"),
    ],
  };
  const before = structuredClone(report);
  const text = summary(report, "en");
  assert.match(text, /Varta · Client summary/);
  assert.match(text, /Completed — 1\..*Incomplete — 1\./);
  assert.match(text, /Findings excluding informational notes — 4\. Informational notes — 1/);
  assert.match(text, /Awaiting confirmation — 3/);
  assert.match(text, /1\. Possible key exposure · Owner\n2\. Email authentication · Administrator or hosting provider\n3\. Sessions and private data · Developer/);
  assert.match(text, /Other observations · findings — 1 · highest risk — unknown/);
  assert.doesNotMatch(text, /\p{Script=Cyrillic}|PRIVATE_123|example\.test|fp-/u);
  assert.match(summary({findings:[]}, "en"), /Audit coverage is unknown/);
  assert.equal(summary(report), summary(report, "uk"));
  assert.match(summary(report), /Підсумок для замовника/);
  assert.deepEqual(report, before);
});

test("Ролі, пріоритети, рівні доказу та групування без інформаційних записів", () => {
  const findings = [
    finding("code.deps","low"), finding("code.vulns","high","confirmed"),
    finding("mail.spf","high","confirmed"), finding("mail.dmarc","high","confirmed"),
    finding("code.secrets","critical"), finding("web.cookies","medium","proven"),
    finding("web.exposure","info"),
  ];
  const report = {findings, checks:[{status:"failed", coverage:"complete"}],
    overall:{incomplete:false}, priorities:["fp-code.secrets","fp-mail.dmarc","fp-code.vulns"]};
  const original = structuredClone(report);
  const text = summary(report);
  assert.deepEqual(report, original);
  assert.match(text, /приміток — 6. Інформаційних приміток — 1/);
  assert.match(text, /Потребують підтвердження — 2/);
  assert.match(text, /1\. Можливе розкриття ключів · Власник\n2\. Автентифікація пошти · Адміністратор або хостинг\n3\. Залежності · Розробник/);
  assert.match(text, /Залежності · знахідок — 2 · найвищий ризик — високий/);
  assert.match(text, /Залежності · знахідок — 2 · найвищий ризик — високий\.\n  Потребують підтвердження — 1/);
  assert.match(text, /Автентифікація пошти · знахідок — 2/);
  assert.match(text, /Сеанси й приватні дані · знахідок — 1/);
  assert.doesNotMatch(text, /Публічний доступ|fp-|code\.|web\.|mail\./);
});

test("Тисячі однакових умов згортаються в один пункт, невідомі перевірки дістаються власнику", () => {
  const text = summary({findings:[
    ...Array(4000).fill(finding("web.cookies","high","confirmed")),
    finding("web.future","critical"), finding("mail.spoofing","low"), finding("tls.certificate","low"),
  ], priorities:["fp-web.cookies"]});
  assert.match(text, /1\. Інші спостереження · Власник/);
  assert.match(text, /2\. Сеанси й приватні дані · Розробник/);
  assert.match(text, /Сеанси й приватні дані · знахідок — 4000/);
  assert.doesNotMatch(text, /\n4\. /);
  assert.match(text, /Захищене з’єднання · знахідок — 1/);
  assert.ok(text.length < 3000);
});

test("Пропуски, неповні дані та старі звіти не стають позитивним висновком", () => {
  const checks = [
    {status:"failed", coverage:"complete"}, {status:"passed", coverage:"complete"},
    {status:"error", coverage:"unavailable"}, {status:"skipped", coverage:"interrupted"},
    {status:"skipped", coverage:"not_applicable"}, {status:"skipped", coverage:"not_requested"},
    {status:"passed", coverage:null},
  ];
  const report = {checks, findings:[], overall:{incomplete:false}};
  const text = summary({...report, stopped_early:true, not_checked:[["name","reason"]]});
  assert.match(text, /Перевірка неповна/);
  assert.match(text, /Завершено — 2. Не замовлено або не застосовується — 2. Не завершено — 2. Немає даних про охоплення — 1/);
  assert.match(text, /зупинено достроково/);
  assert.match(text, /пояснення обмежень/);
  assert.match(text, /не гарантує відсутності проблем/);
  assert.doesNotMatch(text, /З чого почати/);
  assert.match(summary({...report, checks:[checks[6]]}), /Повноту перевірки не встановлено/);
  assert.match(summary({...report, checks:[checks[0]], by_category:{web:{incomplete:true}}}), /Перевірка неповна/);
  assert.match(summary({...report, checks:checks.slice(4,6)}), /Повноту перевірки не встановлено/);
  assert.match(summary({findings:[]}), /Повноту перевірки не встановлено/);
});

test("Сирі дані, сторонні ідентифікатори й ключі прототипу не експортуються", () => {
  const raw = "МАРКЕР_123 https://alice@example.test/one?key=aaaa <b>вміст</b>";
  const item = {...finding("web.headers","medium"), title:raw, code:raw, evidence:[{data:raw}],
    simple:raw, remediation:{generic:raw}, classification:raw, summary:raw, fingerprint:raw, location:raw};
  const report = {findings:[item], targets:[raw], report_dir:raw, priorities:[raw],
    scan_id:raw, started_at:raw, started:raw, overall:{score:987654, grade:raw, caps:[raw]},
    checks:[{status:"failed", coverage:"complete", name:raw, id:raw}], summary:raw};
  const text = summary(report);
  assert.equal(text, summary({findings:[finding("web.headers","medium")],
    checks:[{status:"failed",coverage:"complete"}]}));
  for (const check_id of [raw, "__proto__", "constructor", "toString", [], {}]) {
    const unknown = summary({findings:[{...item, check_id, category:raw, severity:raw, evidence_level:raw}]});
    assert.match(unknown, /Інші спостереження/);
    assert.match(unknown, /Без відомого рівня ризику — 1/);
    assert.doesNotMatch(unknown, /МАРКЕР|example\.test|aaaa|<b>|987654|__proto__|constructor|toString/);
  }
  assert.doesNotMatch(summary({findings:[{...item, category:"code"}]}), /Відповіді вебсервера/);
});
