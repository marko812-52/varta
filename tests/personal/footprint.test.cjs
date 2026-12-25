const { test } = require("node:test");
const assert = require("node:assert/strict");
const { search } = require("../../src/varta/ui/static/personal/footprint.js");

test("Unicode, кілька рядків, приблизний збіг", () => {
  assert.deepEqual(search("Ластівка", "ЛАСТІВКА 🪶\nЛастівка_2"), {exact:1, similar:1, mask:"Л•••а"});
  assert.equal(search("Їжак   тест","І\u0308жак\nтест").exact,1);
  assert.equal(search("🦔","🦔").mask,"•••");
  assert.equal(search("a@b.test","x.a@b.test A@B.TEST a@b.test.ua").similar,2);
});

test("Формати українських номерів, межі й маскування", () => {
  const report = search("0501234567", "+38 (050) 123 45 67, 0501234567\n+380501234567. 805012345670");
  assert.deepEqual(report,{exact:1,similar:2,mask:"0•••7"});
  assert.equal(search(" ","текст"),null);
  assert.equal(search("тест",""),null);
  assert.equal(search("тест","а".repeat(500001)),null);
});
