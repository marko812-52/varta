"use strict";
const {test} = require("node:test");
const assert = require("node:assert/strict");
const {stepsFor} = require("../../src/varta/ui/static/personal/lost.js");

test("Чекліст містить лише фіксовані офіційні адреси, без даних користувача", () => {
  const hosts = new Set(["www.google.com","www.icloud.com","support.google.com",
    "support.apple.com","npu.gov.ua","talan.bank.gov.ua","telegram.org"]);
  for (const platform of ["android", "iphone", "all", "constructor", "__proto__", "<img src=x>"]) {
    const steps = stepsFor(platform);
    assert.equal(steps.length, 5);
    assert.match(steps[0].title, /банку/);
    assert.match(steps[2].lines[0], /eSIM/);
    assert.match(steps[3].title, /пошту/);
    assert.match(steps[4].lines[0], /поліції/);
    assert.doesNotMatch(JSON.stringify(steps), /constructor|__proto__|<img/);
    for (const [,link] of steps.flatMap(step => step.links)) {
      const url = new URL(link);
      assert.equal(url.protocol, "https:");
      assert.ok(hosts.has(url.hostname));
      assert.equal(url.username + url.password, "");
    }
  }
});

test("Пошук і відновлення доступу відрізняються за платформою", () => {
  const apple = stepsFor("iphone"), google = stepsFor("android");
  assert.deepEqual(apple[1].addresses, ["https://www.icloud.com/find/"]);
  assert.deepEqual(google[1].addresses, ["https://www.google.com/android/find/"]);
  assert.match(apple[1].lines[0], /Не вилучайте/);
  assert.match(google[1].lines[0], /інтернету/);
  assert.match(apple[3].links[0][1], /^https:\/\/support\.apple\.com\//);
  assert.match(google[3].links[0][1], /^https:\/\/support\.google\.com\//);
  assert.deepEqual(stepsFor("all")[1].addresses, [...google[1].addresses, ...apple[1].addresses]);
});
