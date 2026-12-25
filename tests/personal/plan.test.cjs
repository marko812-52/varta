"use strict";
const {test} = require("node:test");
const assert = require("node:assert/strict");
const {tasks, tasksFor, encode, decode, localDate, calendar} = require("../../src/varta/ui/static/personal/plan-file.js");

const mark = {status:"done", date:"2024-02-29"};
test("Обидві мови мають однакові ID й порядок пунктів та локалізовані події", () => {
  const english = tasksFor("en");
  assert.deepEqual(Object.keys(english), Object.keys(tasks));
  assert.deepEqual(tasksFor("uk"), tasks);
  assert.deepEqual(tasksFor(null), tasks);
  assert.doesNotMatch(JSON.stringify(english), /\p{Script=Cyrillic}/u);
  const now = new Date(2026, 0, 1, 10, 30);
  const uk = calendar("2026-01-02", now, "uk");
  const en = calendar("2026-01-02", now, "en");
  assert.match(uk, /SUMMARY:Перевірити особистий план/);
  assert.match(en, /SUMMARY:Review personal security plan/);
  assert.match(en, /DESCRIPTION:Review personal security plan/);
  assert.doesNotMatch(en, /\p{Script=Cyrillic}|mfa|done|skip|https?:/u);
  assert.ok(en.split("\r\n").every(line => Buffer.byteLength(line) <= 75));
  const fallback = calendar("2026-01-02", now, "en\r\nURL:private");
  assert.match(fallback, /SUMMARY:Перевірити особистий план/);
  assert.doesNotMatch(fallback, /private/);
});
test("Версія 1 переносить усі сім статусів із датами", async () => {
  const items = Object.fromEntries(Object.keys(tasks).map((id, i) =>
    [id, {...mark, status:i % 2 ? "skip" : "done"}]));
  const file = new Blob([encode(items)]);
  assert.ok(file.size < 4096);
  assert.equal(Object.keys(items).length, 7);
  assert.deepEqual(JSON.parse(await file.text()), {version:1, items});
  assert.deepEqual(await decode(file), items);
});

test("Некоректні чи неоднозначні дані не можна застосувати частково", async () => {
  for (const items of [
    {mfa:{...mark, status:"todo"}}, {devices:{...mark, date:"2025-02-29"}},
    {recovery:{...mark, date:"0000-01-01"}}, {access:{...mark, date:"2026-01-01T00:00:00Z"}},
    {backup:{...mark, date:["2024-02-29"]}}, {mfa:{...mark, extra:"data"}}, {constructor:mark},
    {mfa:mark, unknown:mark}, {unique:["skip", "2024-01-01"]}, [], null, "x",
  ]) {
    assert.throws(() => encode(items));
    await assert.rejects(decode(new Blob([JSON.stringify({version:1, items})])));
  }
  for (const input of ["", new Uint8Array([255]), "{", '{"version":2,"items":{}}',
    '{"version":1,"items":{},"extra":0}', '{"version":1,"items":{},"items":{}}',
    '{"version":1,"items":{"__proto__":{"status":"skip","date":"2024-01-01"}}}']) {
    await assert.rejects(decode(new Blob([input])));
  }
  let read = false;
  await assert.rejects(decode({size:4097, arrayBuffer() { read = true; }}));
  assert.equal(read, false);
});

test("Локальний день враховує часовий пояс, а мітка створення ICS лишається UTC", () => {
  const now = new Date(2026, 0, 1, 0, 10);
  assert.equal(localDate(now), "2026-01-01");
  const event = calendar("2026-01-01", now);
  assert.ok(event.includes("DTSTAMP:" + now.toISOString().slice(0,19).replace(/[-:]/g, "") + "Z"));
  assert.match(event, /DTSTART;VALUE=DATE:20260101\r\n/);
  assert.match(event, /BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:PT9H/);
  assert.equal(event.match(/BEGIN:VEVENT/g).length, 1);
  assert.ok(event.endsWith("END:VCALENDAR\r\n"));
  assert.doesNotMatch(event, /RRULE|ORGANIZER|ATTENDEE|https?:|done|skip|mfa/);
  assert.ok(event.split("\r\n").every(line => Buffer.byteLength(line) <= 75));
  for (const value of ["", "2025-12-31", "2026-02-30", "2026-02-28\r\nURL:https://test.invalid"]) {
    assert.throws(() => calendar(value, now));
  }
});
