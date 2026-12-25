"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const {parseReference, digest, mount} = require("../../src/varta/ui/static/personal/checksum.js");
const example = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

test("Один еталон із PowerShell, sha256sum або shasum", () => {
  assert.deepEqual(parseReference(" \ufeff" + example.toUpperCase() + "\r\n"), {hash:example,name:""});
  for (const separator of ["  ", " *"]) {
    const name = "Мій застосунок.exe";
    assert.deepEqual(parseReference(example + separator + name + "\n"), {hash:example,name});
  }
  for (const invalid of ["",null,example.slice(1),"g"+example.slice(1),example+"f",
    example+"\n"+example,example+"  x\nextra",example+"  \u202efile",example+"  "+"a".repeat(2048)]) {
    assert.equal(parseReference(invalid),null);
  }
  for (const invisible of ["\u200e","\u200f","\u2028","\u2029","\u200b","\u061c","\ufeff"]) {
    assert.equal(parseReference(example+"  doc"+invisible+".txt"),null);
  }
  assert.equal(parseReference(example+"  🎧 музика.flac").name,"🎧 музика.flac");
});

function screen(lang) {
  const elements = [];
  const el = (tag, props, ...children) => {
    const node = {tag, children, ...props, focus() {}, files:[], value:props.value || "",
      append(...nodes) { this.children.push(...nodes); },
      replaceChildren(...nodes) { this.children = nodes; }};
    elements.push(node);
    return node;
  };
  const button = (title, onclick, className) => el("button", {onclick, className}, title);
  const root = el("div", {});
  const clear = mount(root, {el,button,lang});
  const [file,reference] = elements.filter(n=>n.tag==="input");
  return {
    file, reference, clear,
    sum:elements.find(n=>n.tag==="textarea"),
    run:elements.find(n=>n.className==="primary"),
    status:elements.find(n=>n.className==="status"),
    output:elements.find(n=>n.className==="stack"),
  };
}

test("Підказки і перевірка файла англійською, очищення результату при зміні файла", async () => {
  const {file, reference, run, status, sum, output, clear} = screen("en");
  assert.equal(run.children[0],"Verify file");
  await run.onclick();
  assert.match(status.textContent,/Select the downloaded file/);
  file.files = [new File(["abc"],"test.txt")];
  file.onchange();
  await run.onclick();
  assert.match(status.textContent,/Enter one SHA-256/);
  reference.files = [new File([example+"  different.txt\n"],"demo.sha256")];
  await reference.onchange();
  assert.match(status.textContent,/Reference loaded/);
  await run.onclick();
  assert.match(status.textContent,/checksums match/);
  assert.match(JSON.stringify(output),/a different file/);
  file.files = [new File(["abc!"],"test.txt")];
  file.onchange();
  assert.deepEqual(output.children,[]);
  await run.onclick();
  assert.match(status.textContent,/checksums differ/);
  clear();
  assert.equal(sum.value,"");
  assert.equal(status.textContent,"");
  assert.deepEqual(output.children,[]);
});

test("Українська за замовчуванням, пізні відповіді не замінюють нові дані", async () => {
  const {file, reference, run, status, sum, output} = screen();
  assert.equal(run.children[0],"Звірити файл");
  let finish;
  let reads = 0;
  const delayed = {size:3, arrayBuffer:() => new Promise(resolve => { reads++; finish=resolve; })};
  file.files=[delayed];
  sum.value=example;
  const pending=run.onclick();
  assert.ok(run.disabled);
  sum.value="a".repeat(64);
  sum.oninput();
  await run.onclick();
  assert.equal(reads,1);
  finish(await new Blob(["abc"]).arrayBuffer());
  await pending;
  assert.equal(status.textContent,"");
  assert.deepEqual(output.children,[]);
  assert.ok(!run.disabled);
  reference.files=[delayed];
  const pendingReference=reference.onchange();
  sum.value=example;
  sum.oninput();
  finish(await new Blob(["bad"]).arrayBuffer());
  await pendingReference;
  assert.equal(sum.value,example);
  assert.equal(status.textContent,"");
  assert.ok(!run.disabled);
});

test("Стандартний Web Crypto, нуль байтів і відмова до читання великого файла", async () => {
  assert.equal(await digest(new Blob(["abc"])),example);
  assert.equal(await digest(new Blob()),"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  await assert.rejects(digest({size:128*1024*1024+1,arrayBuffer:()=>assert.fail()}),/size/);
  await assert.rejects(digest({size:4,arrayBuffer:async()=>new ArrayBuffer(3)}),/read/);
});
