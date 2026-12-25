/* Порівнюємо вміст із одним явним еталоном. Вибраний файл не запускаємо. */
(() => {
  "use strict";
  const limit = 128 * 1024 * 1024;
  function parseReference(value) {
    if (typeof value !== "string" || value.length > 2048) return null;
    const line = value.replace(/^\uFEFF/, "").trim();
    // Один рядок із хешем або поширений формат sha256sum (дві прогалини чи « *»).
    const match = /^([0-9A-Fa-f]{64})(?: [ *]([^\p{Cc}\p{Bidi_Control}\p{Zl}\p{Zp}\u200b\ufeff]+))?$/u.exec(line);
    if (!match) return null;
    return {hash:match[1].toLowerCase(), name:match[2] || ""};
  }
  async function digest(file) {
    if (file.size > limit) throw new Error("size");
    const bytes = await file.arrayBuffer();
    if (bytes.byteLength !== file.size) throw new Error("read");
    const value = await crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(value), x => x.toString(16).padStart(2,"0")).join("");
  }
  function mount(root, {el, button, copy, lang}) {
    const t = (uk, en) => lang === "en" ? en : uk;
    const file = el("input", {type:"file"});
    const text = el("textarea", {rows:3, dir:"ltr", placeholder:t("64 шістнадцяткові символи або рядок sha256sum",
      "64 hexadecimal characters or a sha256sum line")});
    const reference = el("input", {type:"file", accept:".sha256,.txt"});
    const status = el("p", {role:"status",className:"status"});
    const output = el("div", {className:"stack"});
    let revision = 0;
    let loading = false;
    let processing = false;
    const invalidate = () => {
      revision++;
      output.replaceChildren();
      status.textContent = "";
      run.disabled = loading || processing;
    };
    function clear() {
      loading = false;
      reference.value = text.value = file.value = "";
      invalidate();
    }
    function invalidReference() {
      status.textContent = t("Потрібна одна сума SHA-256 із 64 символів 0–9 або A–F. Списки файлів не підтримуються.",
        "Enter one SHA-256 checksum of 64 characters using 0–9 or A–F. File lists are not supported.");
    }
    const run = button(t("Звірити файл", "Verify file"), async () => {
      if (loading || processing || run.disabled) return;
      invalidate();
      const current = revision;
      const selected = file.files[0];
      if (!selected) { status.textContent = t("Спочатку виберіть завантажений файл.", "Select the downloaded file first."); file.focus(); return; }
      if (selected.size > limit) { status.textContent = t("Файл завеликий. Ліміт становить 128 МіБ.", "File too large. The limit is 128 MiB."); return; }
      const expected = parseReference(text.value);
      if (!expected) { invalidReference(); text.focus(); return; }
      processing = run.disabled = true;
      status.textContent = t("Обчислюємо SHA-256 на цьому пристрої…", "Calculating SHA-256 on this device…");
      try {
        const actual = await digest(selected);
        if (current !== revision) return;
        const same = actual === expected.hash;
        const mismatch = expected.name && expected.name !== selected.name;
        status.textContent = same ? t("Суми SHA-256 збігаються.", "The SHA-256 checksums match.") :
          t("Суми SHA-256 різні. Не запускайте цей файл.", "The SHA-256 checksums differ. Do not run this file.");
        const copied = el("p", {role:"status"});
        output.append(el("div", {className:"panel stack"},
          mismatch && el("strong", {className:"warn"}, t("Назва файла в еталоні інша. Перевірте, для якого файла та версії надана сума.",
            "The reference names a different file. Check which file and version the checksum belongs to.")),
          el("p", {}, same ?
            t("Файл відповідає наданій сумі. Це не підтверджує особу видавця або безпечність вмісту.",
              "The file matches the supplied checksum. This does not verify the publisher or the safety of the contents.") :
            t("Звірте версію та джерело обох файлів. За потреби завантажте їх знову з офіційної сторінки.",
              "Check the version and source of both files. If needed, download them again from the official website.")),
          el("label", {}, t("Обчислена сума SHA-256", "Calculated SHA-256 checksum"), el("textarea", {value:actual, rows:3, readOnly:true, dir:"ltr"})),
          el("div", {className:"actions"}, button(t("Скопіювати суму", "Copy checksum"), () => copy(actual, copied))),
          copied, el("p", {className:"note"}, "Web Crypto · " + new Date().toLocaleString(t("uk-UA", "en-GB")))));
      } catch {
        if (current === revision) status.textContent = t("Не вдалося прочитати файл або обчислити суму. Спробуйте вибрати файл знову.",
          "Could not read the file or calculate the checksum. Select the file again.");
      } finally {
        processing = false;
        run.disabled = loading;
      }
    }, "primary");
    file.onchange = () => { if (loading) reference.value = ""; loading = false; invalidate(); };
    text.oninput = () => {
      loading = false;
      reference.value = "";
      invalidate();
    };
    reference.onchange = async () => {
      const chosen = reference.files[0];
      text.value = "";
      loading = Boolean(chosen);
      invalidate();
      if (!chosen) return;
      const current = revision;
      try {
        if (!chosen.size || chosen.size > 2048) return invalidReference();
        const raw = new TextDecoder("utf-8",{fatal:true}).decode(await chosen.arrayBuffer());
        if (current !== revision) return;
        if (!parseReference(raw)) return invalidReference();
        text.value = raw.trim();
        status.textContent = t("Еталон прочитано. Перевірте його джерело.", "Reference loaded. Verify its source.");
      } catch {
        if (current === revision) invalidReference();
      } finally {
        if (current === revision) {
          loading = false;
          run.disabled = processing;
          reference.value = "";
        }
      }
    };
    root.append(el("p", {}, t("Візьміть контрольну суму в розробника з перевіреного джерела. Не покладайтеся на суму з того самого підозрілого повідомлення.",
      "Obtain the developer’s checksum from a trusted source. Avoid using a checksum from the same suspicious message.")),
      el("p", {className:"note"}, t("Лише локальне читання. Varta не запускає й не завантажує файл на сервер.",
        "Varta reads the file locally. It does not run the file or upload it to a server.")));
    if (globalThis.crypto?.subtle) {
      root.append(el("label", {}, t("1. Виберіть файл до 128 МіБ", "1. Select a file up to 128 MiB"), file),
        el("label", {}, t("2. Вставте очікувану суму SHA-256", "2. Paste the expected SHA-256 checksum"), text),
        el("label", {}, t("Або виберіть файл .sha256 до 2 КіБ", "Or select a .sha256 file up to 2 KiB"), reference),
        el("div", {className:"actions"}, run, button(t("Очистити", "Clear"), clear)), status, output);
    } else {
      root.append(el("strong", {className:"warn"}, t("Web Crypto недоступний. Відкрийте захищену сторінку або програму на цьому ПК.",
        "Web Crypto is unavailable. Open a secure page or use the local desktop app.")));
    }
    root.append(el("details", {}, el("summary", {}, t("Як перевірити великий файл у Windows", "How to verify a large file on Windows")),
      el("p", {}, t("У PowerShell виконайте команду нижче. Коли з’явиться запит File, введіть повний шлях до файла без зовнішніх лапок.",
        "Run this command in PowerShell. At the File prompt, enter the full path without surrounding quotes.")),
      el("pre", {}, "Get-FileHash -LiteralPath (Read-Host 'File') -Algorithm SHA256"),
      el("p", {}, t("Порівняйте всі 64 символи зі значенням для цієї версії. Регістр літер не має значення.",
        "Compare all 64 characters with the expected value for this version. Uppercase and lowercase letters are equivalent."))));
    return clear;
  }
  if (typeof window === "undefined") module.exports = {parseReference, digest, mount};
  else window.VartaTools.checksum = mount;
})();
