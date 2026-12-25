/* Інструменти для публікації та паролів. Вхідні дані залишаються в поточному вікні. */
(() => {
  "use strict";

  const tools = window.VartaTools ||= {};
  const language = lang => (uk, en) => lang === "en" ? en : uk;

  function options(el, titles, reset) {
    const boxes = titles.map(() => el("input", { type: "checkbox", checked: true, onchange: reset }));
    const row = el("div", { className: "actions" },
      ...titles.map((title, i) => el("label", {}, boxes[i], title)));
    return { boxes, row };
  }

  // Повільна відповідь буфера не повинна змінити стан уже нового результату.
  function copyAction(ui, label, field, status) {
    let revision = 0;
    const button = ui.button(label, async () => {
      const current = ++revision;
      const message = ui.el("span", {});
      await ui.copy(field.value, message);
      if (current === revision) status.textContent = message.textContent;
    });
    function refresh() {
      revision++;
      button.disabled = !field.value;
      status.textContent = "";
    }
    refresh();
    return { button, refresh };
  }

  const charSets = [
    "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789", "!@#$%^&*()-_=+?.,",
  ];

  function password(length, sets) {
    const alphabet = sets.join("");
    // Відхиляємо хвіст діапазону, щоб кожен індекс мав однакову ймовірність.
    const ceiling = 256 - 256 % alphabet.length;
    const bytes = new Uint8Array(128);
    try {
      for (let attempt = 0; attempt < 128; attempt++) {
        window.crypto.getRandomValues(bytes);
        let value = "";
        for (const byte of bytes) {
          if (byte < ceiling) value += alphabet[byte % alphabet.length];
          if (value.length === length) break;
        }
        // Повторна вибірка цілого пароля зберігає рівномірність серед допустимих рядків.
        if (value.length === length && sets.every(set => [...value].some(c => set.includes(c)))) {
          return value;
        }
      }
      throw new Error("Не вдалося вибрати символи");
    } finally {
      bytes.fill(0);
    }
  }

  tools.password = (root, ui) => {
    const { el, button } = ui;
    const t = language(ui.lang);
    const length = el("input", { type: "number", min: 16, max: 64, value: "24", oninput: reset });
    const { boxes, row } = options(el, [t("Малі a–z", "Lowercase a–z"), t("Великі A–Z", "Uppercase A–Z"), t("Цифри", "Digits"), t("Спецсимволи", "Symbols")], reset);
    const field = el("input", {
      type: "password", readOnly: true, autocomplete: "off", spellcheck: false,
    });
    const status = el("p", { className: "status", role: "status" });
    const copy = copyAction(ui, t("Копіювати пароль", "Copy password"), field, status);
    const show = button(t("Показати", "Show"), () => {
      field.type = field.type === "password" ? "text" : "password";
      show.textContent = field.type === "password" ? t("Показати", "Show") : t("Приховати", "Hide");
    });
    function reset() {
      field.value = "";
      field.type = "password";
      show.textContent = t("Показати", "Show");
      show.disabled = true;
      copy.refresh();
    }
    function generate() {
      reset();
      const sets = charSets.filter((_, i) => boxes[i].checked);
      const n = length.valueAsNumber;
      if (!Number.isInteger(n) || n < 16 || n > 64) {
        status.textContent = t("Введіть ціле число від 16 до 64.", "Enter a whole number between 16 and 64.");
      } else if (!sets.length) {
        status.textContent = t("Виберіть хоча б один набір символів.", "Select at least one character set.");
      } else {
        try {
          field.value = password(n, sets);
          show.disabled = false;
          copy.refresh();
          status.textContent = t("Пароль створено. Збережіть його в менеджері паролів.", "Password generated. Save it in your password manager.");
        } catch {
          status.textContent = t("Надійний генератор Web Crypto недоступний. Спробуйте інший браузер.",
            "The secure Web Crypto generator is unavailable. Try another browser.");
        }
      }
    }
    reset();
    root.append(el("div", { className: "stack" },
      el("label", {}, t("Довжина від 16 до 64 символів", "Length in characters (16–64)"), length), row,
      el("div", { className: "actions" }, button(t("Створити пароль", "Generate password"), generate, "primary")),
      el("label", {}, t("Новий пароль", "New password"), field),
      el("div", { className: "actions" }, show, copy.button, button(t("Очистити", "Clear"), reset)),
      status,
      el("p", { className: "note" },
        t("Кожен вибраний набір буде в паролі. Varta не зберігає пароль. Після копіювання він може лишитися в історії буфера обміну.",
          "The password uses every selected set. Varta does not save it. Copying can leave the password in your clipboard history."))));
    return reset;
  };

  // Порядок істотний. Спочатку ізолюємо URL й дати, а потім цілі адреси пошти та IBAN.
  // Вимкнена категорія теж споживає весь збіг, щоб не маскувати його частково.
  const rules = [
    /(?:[a-z][\w+.-]{0,15}:\/\/|www\.|(?:[\p{L}\p{N}-]{1,63}\.){1,8}[\p{L}]{2,24}[/?#])[^\s<>"']+/,
    /(?<!\d)(?:\d{4}[-./]\d{2}[-./]\d{2}|\d{2}[-./]\d{2}[-./]\d{4})(?!\d)/,
    /(?<![\p{L}\p{N}._%+-])[\p{L}\p{N}._%+-]{1,128}@(?!-)(?:[\p{L}\p{N}-]{1,63}\.){1,10}[\p{L}]{2,63}(?![\p{L}\p{N}-])/,
    /(?<![\p{L}\p{N}])UA(?:[ \u00a0]?\d){27}(?![\p{L}\p{N}])/,
    /(?<![\p{L}\p{N}+])(?:00[1-9](?:[ \u00a0().-]{0,3}\d){7,14}|(?:\+?38[ \u00a0-]?)?(?:\(0\d{2}\)|0[ \u00a0-]?(?:\(\d{2}\)|\d{2}))(?:[ \u00a0.-]?\d){7}|\+\d(?:[ \u00a0().-]{0,3}\d){7,14})(?![\p{L}\p{N}])/,
    /(?<![\p{L}\p{N}+])\d(?:[ \u00a0-]?\d){12,18}(?![\p{L}\p{N}])/,
  ];
  const detector = new RegExp(rules.map(rule => "(" + rule.source + ")").join("|"), "giu");
  function redactions(lang) {
    return lang === "en" ? {
      labels: ["Email", "Ukrainian IBAN", "Phone numbers", "Card numbers", "Links"],
      masks: ["[email]", "[IBAN]", "[phone]", "[card]", "[link]"],
    } : {
      labels: ["Пошта", "IBAN України", "Телефони", "Картки", "Посилання"],
      masks: ["[пошта]", "[IBAN]", "[телефон]", "[картка]", "[посилання]"],
    };
  }

  function maskText(source, enabled, hideLinks, lang) {
    const { labels, masks } = redactions(lang);
    let count = 0;
    const categories = new Set();
    const value = source.replace(detector, (match, url, date, mail, iban, phone, card, offset) => {
      if (url && hideLinks) {
        count++;
        categories.add(labels[4]);
        return masks[4];
      }
      if (url || date) return match;
      const category = [mail, iban, phone, card].findIndex(Boolean);
      if (!enabled[category]) return match;
      const prefix = source.slice(Math.max(0, offset - 40), offset);
      if ((phone || card) && /(?:замовлення|замовл\.?|order|рахунок|№|#)[\s№#:.–-]*$/iu.test(prefix)) {
        return match;
      }
      count++;
      categories.add(labels[category]);
      return masks[category];
    });
    return { value, count, categories: [...categories] };
  }

  tools.maskPost = (source, lang) => maskText(source, [true, true, true, true], true, lang);

  tools.text = (root, ui) => {
    const { el, button } = ui;
    const t = language(ui.lang);
    const limit = 30000;
    const source = el("textarea", { rows: 7, spellcheck: false, autocomplete: "off", oninput: reset });
    const output = el("textarea", { rows: 7, spellcheck: false, autocomplete: "off" });
    const status = el("p", { className: "status", role: "status" });
    const copy = copyAction(ui, t("Копіювати результат", "Copy result"), output, status);
    output.oninput = copy.refresh;
    const { boxes, row } = options(el, redactions(ui.lang).labels.slice(0, 4), reset);
    function reset() {
      output.value = "";
      output.disabled = true;
      copy.refresh();
    }
    function clear() {
      source.value = "";
      reset();
    }
    function preview() {
      reset();
      if (source.value.length > limit) {
        status.textContent = t("Текст задовгий. Обробіть його частинами до 30 000 символів.",
          "Text too long. Split it into sections of up to 30,000 characters each.");
      } else if (!source.value.trim() || !boxes.some(box => box.checked)) {
        status.textContent = t("Додайте текст і виберіть хоча б одну категорію.", "Add text and select at least one category.");
      } else {
        const result = maskText(source.value, boxes.map(box => box.checked), false, ui.lang);
        output.disabled = false;
        output.value = result.value;
        copy.refresh();
        status.textContent = (result.count ? t("Замінено фрагментів — ", "Replacements · ") + result.count : t("Збігів не знайдено", "No matches found")) +
          t(". Перегляньте й за потреби відредагуйте копію.", ". Review the copy and edit if needed.");
      }
    }
    function example() {
      source.value = t("📦 Замовлення №1234567890123 від 21.04.2026\nЛисти — hello@shop.example\nТелефон +38 (050) 000-00-00\nКартка 4000 0000 0000 0000",
        "📦 Order #1234567890123 dated 21.04.2026\nEmail hello@shop.example\nPhone +38 (050) 000-00-00\nCard 4000 0000 0000 0000");
      preview();
    }
    clear();
    root.append(el("div", { className: "stack" }, row,
      el("div", { className: "columns" },
        el("label", {}, t("Вихідний текст", "Original text"), source), el("label", {}, t("Редагована копія", "Editable copy"), output)),
      el("div", { className: "actions" }, button(t("Приховати дані", "Redact text"), preview, "primary"),
        button(t("Спробувати приклад", "Try an example"), example), copy.button, button(t("Очистити", "Clear"), clear)), status,
      el("p", { className: "note" },
        t("До 30 000 символів. Пошук за форматом може пропустити дані або зачепити зайве. Окремо перевірте адреси, посилання та номери замовлень.",
          "Up to 30,000 characters. Pattern matching can miss details or redact too much. Check addresses, links and order numbers separately."))));
    return clear;
  };

  const maxBytes = 16 * 1024 * 1024;
  const maxPixels = 25_000_000;
  class PhotoError extends Error {
    constructor(code = "invalid") { super(code); }
  }

  function checkSize(width, height) {
    if (!width || !height) throw new PhotoError();
    if (width > 8192 || height > 8192 || width * height > maxPixels) {
      throw new PhotoError("dimensions");
    }
  }

  // TIFF IFD0. Досить перевірити вказівник GPSInfo, самі координати не читаємо.
  function gpsTag(buffer, start, end) {
    const tiff = new DataView(buffer, start, end - start);
    if (tiff.byteLength < 8) return false;
    const little = tiff.getUint16(0) === 0x4949;
    if ((!little && tiff.getUint16(0) !== 0x4d4d) || tiff.getUint16(2, little) !== 42) return false;
    const directory = tiff.getUint32(4, little);
    if (directory + 2 > tiff.byteLength) return false;
    const count = tiff.getUint16(directory, little);
    if (directory + 2 + 12 * count > tiff.byteLength) return false;
    for (let i = 0; i < count; i++) {
      if (tiff.getUint16(directory + 2 + 12 * i, little) === 0x8825) return true;
    }
    return false;
  }

  // Перевіряємо розмір за заголовком до виділення пам'яті для декодованих пікселів.
  function inspect(buffer) {
    const data = new DataView(buffer);
    const u8 = i => data.getUint8(i);
    const le24 = i => data.getUint16(i, true) + 65536 * u8(i + 2);
    const tag = (i, n = 4) => String.fromCharCode(...new Uint8Array(buffer, i, n));
    const info = { exif: false, gps: false };
    let budget = 65536;
    function dimensions(width, height) {
      checkSize(width, height);
      info.width = width;
      info.height = height;
    }
    function metadata(start, end) {
      info.exif = true;
      if (end >= start + 6 && tag(start, 6) === "Exif\0\0") start += 6;
      info.gps ||= gpsTag(buffer, start, end);
    }
    if (data.getUint16(0) === 0xffd8) {
      info.type = "image/jpeg";
      let i = 2;
      while (i < data.byteLength) {
        if (!budget--) throw new PhotoError();
        if (u8(i++) !== 0xff) throw new PhotoError();
        while (u8(i) === 0xff) i++;
        const marker = u8(i++);
        if (marker === 0xda || marker === 0xd9) break;
        const n = data.getUint16(i);
        if (n < 2 || i + n > data.byteLength) throw new PhotoError();
        if (marker === 0xe1 && n >= 8 && tag(i + 2, 6) === "Exif\0\0") metadata(i + 2, i + n);
        if (marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker)) {
          dimensions(data.getUint16(i + 5), data.getUint16(i + 3));
        }
        i += n;
      }
    } else {
      const webp = tag(0) === "RIFF" && tag(8) === "WEBP";
      if (!webp && tag(0, 8) !== "\x89PNG\r\n\x1a\n") throw new PhotoError();
      info.type = webp ? "image/webp" : "image/png";
      let i = webp ? 12 : 8;
      while (i + 8 <= data.byteLength) {
        if (!budget--) throw new PhotoError();
        const kind = tag(webp ? i : i + 4);
        const n = data.getUint32(webp ? i + 4 : i, webp);
        const p = i + 8;
        if (p + n > data.byteLength) throw new PhotoError();
        if (kind === (webp ? "EXIF" : "eXIf")) metadata(p, p + n);
        if (webp) {
          if (kind === "VP8X") {
            dimensions(le24(p + 4) + 1, le24(p + 7) + 1);
            if (u8(p) & 2) info.animated = true;
          }
          if (kind === "VP8 ") dimensions(data.getUint16(p + 6, true) & 16383, data.getUint16(p + 8, true) & 16383);
          if (kind === "VP8L") {
            const bits = data.getUint32(p + 1, true);
            dimensions(1 + (bits & 16383), 1 + ((bits >>> 14) & 16383));
          }
          if (kind === "ANIM" || kind === "ANMF") info.animated = true;
        } else {
          if (kind === "IHDR") dimensions(data.getUint32(p), data.getUint32(p + 4));
          if (kind === "acTL") info.animated = true;
          if (kind === "IEND") break;
        }
        i = p + n + (webp ? n % 2 : 4);
      }
    }
    if (!info.width) throw new PhotoError();
    if (info.animated) throw new PhotoError("animated");
    return info;
  }

  // Інші локальні інструменти можуть перевірити статичне зображення до
  // декодування. Не передаємо їм відомості про метадані фото.
  tools.imageHeader = buffer => {
    const { type, width, height } = inspect(buffer);
    return { type, width, height };
  };

  function encode(canvas, type) {
    return new Promise((resolve, reject) => {
      canvas.toBlob(file => file ? resolve(file) : reject(new PhotoError()), type, 0.92);
    });
  }

  // Локальний зразок JPEG. У синтетичному блоці EXIF обидві координати дорівнюють нулю.
  async function sample(el) {
    const canvas = el("canvas", { width: 640, height: 360 });
    const ctx = canvas.getContext("2d");
    const sky = ctx.createLinearGradient(0, 0, 0, 300);
    sky.addColorStop(0, "#132646");
    sky.addColorStop(1, "#77efd9");
    ctx.fillStyle = sky;
    ctx.fillRect(0, 0, 640, 360);
    ctx.fillStyle = "#ffffcb";
    ctx.beginPath();
    ctx.arc(440, 142, 66, 0, 2 * Math.PI);
    ctx.fill();
    for (const [j, color] of ["#497d98", "#214d72", "#122b4e"].entries()) {
      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.moveTo(0, 360);
      for (let x = 0; x <= 640; x++) {
        ctx.lineTo(x, 194 + 48 * j + 51 * Math.cos(x / 76 + j * 2) + 4 * Math.sin(x / 7));
      }
      ctx.lineTo(640, 360);
      ctx.fill();
    }
    const jpg = await encode(canvas, "image/jpeg");
    const app = new Uint8Array(150);
    app.set([0xff, 0xe1, 0, 148, 69, 120, 105, 102, 0, 0, 77, 77, 0, 42, 0, 0, 0, 8, 0, 2]);
    const tiff = new DataView(app.buffer, 10);
    function entry(offset, id, type, count, value) {
      tiff.setUint16(offset, id);
      tiff.setUint16(offset + 2, type);
      tiff.setUint32(offset + 4, count);
      tiff.setUint32(offset + 8, value);
    }
    entry(10, 0x0112, 3, 1, 1 << 16);
    entry(22, 0x8825, 4, 1, 38);
    tiff.setUint16(38, 4);
    entry(40, 1, 2, 2, 78 << 24);
    entry(52, 2, 5, 3, 92);
    entry(64, 3, 2, 2, 69 << 24);
    entry(76, 4, 5, 3, 116);
    for (let i = 96; i < 140; i += 8) tiff.setUint32(i, 1);
    return new Blob([jpg.slice(0, 2), app, jpg.slice(2)], { type: "image/jpeg" });
  }

  // Координати зберігаємо в пікселях уже повернутого фото. Для скасування
  // достатньо списку прямокутників і однієї зменшеної мініатюри.
  function paint(ctx, rect) {
    ctx.fillStyle = "#000";
    ctx.fillRect(rect.x, rect.y, rect.w, rect.h);
  }

  function maskEditor({ width, height, base, masks }, { el, button, t }, prepare) {
    const limit = 50;
    const canvas = el("canvas", {
      className: "photo-mask", width: base.width, height: base.height, role: "img",
      ariaLabel: t("Фото для замальовування. Для керування клавіатурою виберіть «Задати координати».",
        "Photo to redact. Choose Enter coordinates for keyboard controls."),
    });
    const ctx = canvas.getContext("2d");
    const count = el("strong", { ariaLive: "polite" });
    let drag;
    function draw(draft) {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(base, 0, 0);
      ctx.save();
      ctx.scale(canvas.width / width, canvas.height / height);
      for (const mask of masks) paint(ctx, mask);
      if (draft) paint(ctx, draft);
      ctx.restore();
    }
    function update(message = "") {
      draw();
      const full = masks.length >= limit;
      count.textContent = t("Замальовано ділянок — ", "Redacted areas · ") + masks.length + t(" із ", " of ") + limit + ". " +
        (full ? t("Досягнуто ліміту. Скасуйте останню ділянку або підготуйте копію.", "Limit reached. Undo the last area or prepare your copy.") : message);
      undo.disabled = !masks.length;
      coordinates.disabled = full;
      finish.disabled = false;
      finish.textContent = masks.length ? t("Підготувати копію", "Prepare copy") : t("Повернутися без замальовування", "Return without redactions");
    }
    const undo = button(t("Скасувати останню ділянку", "Undo last area"), () => {
      masks.pop();
      update();
    });
    const finish = button("", prepare, "primary");
    const coordinates = button(t("Задати координати", "Enter coordinates"), () => {
      error.textContent = "";
      canvas.classList.remove("photo-mask");
      actions.hidden = true;
      numeric.hidden = false;
      fields[0].focus();
    });
    const actions = el("div", { className: "actions" }, coordinates, undo, finish);
    const fields = [width, height, width, height].map((size, i) => el("input", {
      type: "number", inputMode: "numeric", required: true,
      min: i < 2 ? 0 : 1, max: i < 2 ? size - 1 : size,
      value: i < 2 ? Math.floor(size / 4) : Math.ceil(size / 2),
    }));
    function closeFields() {
      numeric.hidden = true;
      actions.hidden = false;
      canvas.classList.add("photo-mask");
      update();
      (coordinates.disabled ? finish : coordinates).focus();
    }
    const error = el("p", { className: "status", role: "alert" });
    const numeric = el("div", { className: "stack", hidden: true },
      el("p", {}, t("Укажіть цілі числа в пікселях від верхнього лівого кута фото ",
        "Enter whole pixel values from the top left of the image. Image size ") + width + " × " + height + "."),
      el("div", { className: "mask-fields" },
        [t("Відступ зліва", "Left offset"), t("Відступ згори", "Top offset"), t("Ширина", "Width"), t("Висота", "Height")].map((name, i) => el("label", {}, name, fields[i]))),
      error, el("div", { className: "actions" },
        button(t("Додати ділянку", "Add area"), () => {
          const invalid = fields.find(field => !field.validity.valid);
          const [x, y, w, h] = fields.map(field => field.valueAsNumber);
          if (invalid || x + w > width || y + h > height) {
            error.textContent = t("Перевірте числа. Ділянка має повністю вміщатися у фото.", "Check the numbers. The entire area must fit inside the photo.");
            (invalid || fields[x + w > width ? 2 : 3]).focus();
            return;
          }
          masks.push({ x, y, w, h });
          closeFields();
        }, "primary"), button(t("Назад без додавання", "Go back without adding"), closeFields)));
    numeric.oninput = () => { error.textContent = ""; };

    function point(event) {
      const bounds = canvas.getBoundingClientRect();
      return {
        x: Math.max(0, Math.min(width, (event.clientX - bounds.left) / bounds.width * width)),
        y: Math.max(0, Math.min(height, (event.clientY - bounds.top) / bounds.height * height)),
      };
    }
    function rectangle(end) {
      if (drag.x === end.x || drag.y === end.y) return null;
      // Округлюємо назовні, щоб не лишити відкритим край виділення.
      const x = Math.floor(Math.min(drag.x, end.x));
      const y = Math.floor(Math.min(drag.y, end.y));
      return { x, y, w: Math.ceil(Math.max(drag.x, end.x)) - x, h: Math.ceil(Math.max(drag.y, end.y)) - y };
    }
    canvas.onpointerdown = event => {
      if (drag || !event.isPrimary || event.button !== 0 || !numeric.hidden || masks.length >= limit) return;
      canvas.setPointerCapture(event.pointerId);
      drag = { id: event.pointerId, ...point(event) };
      coordinates.disabled = undo.disabled = finish.disabled = true;
    };
    canvas.onpointermove = event => {
      if (drag?.id === event.pointerId) draw(rectangle(point(event)));
    };
    canvas.onpointerup = event => {
      if (drag?.id !== event.pointerId) return;
      const rect = rectangle(point(event));
      drag = null;
      if (rect) masks.push(rect);
      update(rect ? "" : t("Проведіть від одного кута ділянки до протилежного.", "Drag from one corner of the area to the opposite corner."));
    };
    canvas.onpointercancel = canvas.onlostpointercapture = event => {
      if (drag?.id !== event.pointerId) return;
      drag = null;
      update(t("Виділення скасовано.", "Selection cancelled."));
    };
    update();
    return el("div", { className: "stack" },
      el("p", {}, t("Проведіть по фото пальцем або мишею від одного кута ділянки до протилежного. Залиште запас по краях.",
        "Drag a finger or mouse from one corner of the area to the opposite corner. Leave a margin around sensitive details.")),
      canvas, count, actions, numeric,
      el("p", { className: "note" }, t("У копії PNG чорна заливка замінить вибрані пікселі без окремих шарів. Розмір файлу може зрости.",
        "The PNG copy replaces selected pixels with solid black. There are no separate layers. The file may grow.")));
  }

  tools.photo = (root, { el, button, onPhotoResult, lang }) => {
    const t = language(lang);
    const limits = t("JPEG, PNG або WebP до 16 МіБ, 25 Мп і 8192 пікселів на сторону.",
      "JPEG, PNG or WebP up to 16 MiB, 25 MP and 8192 pixels per side.");
    const errors = {
      invalid: t("Не вдалося прочитати зображення. Перевірте формат та цілісність файлу.",
        "Could not read the image. Check the format and make sure the file is intact."),
      dimensions: t("Завелике зображення. ", "Image too large. ") + limits,
      animated: t("Анімація не підтримується. Виберіть статичне зображення.",
        "Animated files are unsupported. Choose a still image."),
      size: t("Перевірте розмір файлу. ", "Check the file size. ") + limits,
      format: limits,
      mismatch: t("Формат зображення не збігається з типом файлу.", "Image format does not match the file type."),
      browser: t("Браузер не підтримує обробку фото. Оновіть його або виберіть інший.",
        "Photo processing is unavailable. Update your browser or try a different one."),
      verification: t("Не вдалося підтвердити очищення копії. Спробуйте інший браузер.",
        "Could not verify the cleaned copy. Try another browser."),
    };
    const formats = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp" };
    const input = el("input", { type: "file", accept: Object.keys(formats).join(",") });
    const status = el("p", { className: "status", role: "status" });
    const result = el("div", { className: "stack", hidden: true });
    const cancel = button(t("Скасувати", "Cancel"), reset);
    let revision = 0;
    let url, active;
    function reset() {
      clearResult();
      if (active) {
        if (active.base) active.base.width = active.base.height = 0;
        active.source = active.base = null;
        active.masks.length = 0;
        active = null;
      }
    }
    function clearResult() {
      revision++;
      input.value = "";
      status.textContent = "";
      result.hidden = true;
      for (const canvas of result.querySelectorAll("canvas")) canvas.width = canvas.height = 0;
      result.replaceChildren();
      cancel.hidden = true;
      if (url) URL.revokeObjectURL(url);
      url = null;
      onPhotoResult?.(null);
    }
    async function read(file, current) {
      const source = file || await sample(el);
      if (current !== revision) return;
      if (!source.size || source.size > maxBytes) throw new PhotoError("size");
      if (source.type && !Object.hasOwn(formats, source.type)) throw new PhotoError("format");
      const bytes = await source.arrayBuffer();
      if (current !== revision) return;
      const info = inspect(bytes);
      if (source.type && source.type !== info.type) throw new PhotoError("mismatch");
      return { source: new Blob([bytes], { type: info.type }), info, masks: [] };
    }
    function edit() {
      clearResult();
      cancel.hidden = result.hidden = false;
      status.textContent = t("Замальовування · ", "Redacting · ") + active.width + " × " + active.height + t(" пікселів.", " pixels.");
      result.append(maskEditor(active, { el, button, t }, () => process(null, active)));
      result.querySelector("button:enabled").focus();
    }
    async function process(file, photo) {
      if (photo) clearResult();
      else reset();
      const current = revision;
      cancel.hidden = false;
      cancel.textContent = t("Скасувати", "Cancel");
      status.textContent = t("Готуємо копію на цьому пристрої…", "Preparing a copy on this device…");
      let bitmap, canvas;
      try {
        if (!window.createImageBitmap || !window.HTMLCanvasElement?.prototype.toBlob) {
          throw new PhotoError("browser");
        }
        photo ||= await read(file, current);
        if (current !== revision) return;
        active = photo;
        const { info, masks } = photo;
        bitmap = await createImageBitmap(photo.source, { imageOrientation: "from-image" });
        if (current !== revision) return;
        const { width, height } = bitmap;
        checkSize(width, height);
        if (photo.base && (photo.width !== width || photo.height !== height)) throw new PhotoError();
        if (!photo.base) {
          const scale = Math.min(1, 960 / width, 540 / height);
          const base = el("canvas", {
            width: Math.max(1, Math.round(width * scale)), height: Math.max(1, Math.round(height * scale)),
          });
          base.getContext("2d").drawImage(bitmap, 0, 0, base.width, base.height);
          Object.assign(photo, { width, height, base });
        }
        canvas = el("canvas", { width, height });
        const ctx = canvas.getContext("2d");
        ctx.drawImage(bitmap, 0, 0);
        bitmap.close();
        bitmap = null;
        for (const mask of masks) paint(ctx, mask);
        const copy = await encode(canvas, masks.length ? "image/png" : info.type);
        if (current !== revision) return;
        const scale = Math.min(1, 640 / width, 360 / height);
        const preview = el("canvas", {
          width: Math.max(1, Math.round(width * scale)), height: Math.max(1, Math.round(height * scale)),
          role: "img", ariaLabel: t("Перегляд фото", "Photo preview"),
        });
        preview.getContext("2d").drawImage(canvas, 0, 0, preview.width, preview.height);
        canvas.width = canvas.height = 0;
        canvas = null;
        const clean = inspect(await copy.arrayBuffer());
        if (current !== revision) return;
        if (clean.exif || clean.width !== width || clean.height !== height || (masks.length && clean.type !== "image/png")) {
          throw new PhotoError("verification");
        }
        url = URL.createObjectURL(copy);
        const ext = formats[clean.type];
        const before = info.gps ? t("Є блок EXIF із міткою GPS.", "EXIF contains a GPS tag.") :
          info.exif ? t("Є блок EXIF. Мітку GPS не виявлено.", "EXIF found. No GPS tag detected.") : t("Блок EXIF не виявлено.", "No EXIF block detected.");
        result.replaceChildren(
          el("div", { className: "columns" },
            el("div", { className: "panel" }, el("strong", {}, t("Оригінал", "Original")), el("p", {}, before)),
            el("div", { className: "panel" }, el("strong", {}, t("Копія", "Copy")),
              el("p", {}, t("Блоку EXIF із даними камери та GPS немає.", "No EXIF block containing camera or GPS data.")),
              masks.length ? el("p", {}, t("Замальовано ділянок — ", "Redacted areas · ") + masks.length + t(". Перевірте краї перед публікацією.", ". Check the edges before sharing.")) : null)),
          preview,
          el("div", { className: "actions" }, el("a", {
            href: url, className: "primary", download: "varta-copy." + ext,
          }, t("Завантажити копію (", "Download copy (") + ext.toUpperCase() + ")"),
          button(masks.length ? t("Змінити ділянки", "Edit redactions") : t("Замалювати ділянки", "Redact areas"), edit)));
        result.hidden = false;
        onPhotoResult?.({ gps: info.gps, exif: info.exif, masks: masks.length });
        cancel.textContent = t("Очистити", "Clear");
        status.textContent = t("Копія готова · ", "Copy ready · ") + width + " × " + height + t(" пікселів. Оригінал збережено без змін.", " pixels. The original is unchanged.");
        if (masks.length) result.querySelector("a").focus();
      } catch (err) {
        if (current !== revision) return;
        reset();
        status.textContent = err instanceof PhotoError && Object.hasOwn(errors, err.message) ? errors[err.message] : errors.invalid;
      } finally {
        bitmap?.close();
        if (canvas) canvas.width = canvas.height = 0;
      }
    }
    input.onchange = () => input.files[0] ? process(input.files[0]) : reset();
    reset();
    root.append(el("div", { className: "stack" },
      el("p", { className: "note" }, limits + t(" Без анімації. Повторне кодування може змінити якість і кольори. Для прозорості виберіть PNG або WebP.",
        " Still images only. Re-encoding may affect quality and colors. Choose PNG or WebP for transparency.")),
      el("label", {}, t("Виберіть фото на пристрої", "Choose a photo on this device"), input),
      el("div", { className: "actions" }, button(t("Спробувати фото з GPS", "Try a photo with GPS"), () => process()), cancel),
      status, result,
      el("p", { className: "note" },
        t("Перевіряємо стандартний блок EXIF і мітку GPS у ньому. Інші метадані не перевіряємо. Обличчя, адреси й номери в кадрі автоматично не приховуються. Замалюйте їх вручну.",
          "Varta checks the standard EXIF block for a GPS tag. Other metadata is outside this check. Redact faces, addresses and visible numbers manually."))));
    return Object.assign(reset, { example: () => process(), hasInput: () => !cancel.hidden });
  };
})();
