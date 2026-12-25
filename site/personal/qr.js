/* Локальне читання одного QR-коду з вибраного файла. */
(() => {
  "use strict";

  const tools = window.VartaTools ||= {};
  tools.qr = ({ el, button, lang }, insert) => {
    const t = (uk, en) => lang === "en" ? en : uk;
    const limits = t("Статичне JPEG, PNG або WebP до 8 МіБ, 12 Мп і 8192 пікселів на сторону.",
      "Use a still JPEG, PNG or WebP image up to 8 MiB and 12 MP, with no side longer than 8192 pixels.");
    const unsupported = t("Читання QR-кодів у цьому браузері недоступне. Вставте відому вам адресу вручну.",
      "QR scanning is unavailable in this browser. If you know the address, paste it manually.");
    const root = el("div", {});
    const panel = el("details", {}, el("summary", {}, t("Зчитати QR-код із зображення", "Read a QR code from an image")));
    const file = el("input", { type: "file", accept: "image/jpeg,image/png,image/webp" });
    const message = el("p", { className: "status", ariaLive: "polite" });
    const preview = el("div", { className: "stack", hidden: true });
    const stop = button(t("Очистити QR", "Clear QR code"), reset);
    let revision = 0;
    let closed = false;
    let bitmap, detector;

    function reset() {
      revision++;
      detector?.abort?.();
      file.value = "";
      bitmap?.close();
      bitmap = null;
      preview.replaceChildren();
      preview.hidden = stop.hidden = true;
      message.textContent = "";
    }
    function unavailable() {
      if (!closed) root.replaceChildren(el("p", { className: "note" }, unsupported));
    }
    function show(values, current) {
      const codes = values.filter(item => item.format === "qr_code");
      if (!codes.length) {
        message.textContent = t("QR-код не знайдено. Виберіть чіткіше зображення з усіма кутами коду.",
          "No QR code found. Choose a clearer image with all four corners visible.");
        return;
      }
      if (codes.length !== 1) {
        message.textContent = t("Знайдено кілька QR-кодів. Обріжте зображення до одного коду й спробуйте ще раз.",
          "Multiple QR codes found. Crop the image to a single code and try again.");
        return;
      }
      const text = codes[0].rawValue;
      if (typeof text !== "string" || !text.trim() || text.length > 12000 ||
          /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/u.test(text)) {
        message.textContent = t("Вміст порожній, задовгий або містить керівні символи. Не використовуйте його як адресу.",
          "The content is empty, too long or contains control characters. Do not use it as an address.");
        return;
      }
      if (/^\s*(?:(?:WIFI|DPP|otpauth(?:-migration)?|FIDO):|BEGIN:VCARD\b)/i.test(text)) {
        message.textContent = t("Код може містити пароль, ключ входу або приватні контакти. Його вміст приховано.",
          "This code may contain a password, a sign-in key or private contact details. Its contents are hidden.");
        return;
      }
      message.textContent = t("Вміст QR-коду зчитано. Перевірте текст перед вставленням.",
        "QR code read. Review the text before inserting it.");
      preview.replaceChildren(
        el("label", {}, t("Вміст QR-коду", "QR code content"), el("textarea", { readOnly: true, rows: 3, dir: "ltr", value: text })),
        el("p", { className: "note" }, t("Вставлення замінить текст у формі. Жодне посилання не відкриється.",
          "Inserting replaces the text in the form. No links will open.")),
        el("div", { className: "actions" }, button(t("Вставити у форму", "Insert into form"), () => {
          if (current !== revision || !panel.open) return;
          reset();
          panel.open = false;
          insert(text);
        }, "primary")));
      preview.hidden = false;
    }
    async function scan(source) {
      reset();
      if (!source || closed || !panel.open) return;
      const current = revision;
      stop.hidden = false;
      message.textContent = t("Шукаємо QR-код на цьому пристрої…", "Reading the QR code on this device…");
      try {
        if (source === tools.qrSample) {
          source = await tools.qrSample();
          if (current !== revision) return;
        }
        if (!source.size || source.size > 8 * 1024 * 1024) {
          message.textContent = limits;
          return;
        }
        const bytes = await source.arrayBuffer();
        if (current !== revision) return;
        const { type, width, height } = tools.imageHeader(bytes);
        if ((source.type && source.type !== type) || width * height > 12_000_000) {
          message.textContent = limits;
          return;
        }
        const decoded = await createImageBitmap(new Blob([bytes], { type }), { imageOrientation: "from-image" });
        if (current !== revision) {
          decoded.close();
          return;
        }
        bitmap = decoded;
        if (!bitmap.width || !bitmap.height || bitmap.width > 8192 || bitmap.height > 8192 ||
            bitmap.width * bitmap.height > 12_000_000) {
          message.textContent = limits;
          return;
        }
        const values = await detector.detect(bitmap);
        if (current === revision && panel.open) show(values, current);
      } catch {
        if (current === revision) message.textContent = t("Не вдалося прочитати зображення. ", "Could not read the image. ") + limits;
      } finally {
        if (current === revision) {
          bitmap?.close();
          bitmap = null;
        }
      }
    }
    async function setup() {
      try {
        if (!window.createImageBitmap || !tools.imageHeader) return unavailable();
        const Detector = window.BarcodeDetector;
        try {
          if ((await Detector?.getSupportedFormats?.())?.includes("qr_code")) {
            detector = new Detector({ formats: ["qr_code"] });
          }
        } catch { /* Спробуємо локальний декодер. */ }
        if (closed) return;
        if (typeof detector?.detect !== "function") detector = tools.localQr?.();
        if (!detector) return unavailable();
        file.onchange = () => scan(file.files[0]);
        panel.ontoggle = () => { if (!panel.open) reset(); };
        panel.append(el("div", { className: "stack" },
          el("p", { className: "warn" }, t("QR-коди можуть містити секрети. Не вибирайте коди входу, налаштування двофакторного захисту або Wi-Fi.",
            "QR codes may contain secrets. Avoid sign-in codes and codes for setting up two-factor authentication or Wi-Fi.")),
          el("p", { className: "note" }, limits + t(" Обробка на пристрої без камери.", " Processed locally without a camera.")),
          detector.single && el("p", {className:"note"}, t("Локальний декодер показує лише один код. Якщо їх кілька, спершу обріжте зображення.",
            "The local decoder shows only one code. If there are several, crop the image first.")),
          el("label", {}, t("Виберіть зображення з одним QR-кодом", "Choose an image with one QR code"), file),
          el("div", {className:"actions"}, tools.qrSample && button(t("Спробувати QR", "Try a sample QR code"), () => scan(tools.qrSample)), stop),
          message, preview));
        root.append(panel);
      } catch {
        unavailable();
      }
    }
    reset();
    setup();
    return { root, reset, dispose() { closed = true; reset(); } };
  };
})();
