/* Дві незалежні копії. Усі дані живуть лише до очищення або виходу з інструмента. */
(() => {
  "use strict";
  const tools = window.VartaTools;
  tools.publish = (root, ui) => {
    const {el, button, copy, lang} = ui;
    const t = (uk, en) => lang === "en" ? en : uk;
    const example = t("Продаю картину «Вечір у горах». Самовивіз за домовленістю.\nЗв’язок — +38 (050) 000-00-00 або hello@shop.example",
      "Selling Evening in the Mountains, a painting. Pick up by arrangement.\nContact +38 (050) 000-00-00 or hello@shop.example");
    const note = text => el("p", {className:"note"}, text);
    const summary = el("div", {className:"panel", role:"status"});
    const source = el("textarea", {rows:5, oninput:resetText, placeholder:t("Вставте текст оголошення…", "Paste your listing here…")});
    const output = el("textarea", {rows:5, readOnly:true});
    const status = el("p", {role:"status", className:"status"});
    const textFile = el("a", {className:"primary", download:"varta-post.txt"}, t("Завантажити текст (TXT)", "Download text (TXT)"));
    const copyText = button(t("Копіювати текст", "Copy text"), async () => {
      const current = revision, response = el("span", {});
      await copy(output.value, response);
      if (current === revision) status.textContent = response.textContent;
    });
    const controls = el("div", {className:"actions", hidden:true}, textFile, copyText);
    const photo = el("div", {className:"stack"});
    let revision = 0, textUrl = null, textState = "", photoState = "";
    function report() {
      const total = Number(!!textState) + Number(!!photoState);
      summary.replaceChildren(el("strong", {}, t("Підготовлено ", "Ready · ") + total + t(" з 2 копій", " of 2 copies")),
        el("p", {}, t("Текст · ", "Text · ") + (textState || t("Додайте й підготуйте текст.", "Add and prepare text."))),
        el("p", {}, t("Фото · ", "Photo · ") + (photoState || t("Виберіть фото або завершіть редагування.", "Choose a photo or finish editing."))));
    }
    function resetText() {
      revision++;
      if (textUrl) URL.revokeObjectURL(textUrl);
      textUrl = null;
      textFile.removeAttribute("href");
      controls.hidden = true;
      textState = status.textContent = output.value = "";
      report();
    }
    function prepareText() {
      resetText();
      if (!source.value.trim() || source.value.length > 30000) {
        status.textContent = t("Додайте текст до 30 000 символів.", "Add text of up to 30,000 characters.");
        return;
      }
      const {value, count, categories} = tools.maskPost(source.value, lang);
      output.value = value;
      textState = count ? t("Замінено фрагментів — ", "Replacements · ") + count + ". " + categories.join(" · ") + "." :
        t("Збігів за правилами немає. Перечитайте копію.", "No matching patterns. Review the copy.");
      textUrl = URL.createObjectURL(new Blob([value], {type:"text/plain;charset=utf-8"}));
      textFile.href = textUrl;
      controls.hidden = false;
      report();
    }
    const resetPhoto = tools.photo(photo, {
      el, button, lang,
      onPhotoResult(info) {
        photoState = "";
        if (info) {
          photoState = (info.gps ? t("Прибрано блок EXIF із міткою GPS.", "Removed the EXIF block containing a GPS tag.") :
            info.exif ? t("Прибрано блок EXIF.", "Removed the EXIF block.") : t("Блок EXIF не виявлено.", "No EXIF block detected.")) +
            (info.masks ? t(" Замальовано ділянок — ", " Redacted areas · ") + info.masks + "." : t(" Перевірте, що видно в кадрі.", " Review visible details in the photo."));
        }
        report();
      },
    });
    function clear() {
      source.value = "";
      resetText();
      resetPhoto();
    }
    function demo() {
      if ((source.value || resetPhoto.hasInput()) &&
          !confirm(t("Замінити поточний текст і фото навчальним прикладом?", "Replace the current text and photo with a sample listing?"))) return;
      source.value = example;
      prepareText();
      resetPhoto.example();
    }
    root.append(el("p", {}, t("Підготуйте оголошення на цьому пристрої. Завантажуйте кожну копію окремо. Varta нічого не публікує.",
      "Prepare your listing on this device. Download each copy separately. Varta does not publish anything.")),
      el("div", {className:"actions"}, button(t("Спробувати оголошення", "Try a sample listing"), demo),
        button(t("Очистити оголошення", "Clear listing"), () => { clear(); source.focus(); })),
      summary, el("h3", {}, t("1. Перегляньте текст", "1. Review the text")),
      note(t("Шукаємо й приховуємо адреси електронної пошти, телефони, номери карток, українські IBAN та посилання. Правила можуть помилятися.",
        "Varta looks for email addresses, phone numbers, card numbers, Ukrainian IBANs and links. Pattern matching can make mistakes.")),
      el("div", {className:"columns"},
        el("label", {}, t("Текст оголошення", "Listing text"), source), el("label", {}, t("Копія для перегляду", "Copy for review"), output)),
      el("div", {className:"actions"}, button(t("Підготувати текст", "Prepare text"), prepareText, "primary")),
      note(t("Перевірте імена, адреси, номери замовлень і місце зустрічі вручну. Для змін відредагуйте вихідний текст і підготуйте копію знову.",
        "Check names, addresses, order numbers and meeting points manually. To make changes, edit the original text and prepare a new copy.")),
      controls, status, el("h3", {}, t("2. Перегляньте фото", "2. Review the photo")), photo,
      el("p", {className:"warn"}, t("Для публікації виберіть завантажені копії. Перевірте їх ще раз, особливо написи й відображення у дзеркалах.",
        "Use the downloaded copies when publishing. Check them again, especially visible text and reflections.")));
    return clear;
  };
})();
