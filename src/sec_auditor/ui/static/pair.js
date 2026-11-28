/* sec-auditor — спарювання телефона з комп'ютером у домашній мережі.
 *
 * 1) Телефон надсилає код з екрана комп'ютера → отримує id запиту, секрет і контрольне число.
 * 2) Поки людина на комп'ютері не натисне «Дозволити», телефон опитує стан (POST, щоб секрет
 *    не потрапляв в адресу). Після схвалення сервер ОДИН раз віддає токен цього пристрою.
 * 3) Токен кладемо в sessionStorage (живе, поки відкрита вкладка) і переходимо до інтерфейсу.
 * Тексти з сервера виводимо лише через textContent.
 */
"use strict";

(() => {
  const TOKEN_KEY = "sec-auditor-token";
  const POLL_MS = 2000;
  const $ = (sel) => document.querySelector(sel);
  let timer = null;

  function showError(text) {
    const el = $("#pair-error");
    el.textContent = text || "";
    el.hidden = !text;
  }

  async function post(path, body) {
    const response = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      cache: "no-store",
      credentials: "same-origin",
    });
    let data = {};
    try { data = await response.json(); } catch (e) { /* не JSON */ }
    if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : `Помилка ${response.status}`);
    return data;
  }

  function guessName() {
    const ua = navigator.userAgent;
    if (/iPhone/.test(ua)) return "iPhone";
    if (/iPad/.test(ua)) return "iPad";
    if (/Android/.test(ua)) return "Android";
    return "Телефон";
  }

  function backToForm(message) {
    clearTimeout(timer);
    $("#pair-wait").hidden = true;
    $("#pair-form").hidden = false;
    $("#pair-form button").disabled = false;
    $("#pair-code").value = "";
    showError(message);
  }

  async function poll(id, secret) {
    try {
      const res = await post("/pair/status", { id, secret });
      if (res.state === "approved" && res.token) {
        try {
          sessionStorage.setItem(TOKEN_KEY, res.token);
        } catch (e) {
          backToForm("Браузер не дозволяє зберегти сесію (можливо, приватний режим із забороною сховища).");
          return;
        }
        location.replace("/");
        return;
      }
      if (res.state === "denied") return backToForm("На комп'ютері відхилили цей пристрій.");
      if (res.state === "expired") return backToForm("Запит застарів або доступ вимкнено — введіть новий код.");
      timer = setTimeout(() => poll(id, secret), POLL_MS);
    } catch (e) {
      backToForm(e.message);
    }
  }

  async function submit(event) {
    event.preventDefault();
    showError("");
    const code = $("#pair-code").value.replace(/\D+/g, "");
    if (code.length !== 6) { showError("Код має 6 цифр."); return; }
    const button = $("#pair-form button");
    button.disabled = true;
    try {
      const res = await post("/pair/request", { code, name: $("#pair-name").value.trim() || guessName() });
      $("#pair-form").hidden = true;
      $("#pair-check").textContent = res.check;
      $("#pair-wait").hidden = false;
      timer = setTimeout(() => poll(res.id, res.secret), POLL_MS);
    } catch (e) {
      showError(e.message);
      button.disabled = false;
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    $("#pair-name").placeholder = guessName();
    $("#pair-form").addEventListener("submit", submit);
  });
})();
