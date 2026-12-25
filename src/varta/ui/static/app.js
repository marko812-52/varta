/* varta — фронтенд локального інтерфейсу.
 *
 * Правило безпеки: усе, що прийшло з сервера (а там є дані з перевірених сайтів —
 * заголовки, назви cookies, DNS-записи), вставляється ЛИШЕ через textContent / text nodes.
 * Жодного innerHTML, тож навіть «отруйний» заголовок не виконається як код.
 */
"use strict";

(() => {
  const TOKEN_KEY = "varta-token";
  const THEME_KEY = "varta-theme";
  const SVG_NS = "http://www.w3.org/2000/svg";

  const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
  const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
  const locale = window.VartaLocale;
  const tr = locale.t;
  let LEVEL_LABEL, CONF_LABEL, MODE_LABEL, INTENSITY_LABEL, EXPLAIN, STATUS_LABEL;
  function translateLabels() {
    STATUS_LABEL = {
      running: tr("Триває", "Running"), passed: tr("Пройдено", "Passed"),
      failed: tr("Є знахідки", "Findings detected"), error: tr("Помилка", "Error"), skipped: tr("Пропущено", "Skipped"),
    };
    LEVEL_LABEL = { detected: tr("Виявлено", "Detected"), confirmed: tr("Підтверджено", "Confirmed"), proven: tr("Доведено", "Proven") };
    CONF_LABEL = { high: tr("висока", "high"), medium: tr("середня", "medium"), low: tr("низька", "low") };
    MODE_LABEL = { passive: tr("пасивний", "passive"), safe_active: tr("безпечний активний", "safe active") };
    INTENSITY_LABEL = { quick: tr("швидко", "quick"), standard: tr("стандартно", "standard"), deep: tr("глибоко", "deep"), max: tr("максимально", "maximum") };
    EXPLAIN = [["summary", tr("коротко", "brief")], ["simple", tr("просто", "plain")], ["technical", tr("технічно", "technical")]];
  }
  translateLabels();
  const STATUS_MARK = { running: "", passed: "✓", failed: "!", error: "×", skipped: "–" };

  const state = {
    screen: "chat",
    job: null, // { id, since, timer, checks: Map }
    result: null, // payload поточного звіту
    lastScanId: null,
    filters: { sev: new Set(SEV_ORDER), level: new Set(Object.keys(LEVEL_LABEL)), explain: "simple" },
    settings: null,
    viaLan: false,
  };

  // --- утиліти -------------------------------------------------------------------

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  /** Створює елемент. Діти-рядки стають текстовими вузлами (не HTML). */
  function h(tag, props, ...children) {
    const el = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === false || value === null || value === undefined) continue;
      if (key === "class") el.className = value;
      else if (key === "text") el.textContent = value;
      else if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
      else el.setAttribute(key, value === true ? "" : String(value));
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      el.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return el;
  }

  function icon(name) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS(SVG_NS, "use");
    use.setAttribute("href", `#i-${name}`);
    svg.append(use);
    return svg;
  }

  /** **жирний** і переноси рядків — без HTML. */
  function richText(text) {
    const frag = document.createDocumentFragment();
    String(text || "").split("**").forEach((part, i) => {
      frag.append(i % 2 ? h("strong", null, part) : document.createTextNode(part));
    });
    return frag;
  }

  function gradeClass(grade) {
    return /^[A-F]$/.test(grade || "") ? `g-${grade.toLowerCase()}` : "g-na";
  }

  function safeUrl(url) {
    return /^https?:\/\//i.test(url || "") ? url : null;
  }

  function fmtDate(iso) {
    const d = new Date(iso);
    return isNaN(d) ? iso : d.toLocaleString(tr("uk-UA","en-GB"), { dateStyle: "medium", timeStyle: "short" });
  }

  let toastTimer = null;
  function toast(message) {
    const el = $("#toast");
    el.textContent = message;
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, 4000);
  }

  // --- сесія та API ----------------------------------------------------------------

  function readToken() {
    const match = location.hash.match(/token=([A-Za-z0-9_-]+)/);
    if (match) {
      try { sessionStorage.setItem(TOKEN_KEY, match[1]); } catch (e) { /* приватний режим */ }
      history.replaceState(null, "", location.pathname); // прибираємо токен з адресного рядка
      return match[1];
    }
    try { return sessionStorage.getItem(TOKEN_KEY); } catch (e) { return null; }
  }
  const token = readToken();
  // Телефон у домашній мережі відкриває інтерфейс не з 127.0.0.1; його токен — від спарювання.
  const ON_PHONE = !["127.0.0.1", "localhost", "[::1]"].includes(location.hostname);
  // Ці кнопки з телефона не працюють (сервер однаково відмовить) — тож і не показуємо.
  const PC_ONLY_ACTIONS = new Set(["private_ok", "wizard", "consent:osv", "consent_yes:osv", "consent_yes:depsdev", "example:code"]);

  function showLocked() {
    if (ON_PHONE) { // токен пристрою застарів або відкликаний — спарюємося заново
      try { sessionStorage.removeItem(TOKEN_KEY); } catch (e) { /* немає сховища */ }
      location.replace("/pair");
      return;
    }
    $("#locked").hidden = false;
  }

  async function api(path, options = {}) {
    const headers = { "X-Session-Token": token || "" };
    if (options.body !== undefined) headers["Content-Type"] = "application/json";
    const response = await fetch(path, {
      method: options.method || "GET",
      signal: options.signal,
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      cache: "no-store",
      credentials: "same-origin",
    });
    if (response.status === 401) { showLocked(); throw new Error(tr("Потрібен токен сесії", "Session token required")); }
    if (!response.ok) {
      let detail = `${tr("Помилка", "Error")} ${response.status}`;
      try {
        const data = await response.json();
        if (typeof data.detail === "string") detail = data.detail;
        // Помилки валідації FastAPI — список; показуємо людині лише тексти.
        else if (Array.isArray(data.detail)) detail = data.detail.map((d) => String(d.msg || "").replace(/^Value error, /, "")).join("; ");
      } catch (e) { /* не JSON */ }
      throw Object.assign(new Error(detail), {status:response.status});
    }
    return options.raw ? response : response.json();
  }

  // --- навігація --------------------------------------------------------------------

  let personal, review, resultRequest = 0;
  function overview() {
    window.VartaOverview($("#screen-overview"), {
      h, icon, api, show, openResult, runAction, fmtDate, viaLan:state.viaLan, language:chooseLanguage,
      sample:() => $("#sample-open").click(), busy:state.job && !state.job.done,
    });
  }
  addEventListener("beforeunload", event => {
    if (review?.dirty()) {
      event.preventDefault();
      event.returnValue = true;
    }
  });
  function show(screen, tool = "", restore = false) {
    if (!document.getElementById("screen-" + screen) || (state.viaLan && screen === "permits")) return;
    if (screen !== "personal" && state.screen === "personal") personal.reset();
    if (screen !== "result" && state.screen === "result") {
      resultRequest++;
      if (!state.result && pendingResult) state.lastScanId = pendingResult;
      pendingResult = null;
    }
    const path = "#" + screen + (screen === "personal" && tool ? "/" + tool : "");
    if (!restore && location.hash !== path) history.pushState(null, "", path);
    if (screen !== state.screen) window.scrollTo(0, 0);
    state.screen = screen;
    $$(".screen").forEach((s) => s.classList.toggle("active", s.id === `screen-${screen}`));
    $$(".nav nav button").forEach((b) => {
      const current = b.dataset.screen === screen;
      b.classList.toggle("active", current);
      if (current) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    if (screen === "overview") overview();
    if (screen === "history") loadHistory();
    if (screen === "personal") personal.show(tool);
    if (screen === "result") ensureResult();
    if (screen === "settings") { loadSettings(); if (!state.viaLan) { loadRemote(); loadConsents(); } }
    if (screen === "permits") loadPermits();
    if (screen === "chat" && !ON_PHONE) $("#chat-input").focus({preventScroll: !$("#quick-start").hidden});
  }

  function restoreScreen() {
    const match = /^#(overview|chat|personal|progress|result|permits|settings|history)(?:\/([a-z]+))?$/.exec(location.hash);
    const initial = state.job && !state.job.done ? "progress" : "overview";
    show(state.viaLan && match?.[1] === "permits" ? initial : match?.[1] || initial, match?.[2] || "", true);
  }

  // --- 1. Розмова ----------------------------------------------------------------------

  const chatPlans = new WeakMap();
  function planCard(plan) {
    const card = h("div", { class: "plan-card" },
      h("div", { class: "chips" },
        h("span", { class: plan.mode === "passive" ? "pill pill-ok" : "pill pill-warn" }, `${tr("режим", "mode")}: ${MODE_LABEL[plan.mode] || plan.mode}`),
        h("span", { class: "pill" }, INTENSITY_LABEL[plan.intensity] || plan.intensity),
        h("span", { class: "pill" }, tr(`до ${plan.budget} запитів`, `up to ${plan.budget} requests`)),
        h("span", { class: "pill" }, tr(`до ${plan.max_minutes} хв`, `up to ${plan.max_minutes} min`)),
      ),
    );
    chatPlans.set(card, plan);
    return card;
  }

  function addTurn(turn, { interactive = true } = {}) {
    const log = $("#chat-log");
    const msg = h("div", { class: `msg ${turn.role}` }, richText(turn.text));
    if (turn.role === "assistant" && turn.plan) msg.append(planCard(turn.plan));
    if (turn.role === "assistant" && interactive && turn.actions && turn.actions.length) {
      const row = h("div", { class: "actions" });
      for (const action of turn.actions) {
        if (state.viaLan && PC_ONLY_ACTIONS.has(action.id)) continue;
        row.append(h("button", {
          type: "button",
          class: action.primary ? "primary" : null,
          onclick: () => {
            $$("button", row).forEach((b) => { b.disabled = true; });
            runAction(action.id, action.label);
          },
        }, action.label));
      }
      if (!log.childElementCount && turn.actions.every(a => a.id.startsWith("example:"))) {
        msg.append(h("details", {class:"first-examples"}, h("summary", null, tr("Приклади команд", "Example commands")), row));
      } else msg.append(row);
    }
    log.append(msg);
    log.scrollTop = log.scrollHeight;
    updateQuickStart();
  }

  function updateQuickStart() {
    // Картки швидкого старту показуємо, поки розмова тільки почалася.
    const userTurns = $$("#chat-log .msg.user").length;
    $("#quick-start").hidden = userTurns > 0;
    $("#examples").hidden = userTurns > 0;
  }

  function handleResponse(result) {
    const reply = result.reply;
    if (reply.text) addTurn({ role: "assistant", ...reply });
    if (result.job_id) watchJob(result.job_id);
    if (reply.open_screen) {
      if (reply.open_screen === "result") openResult(state.lastScanId);
      else if (reply.open_screen === "permit_wizard") { show("permits"); openWizard(reply.wizard_targets || []); }
      else show(reply.open_screen);
    }
  }

  async function sendText(text) {
    addTurn({ role: "user", text });
    try {
      handleResponse(await api("/api/chat", { method: "POST", body: { text } }));
    } catch (e) {
      toast(e.message);
    }
  }

  async function runAction(id, label) {
    if (id.startsWith("open:")) { // навігація — без запиту до сервера
      const screen = id.slice(5);
      if (screen === "result") openResult(state.lastScanId); else show(screen);
      return;
    }
    addTurn({ role: "user", text: label || id });
    try {
      handleResponse(await api("/api/action", { method: "POST", body: { id, label, language:locale.lang } }));
    } catch (e) {
      toast(e.message);
    }
  }

  function initChat() {
    const form = $("#chat-form");
    const input = $("#chat-input");
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const text = input.value.trim();
      if (!text) return;
      input.value = "";
      autosize();
      sendText(text);
    });
    input.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.shiftKey) {
        event.preventDefault();
        form.requestSubmit();
      }
    });
    const autosize = () => {
      input.style.height = "auto";
      input.style.height = `${Math.min(input.scrollHeight, 180)}px`;
    };
    input.addEventListener("input", autosize);
    $$(".quick-card[data-action]").forEach((card) => card.addEventListener("click", () => runAction(card.dataset.action, card.dataset.label)));
    $$("[data-personal]").forEach(card => card.addEventListener("click", () => show("personal", card.dataset.personal)));
    $$("[data-example]").forEach((chip) => chip.addEventListener("click", () => sendText(chip.dataset.example)));
  }

  // --- 2. Хід перевірки -----------------------------------------------------------------

  function watchJob(jobId) {
    if (state.job && state.job.id === jobId) return;
    if (state.job && state.job.timer) clearTimeout(state.job.timer);
    state.job = { id: jobId, since: 0, timer: null, checks: new Map(), why: new Map(), done: false };
    $("#prog-checklist").replaceChildren();
    $("#prog-why").replaceChildren();
    $("#prog-log").replaceChildren();
    $("#progress-empty").hidden = true;
    $("#progress-live").hidden = false;
    $("#stop-btn").disabled = false;
    $("#nav-live").hidden = false;
    pollJob();
  }

  async function pollJob() {
    const job = state.job;
    if (!job) return;
    let status;
    try {
      status = await api(`/api/jobs/${encodeURIComponent(job.id)}?since=${job.since}`);
    } catch (e) {
      if (job !== state.job) return;
      if (e.status === 404) {
        job.done = true;
        job.unavailable = true;
        if (state.screen === "overview") overview();
        $("#nav-live").hidden = true;
        $("#stop-btn").disabled = true;
        renderProgress();
        return;
      }
      job.timer = setTimeout(pollJob, 2000);
      return;
    }
    if (job !== state.job) return;
    for (const event of status.events) applyEvent(event);
    if (status.events.length) job.since = status.events[status.events.length - 1].seq;
    job.status = status;
    renderProgress();
    if (status.done) {
      job.done = true;
      if (state.screen === "overview") overview();
      $("#nav-live").hidden = true;
      $("#stop-btn").disabled = true;
      if (status.final_reply && status.final_reply.text) addTurn({ role: "assistant", ...status.final_reply });
      if (status.scan_id) {
        state.lastScanId = status.scan_id;
        if (state.screen === "progress" || (state.screen === "result" && !state.result && !pendingResult)) {
          openResult(status.scan_id);
        } else if (state.screen !== "result" && !review?.dirty()) state.result = null;
      }
      return;
    }
    job.timer = setTimeout(pollJob, 600);
  }

  function applyEvent(event) {
    const job = state.job;
    const data = event.data || {};
    if (event.kind === "check_started" && event.check_id) {
      job.checks.set(event.check_id, { name: data.name || event.check_id, status: "running" });
      if (data.why_safe) job.why.set(event.check_id, { name: data.name || event.check_id, text: data.why_safe });
    } else if (event.kind === "check_finished" && event.check_id) {
      const check = job.checks.get(event.check_id) || { name: data.name || event.check_id };
      check.status = data.status || "passed";
      check.findings = data.findings;
      job.checks.set(event.check_id, check);
    }
    $("#prog-log").append(h("li", null, `${new Date(event.ts * 1000).toLocaleTimeString(tr("uk-UA", "en-GB"))} — ${event.message}`));
  }

  function renderProgress() {
    const {status, unavailable} = state.job;
    if (unavailable) {
      $("#prog-step").textContent = tr("Хід цієї перевірки вже недоступний. Відкрийте «Історію».", "Progress is no longer available. Open History.");
    }
    if (!status) return;
    $("#prog-target").textContent = status.targets.join(", ");
    $("#prog-chips").replaceChildren(...[
      h("span", { class: status.mode === "passive" ? "pill pill-ok" : "pill pill-warn" }, `${tr("режим", "mode")}: ${MODE_LABEL[status.mode] || status.mode}`),
      h("span", { class: "pill" }, INTENSITY_LABEL[status.intensity] || status.intensity),
      status.stopping ? h("span", { class: "pill pill-warn" }, tr("зупиняю…", "stopping…")) : null,
      status.done ? h("span", { class: "pill" }, status.error ? tr("помилка", "error") : tr("завершено", "completed")) : null,
    ].filter(Boolean));
    $("#prog-checks").textContent = `${status.checks_done} ${tr("з", "of")} ${status.checks_total}`;
    const bar = $("#prog-bar");
    bar.max = Math.max(status.checks_total, 1);
    bar.value = status.checks_done;
    $("#prog-requests").textContent = `${status.requests_used} ${tr("з", "of")} ${status.budget}`;
    const req = $("#req-bar");
    req.max = Math.max(status.budget, 1);
    req.value = status.requests_used;
    if (!unavailable) $("#prog-step").textContent = status.done
      ? (status.error || `${tr("Готово: оцінка", "Completed with grade")} ${status.grade || "—"}${status.incomplete ? tr(" · неповна перевірка", " · incomplete audit") : ""}`)
      : (status.current_step || tr("Готуюсь…", "Preparing…"));

    const list = $("#prog-checklist");
    list.replaceChildren(...Array.from(state.job.checks.values()).map((c) =>
      h("li", null,
        h("span", { class: `st st-${c.status}`, "aria-label": STATUS_LABEL[c.status] || c.status }, STATUS_MARK[c.status] || ""),
        h("span", null, c.name),
        h("span", { class: "cnote" }, c.status === "failed" ? `${tr("знахідок", "findings")}: ${c.findings}`
          : c.status === "passed" ? tr("проблем немає", "no issues") : ""),
      )));
    const why = $("#prog-why");
    why.replaceChildren(...Array.from(state.job.why.values()).map((w) => h("p", null, h("b", null, w.name), w.text)));
  }

  async function stopScan() {
    $("#stop-btn").disabled = true;
    try {
      await api("/api/stop", { method: "POST" });
      toast(tr("Зупиняю перевірку…", "Stopping audit…"));
    } catch (e) {
      toast(e.message);
      $("#stop-btn").disabled = false;
    }
  }

  // --- 3. Результат ------------------------------------------------------------------------

  let pendingResult = null;
  async function openResult(scanId) {
    if (!scanId) { show("result"); return; }
    if (review?.dirty() && !confirm(tr("Є незбережені позначки. Відкрити звіт і втратити їх?", "Labels have unsaved changes. Discard them and open the report?"))) {
      show("result");
      return;
    }
    review = null;
    $("#r-review").replaceChildren();
    const request = ++resultRequest;
    pendingResult = scanId;
    state.result = null;
    $("#r-client").replaceChildren();
    state.lastScanId = null;
    show("result");
    $("#result-empty h2").textContent = tr("Завантажуємо звіт…", "Loading report…");
    try {
      const report = await api(`/api/reports/${encodeURIComponent(scanId)}`);
      if (request !== resultRequest) return;
      state.result = report;
      state.lastScanId = scanId;
      renderResult();
    } catch (e) {
      if (request !== resultRequest) return;
      state.result = null;
      state.lastScanId = null;
      $("#result-view").hidden = true;
      $("#result-empty").hidden = false;
      $("#result-empty h2").textContent = tr("Не вдалося відкрити звіт", "Could not open the report");
      toast(e.message);
    } finally {
      if (request === resultRequest) pendingResult = null;
    }
  }

  function ensureResult() {
    const has = Boolean(state.result);
    $("#result-empty").hidden = has;
    $("#result-view").hidden = !has;
    if (!has && state.lastScanId) openResult(state.lastScanId);
  }

  function renderResult() {
    const r = state.result;
    $("#result-empty").hidden = true;
    $("#result-view").hidden = false;

    const grade = $("#r-grade");
    grade.className = `grade-big ${gradeClass(r.overall.grade)}`;
    $(".letter", grade).textContent = r.overall.grade;
    $(".score", grade).textContent = r.overall.score === null ? "" : `${r.overall.score}/100`;
    $("#r-target").textContent = r.targets.join(", ");
    $("#r-meta").textContent = `${fmtDate(r.started_at)} · ${tr("режим", "mode")}: ${MODE_LABEL[r.mode] || r.mode} · ${INTENSITY_LABEL[r.intensity] || r.intensity} · ${r.duration_s.toFixed(1)} ${tr("с", "s")} · ${tr("запитів", "requests")}: ${r.requests_made} ${tr("з", "of")} ${r.request_budget}`;
    $("#r-summary").textContent = r.executive_summary;
    $("#dl-sbom").hidden = !(r.artifacts && r.artifacts.sbom);
    $("#sarif-path-label").hidden = state.viaLan || !r.kinds?.includes("code");
    $("#sarif-paths").checked = false;
    $("#r-cats").replaceChildren(...Object.entries(r.by_category).map(([cat, g]) =>
      h("span", { class: "cat" },
        h("span", { class: `mini ${gradeClass(g.grade)}` }, g.grade),
        r.category_labels[cat] || cat,
        g.score === null ? null : h("span", { class: "muted" }, `${g.score}/100`),
        g.incomplete ? tr(" · неповна оцінка", " · incomplete score") : null)));
    const notes = [];
    for (const cap of r.overall.caps) notes.push(h("div", { class: "note" }, `${tr("Обмеження оцінки", "Score limit")}: ${cap}`));
    if (r.overall.incomplete) notes.push(h("div", { class: "note" }, tr("Частину перевірок не вдалося виконати — оцінка може бути неповною.", "Some checks could not be completed. The score may be incomplete.")));
    if (r.stopped_early) notes.push(h("div", { class: "note" }, `${tr("Скан зупинено достроково", "Audit stopped early")}: ${r.stop_reason || ""}`));
    $("#r-notes").replaceChildren(...notes);

    const byFp = new Map(r.findings.map((f, i) => [f.fingerprint, { f, n: i + 1 }]));
    $("#r-prio-card").hidden = r.priorities.length === 0;
    $("#r-prio").replaceChildren(...r.priorities.map((fp) => {
      const { f, n } = byFp.get(fp);
      return h("li", null,
        h("span", { class: `sev sev-${f.severity}` }, SEV_LABEL[f.severity]), " ",
        h("a", { href: `#f-${f.fingerprint}`, onclick: (e) => { e.preventDefault(); focusFinding(f.fingerprint); } }, `${n}. ${f.title}`),
        h("span", { class: "muted" }, ` — ${f.summary}`));
    }));

    review = window.VartaReview($("#r-review"), r, {h, api, refresh:renderFindings, reset:resetFilters});
    resetFilters();

    $("#r-good").replaceChildren(...(r.good.length ? r.good.map(([name, text]) => h("li", null, text, h("span", { class: "muted" }, ` — ${name}`)))
      : [h("li", { class: "muted" }, tr("Немає даних.", "No data."))]));
    $("#r-notchecked").replaceChildren(...(r.not_checked.length ? r.not_checked.map(([name, text]) => h("li", null, h("b", null, name), `: ${text}`))
      : [h("li", { class: "muted" }, tr("Усі заплановані перевірки виконано.", "All planned checks completed."))]));
    window.VartaClientSummary($("#r-client"), r);
  }

  function resetFilters() {
    state.filters.sev = new Set(SEV_ORDER);
    state.filters.level = new Set(Object.keys(LEVEL_LABEL));
    review?.reset();
    renderFilters();
    renderFindings();
  }

  function focusFinding(fp) {
    if (!document.getElementById(`f-${fp}`)) {
      resetFilters();
      const index = state.result.findings.findIndex(f => f.fingerprint === fp);
      if (index >= FINDING_BATCH) renderFindings(index);
    }
    const card = document.getElementById(`f-${fp}`);
    if (!card) return;
    const details = $("details", card);
    if (details) details.open = true;
    card.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function renderFilters() {
    const r = state.result;
    const counts = {};
    const levels = {};
    for (const f of r.findings) {
      counts[f.severity] = (counts[f.severity] || 0) + 1;
      levels[f.evidence_level] = (levels[f.evidence_level] || 0) + 1;
    }
    const toggle = (set, key) => () => {
      if (set.has(key)) set.delete(key); else set.add(key);
      renderFilters();
      renderFindings();
    };
    $("#f-sev").replaceChildren(...SEV_ORDER.map((s) => h("button", {
      type: "button", "aria-pressed": String(state.filters.sev.has(s)), onclick: toggle(state.filters.sev, s),
    }, `${SEV_LABEL[s]} ${counts[s] || 0}`)));
    $("#f-level").replaceChildren(...Object.entries(LEVEL_LABEL).map(([key, label]) => h("button", {
      type: "button", "aria-pressed": String(state.filters.level.has(key)), onclick: toggle(state.filters.level, key),
    }, `${label} ${levels[key] || 0}`)));
    $("#f-explain").replaceChildren(...EXPLAIN.map(([key, label]) => h("button", {
      type: "button", "aria-pressed": String(state.filters.explain === key),
      onclick: () => { state.filters.explain = key; renderFilters(); renderFindings(); },
    }, label)));
  }

  function findingCard(f, n) {
    const explanation = f[state.filters.explain] || f.simple;
    const fixBox = h("pre", null, f.remediation.generic);
    const platforms = Object.keys(f.remediation);
    const tabs = platforms.length > 1 ? h("div", { class: "tabs" }, ...platforms.map((key, i) => h("button", {
      type: "button",
      "aria-pressed": String(i === platforms.indexOf("generic")),
      onclick: (event) => {
        $$("button", event.currentTarget.parentElement).forEach((b) => b.setAttribute("aria-pressed", "false"));
        event.currentTarget.setAttribute("aria-pressed", "true");
        fixBox.textContent = f.remediation[key];
      },
    }, state.result.platform_labels[key] || key))) : null;
    const cl = f.classification;
    const refs = (f.references || []).map(safeUrl).filter(Boolean);
    return h("article", { class: `card finding b-${f.severity}`, id: `f-${f.fingerprint}` },
      h("div", { class: "fhead" },
        h("span", { class: `sev sev-${f.severity}` }, SEV_LABEL[f.severity]),
        f.cvss ? h("span", { class: "pill", title: f.cvss.vector }, `CVSS ${f.cvss.score.toFixed(1)}`) : null,
        h("span", { class: "pill" }, LEVEL_LABEL[f.evidence_level] || f.evidence_level),
        h("span", { class: "pill" }, `${tr("впевненість", "confidence")}: ${CONF_LABEL[f.confidence] || f.confidence}`),
        h("span", { class: "pill" }, f.code)),
      h("h3", null, `${n}. ${f.title}`),
      h("div", { class: "loc" }, f.location),
      review?.row(n),
      h("p", null, explanation),
      h("details", null,
        h("summary", null, tr("Детальніше: загроза, доказ, як виправити", "Details, evidence and remediation")),
        h("h4", null, tr("Чим загрожує", "Impact")), h("p", null, f.impact),
        h("h4", null, tr("Доказ", "Evidence")),
        h("ul", { class: "evidence" }, ...f.evidence.map((e) => h("li", null, h("code", null, e.source), " ", e.summary))),
        h("h4", null, tr("Як виправити", "Remediation")),
        tabs, fixBox,
        h("div", { class: "chips" },
          ...cl.cwe.map((x) => h("span", { class: "pill" }, x)),
          ...cl.owasp.map((x) => h("span", { class: "pill" }, `OWASP ${x}`)),
          ...cl.asvs.map((x) => h("span", { class: "pill" }, x)),
          ...cl.attack.map((x) => h("span", { class: "pill" }, `ATT&CK ${x}`))),
        refs.length ? h("p", { class: "refs muted" }, tr("Докладніше: ", "Learn more "), ...refs.flatMap((url, i) => [
          i ? ", " : null, h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, url)])) : null));
  }

  const FINDING_BATCH = 30;
  function renderFindings(index = 0) {
    const r = state.result;
    const visible = r.findings
      .map((f, i) => ({ f, n: i + 1 }))
      .filter(({ f, n }) => state.filters.sev.has(f.severity) && state.filters.level.has(f.evidence_level) &&
        (!review || review.matches(f, n)));
    const first = Number.isInteger(index) ? Math.floor(index / FINDING_BATCH) * FINDING_BATCH : 0;
    const end = Math.min(first + FINDING_BATCH, visible.length);
    review?.total(visible.length);
    const box = $("#r-findings");
    if (!r.findings.length) {
      box.replaceChildren(h("div", { class: "card" }, tr("У межах цієї перевірки проблем не знайдено.", "No issues were found within the scope of this audit.")));
    } else if (!visible.length) {
      box.replaceChildren(h("div", { class: "card muted" }, tr("Під вибрані фільтри знахідок немає.", "No findings match the filters.")));
    } else {
      const page = () => h("div", {class:"work-fields work-page"},
        h("button", {type:"button", disabled:!first, onclick:() => move(first - FINDING_BATCH)}, tr("← Попередні", "← Previous")),
        h("span", {}, `${first + 1}–${end} ${tr("із", "of")} ${visible.length}`),
        h("button", {type:"button", disabled:end >= visible.length, onclick:() => move(end)}, tr("Наступні →", "Next →")));
      const move = start => {
        renderFindings(start);
        box.scrollIntoView({block:"start"});
        $(".work-page button:not(:disabled)", box)?.focus({preventScroll:true});
      };
      const cards = visible.slice(first,end).map(({ f, n }) => findingCard(f, n));
      if (visible.length > FINDING_BATCH) box.replaceChildren(page(),...cards,page());
      else box.replaceChildren(...cards);
    }
  }

  async function openHtmlReport() {
    if (!state.result) return;
    const win = window.open("about:blank", "_blank"); // відкриваємо одразу, щоб не заблокував браузер
    try {
      const { url } = await api(`/api/reports/${encodeURIComponent(state.result.scan_id)}/ticket`, { method: "POST" });
      if (win) { win.opener = null; win.location.href = url; } else { location.href = url; }
    } catch (e) {
      if (win) win.close();
      toast(e.message);
    }
  }

  async function downloadJson() {
    if (!state.result) return;
    try {
      const response = await api(`/api/reports/${encodeURIComponent(state.result.scan_id)}/json`, { raw: true });
      const blob = await response.blob();
      const link = h("a", { href: URL.createObjectURL(blob), download: `varta-${state.result.scan_id}.json` });
      document.body.append(link);
      link.click();
      setTimeout(() => { URL.revokeObjectURL(link.href); link.remove(); }, 1000);
    } catch (e) {
      toast(e.message);
    }
  }

  async function downloadSarif() {
    const report = state.result;
    if (!report || state.viaLan) return;
    const paths = report.kinds?.includes("code") && $("#sarif-paths").checked;
    const button = $("#dl-sarif");
    button.disabled = true;
    try {
      const route = "/api/personal/sarif/" + encodeURIComponent(report.scan_id) + (paths ? "?paths=true" : "");
      const response = await api(route, {raw:true});
      const file = await response.blob();
      if (state.result !== report || state.screen !== "result") return;
      const href = URL.createObjectURL(file);
      h("a", {href,download:paths ? "varta-source.sarif" : "varta.sarif"}).click();
      setTimeout(() => URL.revokeObjectURL(href), 15000);
    } catch (e) { toast(e.message); }
    finally { button.disabled = false; }
  }

  async function downloadSbom() {
    if (!state.result) return;
    try {
      const id = encodeURIComponent(state.result.scan_id);
      const response = await api(`/api/reports/${id}/sbom`, { raw: true });
      const blob = await response.blob();
      const link = h("a", { href: URL.createObjectURL(blob), download: `sbom-${state.result.scan_id}.cdx.json` });
      document.body.append(link);
      link.click();
      setTimeout(() => { URL.revokeObjectURL(link.href); link.remove(); }, 1000);
    } catch (e) {
      toast(e.message);
    }
  }

  // --- 5. Історія ---------------------------------------------------------------------------

  function sparkline(scores) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 100 40");
    svg.setAttribute("preserveAspectRatio", "none");
    svg.setAttribute("aria-hidden", "true");
    const step = scores.length > 1 ? 100 / (scores.length - 1) : 0;
    const points = scores.map((s, i) => [i * step, 36 - (s / 100) * 32]);
    const line = document.createElementNS(SVG_NS, "polyline");
    line.setAttribute("points", points.map((p) => p.join(",")).join(" "));
    svg.append(line);
    const last = points[points.length - 1];
    const dot = document.createElementNS(SVG_NS, "circle");
    dot.setAttribute("cx", last[0]);
    dot.setAttribute("cy", last[1]);
    dot.setAttribute("r", "2.5");
    svg.append(dot);
    return svg;
  }

  function comparison(item) {
    const states = {fixed:tr("Виправлено", "Fixed"), new:tr("Нове", "New"), not_retested:tr("Виправлення не підтверджено", "Fix unconfirmed"), unchanged:tr("Без змін", "Unchanged")};
    const reasons = item.comparison_reasons || [];
    const changes = item.changes || [];
    if (!reasons.length && !changes.length) return null;
    return h("details", {class:"changes"},
      h("summary", null, item.previous_started_at
        ? tr("Порівняти зі звітом від ", "Compare with report from ") + fmtDate(item.previous_started_at) : tr("Як читати повторну перевірку", "Reading a follow-up audit")),
      reasons.length ? h("div", {class:"limit-note"}, h("b", null, tr("Чому бали не порівнюються", "Why scores cannot be compared")),
        h("ul", {class:"plain"}, reasons.map(reason => h("li", null, reason)))) : null,
      changes.map(({status, label, count, reason}) => h("div", {class:"change-item"},
        h("b", null, states[status] || tr("Невідомо", "Unknown"), " · ", label, count > 1 ? " × " + count : null),
        h("div", {class:"muted"}, reason))),
      item.changes_omitted ? h("p", {class:"muted"}, tr("Інших умов у підсумку — ", "Other conditions omitted · ") + item.changes_omitted + ".") : null);
  }

  let historyRequest = 0;
  async function loadHistory() {
    const request = ++historyRequest;
    let items;
    try {
      items = await api("/api/reports");
    } catch (e) {
      if (request === historyRequest) toast(e.message);
      return;
    }
    if (request !== historyRequest) return;
    const list = $("#h-list");
    window.VartaCompare($("#compare-reports"), state.viaLan ? [] : items, {h, api, fmtDate, comparison});
    if (!items.length) {
      $("#h-trends").replaceChildren();
      list.replaceChildren(h("div", { class: "empty" }, h("h2", null, tr("Перевірок ще не було", "No audits yet")), h("p", null, tr("Тут з'являться всі звіти з папки reports.", "Reports from the reports folder will appear here."))));
      return;
    }
    // Тренди: оцінка в часі для кожної адреси, яку перевіряли ≥ 2 рази.
    const byTarget = new Map();
    for (const item of [...items].reverse()) {
      const key = JSON.stringify([...item.targets].sort());
      if (!item.comparable || !byTarget.has(key)) byTarget.set(key, []);
      if (item.score === null || item.incomplete) continue;
      byTarget.get(key).push(item.score);
    }
    $("#h-trends").replaceChildren(...Array.from(byTarget.entries()).filter(([, s]) => s.length >= 2).map(([target, scores]) =>
      h("div", { class: "card trend" }, h("b", null, JSON.parse(target).join(", ")), h("div", { class: "muted" }, `${scores[0]} → ${scores[scores.length - 1]} ${tr("балів", "points")}`), sparkline(scores))));

    list.replaceChildren(...items.map((item) => {
      const delta = item.previous_score !== undefined && item.score !== null && item.previous_score !== null
        ? item.score - item.previous_score : null;
      const diff = item.new !== undefined
        ? h("span", { class: "muted" }, tr(
            ` · нових: ${item.new}, без змін: ${item.unchanged}, виправлено: ${item.fixed}, виправлення не підтверджено: ${item.not_retested}`,
            ` · new: ${item.new}, unchanged: ${item.unchanged}, fixed: ${item.fixed}, fix unconfirmed: ${item.not_retested}`),
            item.comparable ? null : tr(" · Охоплення відрізняється або невідоме.", " · Coverage differs or is unknown.")) : null;
      return h("div", { class: "card h-item" },
        h("div", { class: `grade-sm ${gradeClass(item.grade)}` }, item.grade),
        h("div", null,
          h("b", null, item.targets.join(", ")),
          h("div", { class: "meta" },
            `${fmtDate(item.started_at)} · ${MODE_LABEL[item.mode] || item.mode} · ${INTENSITY_LABEL[item.intensity] || item.intensity} · `,
            item.score === null ? tr("без оцінки", "no score") : `${item.score}/100`,
            item.incomplete ? tr(" · неповна перевірка", " · incomplete audit") : null,
            delta === null || delta === 0 ? null : h("span", { class: delta > 0 ? "delta-up" : "delta-down" }, ` (${delta > 0 ? "+" : ""}${delta})`),
            diff), comparison(item)),
        h("div", { class: "h-actions" },
          h("button", { type: "button", onclick: () => openResult(item.scan_id) }, tr("Відкрити", "Open")),
          // Папку проєкту перевіряють лише на самому комп'ютері — з телефона кнопки немає.
          state.viaLan && (item.kinds || []).includes("code") ? null
            : h("button", { type: "button", class: "primary", onclick: () => retest(item.scan_id) }, tr("Перевірити ще раз", "Retest"))));
    }));
  }

  async function retest(scanId) {
    show("chat");
    addTurn({ role: "user", text: tr("Перевірити ще раз", "Retest") });
    try {
      handleResponse(await api(`/api/reports/${encodeURIComponent(scanId)}/retest`, { method: "POST" }));
    } catch (e) {
      toast(e.message);
    }
  }

  // --- 6. Налаштування ----------------------------------------------------------------------

  function applyTheme(choice) {
    if (choice === "light" || choice === "dark") document.documentElement.dataset.theme = choice;
    else delete document.documentElement.dataset.theme;
    $$("[data-theme-choice]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.themeChoice === (choice || "system"))));
  }

  let appearanceQueue = Promise.resolve();
  function saveAppearance() {
    const body = {language:locale.lang, theme:document.documentElement.dataset.theme || "system"};
    if (state.viaLan) {
      try { localStorage.setItem("varta-language", locale.lang); } catch { /* session only */ }
      return;
    }
    appearanceQueue = appearanceQueue.then(() => api("/api/personal/appearance", {method:"POST",body}))
      .catch(() => toast(tr("Оформлення діятиме лише в цьому вікні.","Appearance changes apply only in this window.")));
  }
  function chooseLanguage(lang) {
    if (lang === locale.lang) return;
    if (review?.dirty()) {
      $("#lang-select").value = locale.lang;
      toast(tr("Спершу збережіть позначки у звіті.","Save your changes in Results first."));
      return;
    }
    locale.apply(lang);
    translateLabels();
    personal.setLanguage(locale.lang);
    if (state.viaLan) applyPhoneMode(state.device);
    if (state.job) renderProgress();
    for (const card of $$("#chat-log .plan-card")) card.replaceWith(planCard(chatPlans.get(card)));
    for (const label of $$("#chat-log .first-examples summary")) label.textContent = tr("Приклади команд", "Example commands");
    if (state.screen === "history") loadHistory();
    if (state.screen === "permits") loadPermits();
    if (state.result) renderResult();
    if (state.screen === "overview") overview();
    if (state.screen === "settings") show("settings");
    saveAppearance();
  }
  function initSettings() {
    let saved = "system";
    try { saved = localStorage.getItem(THEME_KEY) || "system"; } catch (e) { /* немає сховища */ }
    applyTheme(saved);
    $$("[data-theme-choice]").forEach((b) => b.addEventListener("click", () => {
      applyTheme(b.dataset.themeChoice);
      try { localStorage.setItem(THEME_KEY, b.dataset.themeChoice); } catch (e) { /* немає сховища */ }
      saveAppearance();
    }));
    $("#lang-select").addEventListener("change", e => chooseLanguage(e.target.value));
    const rate = $("#rate");
    $("#remote-toggle").addEventListener("click", toggleRemote);
    $("#remote-newcode").addEventListener("click", () => remoteAction("/api/remote/code"));
    $("#quit-btn").addEventListener("click", quitApp);
    rate.addEventListener("input", () => { $("#rate-out").textContent = `${rate.value}/${tr("с", "s")}`; });
    rate.addEventListener("change", async () => {
      try {
        renderSettings(await api("/api/settings", { method: "POST", body: { rate: Number(rate.value) } }));
        toast(tr("Збережено: нові перевірки підуть з цією швидкістю.", "Request rate saved for new audits."));
      } catch (e) {
        toast(e.message);
      }
    });
  }

  async function loadSettings() {
    try { renderSettings(await api("/api/settings")); } catch (e) { toast(e.message); }
  }

  function renderSettings(s) {
    state.settings = s;
    const rate = $("#rate");
    rate.max = s.max_rate;
    rate.value = s.rate;
    $("#rate-out").textContent = `${s.rate}/${tr("с", "s")}`;
    $("#max-rate").textContent = s.max_rate;
    $("#reports-dir").textContent = s.reports_dir;
    const rows = [
      [tr("Запитів на секунду на сайт", "Requests per second per website"), `${s.rate} (${tr("максимум", "max")} ${s.max_rate})`],
      [tr("Одночасних з'єднань на сайт", "Concurrent connections per website"), `${s.concurrency} (${tr("максимум", "max")} ${s.max_concurrency})`],
      [tr("Тайм-аути", "Timeouts"), tr(
        `з'єднання ${s.connect_timeout} с · читання ${s.read_timeout} с · перевірка ${s.check_timeout} с`,
        `connection ${s.connect_timeout} s · read ${s.read_timeout} s · check ${s.check_timeout} s`)],
      [tr("Бюджет запитів на ціль", "Request budget per target"), tr("швидко 40 · стандартно 100 · глибоко 300 · максимально 800", "quick 40 · standard 100 · deep 300 · maximum 800")],
      [tr("Папка проєкту", "Project folder"), tr("лише читання; назовні — лише назви й версії пакетів до OSV.dev / deps.dev і лише зі згоди", "Read only. Only package names and versions are sent to OSV.dev or deps.dev, with your consent.")],
      ["Circuit breaker", tr("зупинка, якщо сайт сповільнюється або сиплеться помилками", "stop if the site slows down or starts returning errors")],
      [tr("Методи HTTP", "HTTP methods"), tr("лише GET, HEAD, OPTIONS — нічого не змінюю на сайті", "GET, HEAD and OPTIONS only")],
      ["User-Agent", s.user_agent],
    ];
    $("#limits").replaceChildren(...rows.flatMap(([k, v]) => [h("dt", null, k), h("dd", null, v)]));
  }

  // --- 6б. Згоди на онлайн-бази пакетів (лише на комп'ютері) -----------------------------------

  async function loadConsents() {
    try { renderConsents(await api("/api/consents")); } catch (e) { /* 401/403 уже показано */ }
  }

  function renderConsents(data) {
    $("#consents").replaceChildren(...Object.entries(data).map(([sid, c]) => {
      const details = h("details", null, h("summary", null, tr("Що саме буде надіслано", "What will be sent")), h("pre", { class: "consent-text" }, c.text));
      const status = c.granted ? `${tr("дозволено", "allowed")} ${c.granted_at ? fmtDate(c.granted_at) : ""}`
        : c.outdated ? tr("текст змінився — потрібна нова згода", "the information has changed, please review again") : tr("не дозволено", "not allowed");
      const button = h("button", {
        type: "button",
        class: c.granted ? "" : "primary",
        onclick: async () => {
          try {
            renderConsents(await api(`/api/consents/${encodeURIComponent(sid)}`, { method: "POST", body: { granted: !c.granted } }));
            toast(c.granted ? tr("Згоду відкликано — запитів туди більше не буде.", "Consent revoked. Further requests are disabled.") : tr("Згоду записано.", "Consent recorded."));
          } catch (e) { toast(e.message); }
        },
      }, c.granted ? tr("Відкликати", "Revoke") : tr("Дозволити", "Allow"));
      return h("div", { class: "setting" },
        h("div", null, h("b", null, `${c.name} (${c.host})`), h("p", { class: "muted" }, status), details),
        button);
    }));
  }

  // --- 6а. Доступ з телефона (керується лише на комп'ютері) ------------------------------------
  //
  // Поки доступ увімкнено, стан опитується кожні 3 с: запит нового телефона видно одразу,
  // а таймери коду й автовимкнення лишаються точними. Ім'я пристрою прийшло з телефона —
  // виводимо його, як і все інше, лише текстом.

  const remote = { timer: null, pendingSeen: 0 };

  function fmtLeft(seconds) {
    const s = Math.max(0, Math.round(seconds));
    const m = Math.floor(s / 60);
    if (m >= 60) return `${Math.floor(m / 60)} ${tr("год", "h")} ${m % 60} ${tr("хв", "min")}`;
    return m > 0 ? `${m} ${tr("хв", "min")} ${s % 60} ${tr("с", "s")}` : `${s} ${tr("с", "s")}`;
  }

  async function loadRemote() {
    clearTimeout(remote.timer);
    try { renderRemote(await api("/api/remote")); } catch (e) { /* 401 уже показано */ }
  }

  async function remoteAction(path, body) {
    try { renderRemote(await api(path, { method: "POST", body })); } catch (e) { toast(e.message); }
  }

  function toggleRemote() {
    const on = $("#remote-toggle").dataset.on === "1";
    remoteAction(on ? "/api/remote/disable" : "/api/remote/enable");
  }

  function pendingRow(p) {
    return h("div", { class: "remote-item pending" },
      h("div", null,
        h("b", null, p.name), ` · ${p.ip}`,
        h("div", { class: "muted small" }, p.user_agent),
        h("div", null, tr("Контрольне число: ", "Verification number "), h("span", { class: "pair-check" }, p.check), tr(" — має збігатися з числом на телефоні", " — must match the number on your phone")),
      ),
      h("div", { class: "remote-actions" },
        h("button", { type: "button", class: "primary", onclick: () => remoteAction("/api/remote/approve", { id: p.id }) }, tr("Дозволити", "Allow")),
        h("button", { type: "button", onclick: () => remoteAction("/api/remote/deny", { id: p.id }) }, tr("Відхилити", "Reject")),
      ),
    );
  }

  function deviceRow(d) {
    return h("div", { class: "remote-item" },
      h("div", null,
        h("b", null, d.name), ` · ${d.ip}`,
        h("div", { class: "muted small" }, tr(`діє ще ${fmtLeft(d.expires_in_s)} · остання активність ${fmtLeft(d.last_seen_s)} тому`, `expires in ${fmtLeft(d.expires_in_s)} · last active ${fmtLeft(d.last_seen_s)} ago`)),
      ),
      h("div", { class: "remote-actions" },
        h("button", { type: "button", onclick: () => remoteAction("/api/remote/revoke", { id: d.id }) }, tr("Відключити", "Disconnect")),
      ),
    );
  }

  function renderRemote(r) {
    clearTimeout(remote.timer);
    const toggle = $("#remote-toggle");
    toggle.dataset.on = r.enabled ? "1" : "0";
    toggle.textContent = r.enabled ? tr("Вимкнути", "Disable") : tr("Увімкнути", "Enable");
    toggle.className = r.enabled ? "danger" : "primary";
    toggle.disabled = !r.enabled && (!r.available || r.container);
    $("#remote-warning").textContent = r.warning;
    const lim = r.limits;
    $("#remote-limits").textContent = tr(
      `Кожен пристрій підтверджуєте окремо, його токен діє ${lim.device_hours} год. ` +
      `Доступ вимикається сам після ${lim.idle_minutes} хв без активності або через ${lim.max_hours} год. ` +
      `Не більше ${lim.max_devices} пристроїв. З телефона не можна додавати дозволи, змінювати налаштування чи підтверджувати «це моя мережа».`,
      `Approve each device separately. Its token lasts ${lim.device_hours} h. ` +
      `Access ends after ${lim.idle_minutes} min of inactivity or ${lim.max_hours} h in total. ` +
      `Up to ${lim.max_devices} devices. Phones cannot add permits, change settings or confirm ownership of a network.`);
    let why = "";
    if (r.container) why = tr("У контейнері Docker доступ з телефона недоступний: адреса контейнера — не ваша домашня мережа.", "Phone access is unavailable in Docker.");
    else if (!r.available && !r.enabled) why = tr("Не бачу домашньої мережі: потрібне підключення Wi-Fi або кабелем з приватною адресою (192.168.x.x, 10.x.x.x).", "No home network detected. Connect to Wi-Fi or Ethernet.");
    else if (!r.enabled && r.off_reason) why = `${tr("Доступ вимкнено", "Access disabled")}: ${r.off_reason}.`;
    $("#remote-status").textContent = why;
    $("#remote-status").hidden = !why;
    $("#remote-on").hidden = !r.enabled;
    const pending = r.pending || [];
    $("#nav-remote").hidden = pending.length === 0;
    if (r.enabled) {
      $("#remote-url").textContent = r.url;
      $("#remote-code").textContent = r.code ? `${r.code.slice(0, 3)} ${r.code.slice(3)}` : "— — —";
      $("#remote-code-ttl").textContent = r.code ? `${tr("діє ще", "expires in")} ${fmtLeft(r.code_expires_in_s)}` : tr("код використано або він застарів — створіть новий", "code used or expired, generate a new one");
      $("#remote-pending").replaceChildren(...pending.map(pendingRow));
      const devices = r.devices || [];
      $("#remote-devices").replaceChildren(...(devices.length ? devices.map(deviceRow) : [h("p", { class: "muted" }, tr("Поки жодного.", "None yet."))]));
      $("#remote-autooff").textContent = `${tr("Вимкнеться автоматично через", "Access ends automatically in")} ${fmtLeft(r.auto_off_in_s)}.`;
      if (pending.length > remote.pendingSeen) toast(tr(`«${pending[pending.length - 1].name}» просить доступ — підтвердіть у Налаштуваннях.`, `“${pending[pending.length - 1].name}” requested access. Review in Settings.`));
      remote.timer = setTimeout(loadRemote, 3000);
    }
    remote.pendingSeen = pending.length;
  }

  async function quitApp() {
    if (!confirm(tr("Закрити varta? Запущені перевірки буде зупинено.", "Quit Varta? Running checks will stop."))) return;
    try {
      await api("/api/quit", { method: "POST" });
      document.body.replaceChildren(h("div", { class: "locked" },
        h("div", { class: "card" }, h("h2", null, tr("varta закрито", "Varta closed")), h("p", null, tr("Цю вкладку можна закрити.", "You may close this tab.")))));
    } catch (e) { toast(e.message); }
  }

  function applyPhoneMode(device) {
    document.body.classList.add("via-lan");
    const banner = $("#phone-banner");
    banner.textContent = tr(
      `Телефон${device ? ` «${device}»` : ""}: дозволи й налаштування змінюються лише на комп'ютері.`,
      `Phone${device ? ` “${device}”` : ""}: permissions and settings can only be changed on the computer.`);
    banner.hidden = false;
    $("#nav-where").textContent = tr("Підключено з телефона в домашній мережі. Зв'язок без шифрування — лише вдома.", "Connected over the home network without encryption. Use only on a trusted network.");
  }


  // --- 4. Дозволи: список і майстер «Додати дозвіл» --------------------------------------------
  //
  // Майстер має три кроки: 1) лист-запит, 2) відповідь власника як доказ (з підказками щодо
  // правдоподібності), 3) межі дозволу. Доказ передається на сервер як base64 у JSON.
  // Ім'я й контакт автора запам'ятовуються лише в цьому браузері (зручність, не дані).

  const PROFILE_KEY = "varta-requester";
  const STATUS_PILL = { active: "pill-ok", not_yet: "pill-warn", expired: "pill-warn", revoked: "pill-bad", tampered: "pill-bad" };
  const wizard = { step: 1, evidence: null, assessment: null, letter: null };

  function linesOf(text) {
    return String(text || "").split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
  }

  function isoDate(d) {
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  }

  function loadProfile() {
    try { return JSON.parse(localStorage.getItem(PROFILE_KEY) || "{}") || {}; } catch (e) { return {}; }
  }

  function saveProfile(profile) {
    try { localStorage.setItem(PROFILE_KEY, JSON.stringify(profile)); } catch (e) { /* немає сховища */ }
  }

  function wizardStep(step) {
    wizard.step = step;
    $$("#wizard .wz-step").forEach((f) => { f.hidden = Number(f.dataset.step) !== step; });
    $$("#wz-steps li").forEach((li) => {
      const n = Number(li.dataset.step);
      li.classList.toggle("current", n === step);
      li.classList.toggle("done", n < step);
    });
    if (step === 3) fillPermitForm();
  }

  function openWizard(targets) {
    const letter = $("#wz-letter");
    const profile = loadProfile();
    letter.requester_name.value = letter.requester_name.value || profile.name || "";
    letter.requester_contact.value = letter.requester_contact.value || profile.contact || "";
    if (targets && targets.length) letter.targets.value = targets.join("\n");
    $("#wizard").hidden = false;
    wizardStep(1);
    $("#wizard").scrollIntoView({ block: "start" });
    (letter.requester_name.value ? letter.targets : letter.requester_name).focus();
  }

  function closeWizard() {
    $("#wizard").hidden = true;
    for (const form of $$("#wizard form")) form.reset();
    $("#wz-letter-out").hidden = true;
    $("#wz-assessment").hidden = true;
    $("#wz-to-3").hidden = true;
    Object.assign(wizard, { step: 1, evidence: null, assessment: null, letter: null });
  }

  async function submitLetter(event) {
    event.preventDefault();
    const f = event.target;
    const body = {
      requester_name: f.requester_name.value.trim(),
      requester_contact: f.requester_contact.value.trim(),
      organization: f.organization.value.trim(),
      emergency_contact: f.emergency_contact.value.trim(),
      targets: linesOf(f.targets.value),
      days: Number(f.days.value) || 30,
      max_intensity: f.max_intensity.value,
    };
    try {
      const letter = await api("/api/permits/letter", { method: "POST", body });
      wizard.letter = { ...body, ...letter };
      saveProfile({ name: body.requester_name, contact: body.requester_contact });
      $("#wz-subject").value = letter.subject;
      $("#wz-body").value = letter.body;
      $("#wz-letter-out").hidden = false;
      $("#wz-body").scrollIntoView({ block: "nearest" });
    } catch (e) {
      toast(e.message);
    }
  }

  async function copyLetter() {
    const text = `${$("#wz-subject").value}\n\n${$("#wz-body").value}`;
    try {
      await navigator.clipboard.writeText(text);
      toast(tr("Лист скопійовано — вставте його у свою пошту.", "Letter copied. Paste it into your email app."));
    } catch (e) {
      $("#wz-body").select(); // запасний варіант: виділити, щоб скопіювати вручну
      toast(tr("Не вдалося скопіювати автоматично — текст виділено, натисніть Ctrl+C.", "Could not copy automatically. Text selected for manual copying."));
    }
  }

  function toBase64(buffer) {
    // Порціями: btoa над рядком у кілька мегабайт інакше впирається в ліміт аргументів.
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(binary);
  }

  function currentTargets() {
    const fromForm = linesOf($("#wz-permit").targets.value);
    if (fromForm.length) return fromForm;
    if (wizard.letter) return wizard.letter.targets;
    return linesOf($("#wz-letter").targets.value);
  }

  function renderAssessment(a) {
    const box = $("#wz-assessment");
    const strong = a.strength === "strong";
    box.replaceChildren(
      h("div", { class: "chips" },
        h("span", { class: strong ? "pill pill-ok" : "pill pill-warn" }, a.strength_label),
        h("span", { class: "pill" }, `${a.kind} · ${a.size < 1024 ? `${a.size} ${tr("Б", "B")}` : `${Math.round(a.size / 1024)} ${tr("КБ", "KB")}`}`),
      ),
      h("p", { class: "muted" }, tr("Це підказки, а не гарантія: справжність листа програма перевірити не може.", "These checks cannot verify the authenticity of a letter.")),
      h("ul", null,
        ...a.hints.map((t) => h("li", null, h("span", { class: "plus" }, "+"), t)),
        ...a.warnings.map((t) => h("li", null, h("span", { class: "bang" }, "!"), t)),
      ),
      h("p", { class: "hash" }, `SHA-256: ${a.sha256}`),
    );
    box.hidden = false;
    $("#wz-to-3").hidden = false;
  }

  async function submitEvidence(event) {
    event.preventDefault();
    const f = event.target;
    const file = f.file.files[0];
    const text = f.text.value.trim();
    if (!file && !text) { toast(tr("Вставте текст відповіді або додайте файл.", "Paste the reply or attach a file.")); return; }
    try {
      wizard.evidence = file
        ? { name: file.name, data_b64: toBase64(await file.arrayBuffer()) }
        : { text };
      const targets = currentTargets();
      if (!targets.length) { toast(tr("Спершу вкажіть цілі на кроці 1.", "Specify the targets in step 1 first.")); return; }
      wizard.assessment = await api("/api/permits/preview", { method: "POST", body: { targets, evidence: wizard.evidence } });
      renderAssessment(wizard.assessment);
    } catch (e) {
      wizard.evidence = null;
      toast(e.message);
    }
  }

  function fillPermitForm() {
    const f = $("#wz-permit");
    const l = wizard.letter;
    const profile = loadProfile();
    const today = new Date();
    if (!f.targets.value) f.targets.value = currentTargets().join("\n");
    if (!f.valid_from.value) f.valid_from.value = isoDate(today);
    if (!f.valid_to.value) {
      const end = new Date(today);
      end.setDate(end.getDate() + (l ? l.days : 30));
      f.valid_to.value = isoDate(end);
    }
    if (l) {
      if (!f.organization.value) f.organization.value = l.organization;
      f.max_intensity.value = l.max_intensity;
      if (!f.emergency_contact.value) f.emergency_contact.value = l.emergency_contact || l.requester_contact;
    }
    if (!f.requested_by.value) f.requested_by.value = (l && l.requester_name) || profile.name || "";
    if (!f.emergency_contact.value) f.emergency_contact.value = profile.contact || "";
    if (wizard.assessment && wizard.assessment.sender && !f.grantor_email.value) {
      f.grantor_email.value = wizard.assessment.sender;
    }
  }

  async function submitPermit(event) {
    event.preventDefault();
    const f = event.target;
    if (!wizard.evidence) { toast(tr("Додайте відповідь власника на кроці 2.", "Add the owner’s reply in step 2.")); wizardStep(2); return; }
    if (!f.user_attested.checked) { toast(tr("Підтвердіть, що дозвіл справді від власника.", "Confirm the owner granted permission.")); return; }
    const body = {
      requested_by: f.requested_by.value.trim(),
      grantor_name: f.grantor_name.value.trim(),
      grantor_role: f.grantor_role.value.trim(),
      grantor_email: f.grantor_email.value.trim(),
      organization: f.organization.value.trim(),
      targets: linesOf(f.targets.value),
      valid_from: f.valid_from.value,
      valid_to: f.valid_to.value,
      max_intensity: f.max_intensity.value,
      exclusions: String(f.exclusions.value || "").split("\n").map((s) => s.trim()).filter(Boolean),
      emergency_contact: f.emergency_contact.value.trim(),
      user_attested: true,
      evidence: wizard.evidence,
    };
    try {
      const permit = await api("/api/permits", { method: "POST", body });
      closeWizard();
      toast(tr(`Дозвіл ${permit.id} збережено: діє ${permit.valid_from} – ${permit.valid_to}.`, `Permit ${permit.id} saved. Valid ${permit.valid_from} – ${permit.valid_to}.`));
      loadPermits();
    } catch (e) {
      toast(e.message);
    }
  }

  async function revokePermit(permit) {
    // Відкликання незворотне, тому питаємо підтвердження.
    if (!confirm(tr(`Відкликати дозвіл ${permit.id} (${permit.targets.join(", ")})? Активні запити за ним припиняться одразу, навіть у запущеному скані.`, `Revoke permit ${permit.id} (${permit.targets.join(", ")})? Active requests under this permit will stop immediately, even during an audit.`))) return;
    try {
      await api(`/api/permits/${encodeURIComponent(permit.id)}/revoke`, { method: "POST", body: { reason: tr("відкликано в інтерфейсі", "revoked via the interface") } });
      toast(tr(`Дозвіл ${permit.id} відкликано.`, `Permit ${permit.id} revoked.`));
      loadPermits();
    } catch (e) {
      toast(e.message);
    }
  }

  function permitCard(p) {
    const excluded = [...p.excluded_hosts, ...p.excluded_paths];
    const rows = [
      [tr("Хто дозволив", "Authorized by"), p.grantor_display + (p.organization ? `, ${p.organization}` : "")],
      [tr("Хто перевіряє", "Auditor"), p.requested_by],
      [tr("Інтенсивність до", "Maximum intensity"), INTENSITY_LABEL[p.max_intensity] || p.max_intensity],
      [tr("Виключення", "Exclusions"), excluded.length ? excluded.join(", ") : tr("немає", "none")],
      [tr("Екстрена зупинка", "Emergency stop"), p.emergency_contact],
      [tr("Доказ", "Evidence"), `${p.evidence.strength_label} · ${p.evidence.kind}${p.evidence.original_name ? ` · ${p.evidence.original_name}` : ""}`],
      [tr("SHA-256 доказу", "Evidence SHA-256"), p.evidence.sha256],
      [tr("SHA-256 запису", "Record SHA-256"), p.record_sha256],
    ];
    if (p.revoked_at) rows.push([tr("Відкликано", "Revoked"), fmtDate(p.revoked_at)]);
    const canRevoke = p.status !== "revoked";
    return h("div", { class: "card permit" },
      h("div", null,
        h("h3", null, p.targets.join(", ")),
        h("div", { class: "chips" },
          h("span", { class: `pill ${STATUS_PILL[p.status] || ""}` }, p.status_label),
          h("span", { class: "pill" }, `${p.valid_from} – ${p.valid_to}`),
          h("span", { class: p.evidence.strength === "strong" ? "pill pill-ok" : "pill pill-warn" }, p.evidence.strength_label),
          h("span", { class: "pill" }, p.id),
        ),
      ),
      h("div", { class: "p-actions" },
        canRevoke ? h("button", { type: "button", class: "danger", onclick: () => revokePermit(p) }, tr("Відкликати", "Revoke")) : null,
      ),
      h("details", null,
        h("summary", null, tr("Подробиці", "Details")),
        h("dl", { class: "kv" }, ...rows.flatMap(([k, v]) => [h("dt", null, k), h("dd", { class: k.startsWith("SHA") ? "hash" : null }, v)])),
        p.evidence.hints.length || p.evidence.warnings.length
          ? h("div", { class: "assessment" }, h("ul", null,
              ...p.evidence.hints.map((t) => h("li", null, h("span", { class: "plus" }, "+"), t)),
              ...p.evidence.warnings.map((t) => h("li", null, h("span", { class: "bang" }, "!"), t)),
            ))
          : null,
      ),
    );
  }

  async function loadPermits() {
    const box = $("#permit-list");
    try {
      const permits = await api("/api/permits");
      if (!permits.length) {
        box.replaceChildren(h("div", { class: "card" },
          h("h3", null, tr("Дозволів ще немає", "No permissions yet")),
          h("p", null, tr("Тому перевірки чужих сайтів зараз пасивні: я бачу лише те, що бачить будь-який відвідувач.", "Only passive checks are available for third-party websites.")),
          h("p", { class: "muted" }, tr("Натисніть «Додати дозвіл»: програма складе лист-запит власнику, а його відповідь стане доказом.", "Select Add permission to draft a request to the owner.")),
        ));
        return;
      }
      box.replaceChildren(...permits.map(permitCard));
    } catch (e) {
      toast(e.message);
    }
  }

  function initPermits() {
    $("#wz-open").addEventListener("click", () => openWizard([]));
    $("#wz-close").addEventListener("click", closeWizard);
    $("#wz-letter").addEventListener("submit", submitLetter);
    $("#wz-evidence").addEventListener("submit", submitEvidence);
    $("#wz-permit").addEventListener("submit", submitPermit);
    $("#wz-copy").addEventListener("click", copyLetter);
    $$("#wizard [data-goto]").forEach((b) => b.addEventListener("click", () => wizardStep(Number(b.dataset.goto))));
  }

  // --- старт -----------------------------------------------------------------------------------

  async function init() {
    initSettings();
    initChat();
    initPermits();
    $("#stop-btn").addEventListener("click", stopScan);
    $("#open-html").addEventListener("click", openHtmlReport);
    $("#dl-json").addEventListener("click", downloadJson);
    $("#dl-sbom").addEventListener("click", downloadSbom);
    $("#dl-sarif").addEventListener("click", downloadSarif);
    if (!token) { showLocked(); return; }
    let initial;
    try {
      initial = await api("/api/state");
    } catch (e) {
      return;
    }
    state.viaLan = Boolean(initial.via_lan);
    let lang = initial.appearance?.language || "uk";
    if (state.viaLan) {
      try { lang = localStorage.getItem("varta-language") || "uk"; } catch { /* private session */ }
    }
    if (initial.appearance?.theme) applyTheme(initial.appearance.theme);
    locale.apply(lang);
    translateLabels();
    personal = window.mountPersonal($("#screen-personal"), key => show("personal", key), state.viaLan ? null : api, locale.lang);
    window.VartaJump({h, show, viaLan:state.viaLan});
    $$(".nav nav button").forEach((b) => {
      b.title = b.textContent.trim();
      b.addEventListener("click", () => show(b.dataset.screen));
    });
    $("#sample-open").onclick = () => {
      const sample = window.SA_SAMPLE;
      $("#sample-content").replaceChildren(
        h("p", null, `${sample.date} · ${sample.target} · ${tr("оцінка", "grade")} ${sample.grade} · ${tr("знахідок", "findings")} ${sample.total}`),
        h("h3", null, tr("Що виправити спочатку", "What to fix first")),
        h("ol", null, ...sample.priorities.map(t => h("li", null, t))),
        ...sample.findings.map(f => h("details", null,
          h("summary", null, f.title), h("p", null, f.levels.short), h("p", null, f.fix))),
        h("h3", null, tr("Як читати зміни в історії", "Understanding changes in History")),
        h("p", {class:"muted"}, tr("Умовний приклад двох повторних перевірок. Це пояснення, окремий запуск не виконується.", "Illustrative follow-up checks. No audit is running.")),
        comparison({changes:[
          {status:"fixed", label:tr("Заголовки відповіді", "Response headers"), count:1, reason:tr("У тій самій відповіді за однакових умов з’явився потрібний заголовок.", "The required header was present in the same response under identical conditions.")},
          {status:"not_retested", label:tr("Атрибути cookies", "Cookie attributes"), count:1, reason:tr("Сайт не надіслав колишню cookie. Без неї неможливо перевірити, чи додано потрібний атрибут.", "The previous cookie was absent. Its attributes could not be checked.")}
        ]}));
      $("#sample-dialog").showModal();
    };
    $("#sample-close").onclick = () => $("#sample-dialog").close();
    state.device = initial.device;
    if (state.viaLan) applyPhoneMode(state.device);
    $("#quit-row").hidden = !initial.can_quit;
    // Вікно програми: серцебиття, щоб після закриття вікна застосунок зупинив сервер.
    if (initial.heartbeat) {
      const beat = () => api("/api/heartbeat", { method: "POST" }).catch(() => {});
      beat();
      setInterval(beat, 2000);
    }
    if (!state.viaLan && initial.remote && initial.remote.enabled) loadRemote();
    $("#version").textContent = `v${initial.version}`;
    state.lastScanId = initial.last_scan_id;
    const history = initial.history || [];
    history.forEach((turn, i) => addTurn(turn, { interactive: i === history.length - 1 }));
    updateQuickStart();
    if (initial.job && !initial.job.done) watchJob(initial.job.id);
    addEventListener("popstate", restoreScreen);
    addEventListener("pageshow", event => { if (event.persisted) restoreScreen(); });
    restoreScreen();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
