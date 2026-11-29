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
  const LEVEL_LABEL = { detected: "Виявлено", confirmed: "Підтверджено", proven: "Доведено" };
  const CONF_LABEL = { high: "висока", medium: "середня", low: "низька" };
  const MODE_LABEL = { passive: "пасивний", safe_active: "безпечний активний" };
  const INTENSITY_LABEL = { quick: "швидко", standard: "стандартно", deep: "глибоко", max: "максимально" };
  const EXPLAIN = [["summary", "коротко"], ["simple", "просто"], ["technical", "технічно"]];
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
    return isNaN(d) ? iso : d.toLocaleString("uk-UA", { dateStyle: "medium", timeStyle: "short" });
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
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      cache: "no-store",
      credentials: "same-origin",
    });
    if (response.status === 401) { showLocked(); throw new Error("Потрібен токен сесії"); }
    if (!response.ok) {
      let detail = `Помилка ${response.status}`;
      try {
        const data = await response.json();
        if (typeof data.detail === "string") detail = data.detail;
        // Помилки валідації FastAPI — список; показуємо людині лише тексти.
        else if (Array.isArray(data.detail)) detail = data.detail.map((d) => String(d.msg || "").replace(/^Value error, /, "")).join("; ");
      } catch (e) { /* не JSON */ }
      throw new Error(detail);
    }
    return options.raw ? response : response.json();
  }

  // --- навігація --------------------------------------------------------------------

  function show(screen) {
    state.screen = screen;
    $$(".screen").forEach((s) => s.classList.toggle("active", s.id === `screen-${screen}`));
    $$(".nav nav button").forEach((b) => b.classList.toggle("active", b.dataset.screen === screen));
    if (screen === "history") loadHistory();
    if (screen === "result") ensureResult();
    if (screen === "settings") { loadSettings(); if (!state.viaLan) { loadRemote(); loadConsents(); } }
    if (screen === "permits") loadPermits();
    if (screen === "chat" && !ON_PHONE) $("#chat-input").focus(); // без раптової клавіатури
  }

  // --- 1. Розмова ----------------------------------------------------------------------

  function planCard(plan) {
    return h("div", { class: "plan-card" },
      h("div", { class: "chips" },
        h("span", { class: plan.mode === "passive" ? "pill pill-ok" : "pill pill-warn" }, `режим: ${MODE_LABEL[plan.mode] || plan.mode}`),
        h("span", { class: "pill" }, INTENSITY_LABEL[plan.intensity] || plan.intensity),
        h("span", { class: "pill" }, `до ${plan.budget} запитів`),
        h("span", { class: "pill" }, `до ${plan.max_minutes} хв`),
      ),
    );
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
      msg.append(row);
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
      handleResponse(await api("/api/action", { method: "POST", body: { id, label } }));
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
    $$(".quick-card").forEach((card) => card.addEventListener("click", () => runAction(card.dataset.action, card.dataset.label)));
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
      job.timer = setTimeout(pollJob, 2000);
      return;
    }
    for (const event of status.events) applyEvent(event);
    if (status.events.length) job.since = status.events[status.events.length - 1].seq;
    renderProgress(status);
    if (status.done) {
      job.done = true;
      $("#nav-live").hidden = true;
      $("#stop-btn").disabled = true;
      if (status.final_reply && status.final_reply.text) addTurn({ role: "assistant", ...status.final_reply });
      if (status.scan_id) {
        state.lastScanId = status.scan_id;
        if (state.screen === "progress") openResult(status.scan_id);
      }
      return;
    }
    job.timer = setTimeout(pollJob, 600);
  }

  function applyEvent(event) {
    const job = state.job;
    const data = event.data || {};
    if (event.kind === "check_started" && event.check_id) {
      job.checks.set(event.check_id, { name: data.name || event.check_id, status: "running", note: "" });
      if (data.why_safe) job.why.set(event.check_id, { name: data.name || event.check_id, text: data.why_safe });
    } else if (event.kind === "check_finished" && event.check_id) {
      const check = job.checks.get(event.check_id) || { name: data.name || event.check_id };
      check.status = data.status || "passed";
      check.note = data.status === "failed" ? `знахідок: ${data.findings}` : data.status === "passed" ? "проблем немає" : "";
      job.checks.set(event.check_id, check);
    }
    $("#prog-log").append(h("li", null, `${new Date(event.ts * 1000).toLocaleTimeString("uk-UA")} — ${event.message}`));
  }

  function renderProgress(status) {
    $("#prog-target").textContent = status.targets.join(", ");
    $("#prog-chips").replaceChildren(...[
      h("span", { class: status.mode === "passive" ? "pill pill-ok" : "pill pill-warn" }, `режим: ${MODE_LABEL[status.mode] || status.mode}`),
      h("span", { class: "pill" }, INTENSITY_LABEL[status.intensity] || status.intensity),
      status.stopping ? h("span", { class: "pill pill-warn" }, "зупиняю…") : null,
      status.done ? h("span", { class: "pill" }, status.error ? "помилка" : "завершено") : null,
    ].filter(Boolean));
    $("#prog-checks").textContent = `${status.checks_done} з ${status.checks_total}`;
    const bar = $("#prog-bar");
    bar.max = Math.max(status.checks_total, 1);
    bar.value = status.checks_done;
    $("#prog-requests").textContent = `${status.requests_used} з ${status.budget}`;
    const req = $("#req-bar");
    req.max = Math.max(status.budget, 1);
    req.value = status.requests_used;
    $("#prog-step").textContent = status.done
      ? (status.error || `Готово: оцінка ${status.grade || "—"}`)
      : (status.current_step || "Готуюсь…");

    const list = $("#prog-checklist");
    list.replaceChildren(...Array.from(state.job.checks.values()).map((c) =>
      h("li", null,
        h("span", { class: `st st-${c.status}`, "aria-label": c.status }, STATUS_MARK[c.status] || ""),
        h("span", null, c.name),
        h("span", { class: "cnote" }, c.note || ""),
      )));
    const why = $("#prog-why");
    why.replaceChildren(...Array.from(state.job.why.values()).map((w) => h("p", null, h("b", null, w.name), w.text)));
  }

  async function stopScan() {
    $("#stop-btn").disabled = true;
    try {
      await api("/api/stop", { method: "POST" });
      toast("Зупиняю перевірку…");
    } catch (e) {
      toast(e.message);
      $("#stop-btn").disabled = false;
    }
  }

  // --- 3. Результат ------------------------------------------------------------------------

  async function openResult(scanId) {
    if (!scanId) { show("result"); return; }
    try {
      state.result = await api(`/api/reports/${encodeURIComponent(scanId)}`);
      renderResult();
    } catch (e) {
      toast(e.message);
    }
    show("result");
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
    $("#r-meta").textContent = `${fmtDate(r.started_at)} · режим: ${MODE_LABEL[r.mode] || r.mode} · ${INTENSITY_LABEL[r.intensity] || r.intensity} · ${r.duration_s.toFixed(1)} с · запитів: ${r.requests_made} з ${r.request_budget}`;
    $("#r-summary").textContent = r.executive_summary;
    $("#dl-sbom").hidden = !(r.artifacts && r.artifacts.sbom);
    $("#r-cats").replaceChildren(...Object.entries(r.by_category).map(([cat, g]) =>
      h("span", { class: "cat" },
        h("span", { class: `mini ${gradeClass(g.grade)}` }, g.grade),
        r.category_labels[cat] || cat,
        g.score === null ? null : h("span", { class: "muted" }, `${g.score}/100`))));
    const notes = [];
    for (const cap of r.overall.caps) notes.push(h("div", { class: "note" }, `Обмеження оцінки: ${cap}`));
    if (r.overall.incomplete) notes.push(h("div", { class: "note" }, "Частину перевірок не вдалося виконати — оцінка може бути неповною."));
    if (r.stopped_early) notes.push(h("div", { class: "note" }, `Скан зупинено достроково: ${r.stop_reason || ""}`));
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

    renderFilters();
    renderFindings();

    $("#r-good").replaceChildren(...(r.good.length ? r.good.map(([name, text]) => h("li", null, text, h("span", { class: "muted" }, ` — ${name}`)))
      : [h("li", { class: "muted" }, "Немає даних.")]));
    $("#r-notchecked").replaceChildren(...(r.not_checked.length ? r.not_checked.map(([name, text]) => h("li", null, h("b", null, name), `: ${text}`))
      : [h("li", { class: "muted" }, "Усі заплановані перевірки виконано.")]));
  }

  function focusFinding(fp) {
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
        h("span", { class: "pill" }, `впевненість: ${CONF_LABEL[f.confidence] || f.confidence}`),
        h("span", { class: "pill" }, f.code)),
      h("h3", null, `${n}. ${f.title}`),
      h("div", { class: "loc" }, f.location),
      h("p", null, explanation),
      h("details", null,
        h("summary", null, "Детальніше: загроза, доказ, як виправити"),
        h("h4", null, "Чим загрожує"), h("p", null, f.impact),
        h("h4", null, "Доказ"),
        h("ul", { class: "evidence" }, ...f.evidence.map((e) => h("li", null, h("code", null, e.source), " ", e.summary))),
        h("h4", null, "Як виправити"),
        tabs, fixBox,
        h("div", { class: "chips" },
          ...cl.cwe.map((x) => h("span", { class: "pill" }, x)),
          ...cl.owasp.map((x) => h("span", { class: "pill" }, `OWASP ${x}`)),
          ...cl.asvs.map((x) => h("span", { class: "pill" }, x)),
          ...cl.attack.map((x) => h("span", { class: "pill" }, `ATT&CK ${x}`))),
        refs.length ? h("p", { class: "refs muted" }, "Докладніше: ", ...refs.flatMap((url, i) => [
          i ? ", " : null, h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, url)])) : null));
  }

  function renderFindings() {
    const r = state.result;
    const visible = r.findings
      .map((f, i) => ({ f, n: i + 1 }))
      .filter(({ f }) => state.filters.sev.has(f.severity) && state.filters.level.has(f.evidence_level));
    const box = $("#r-findings");
    if (!r.findings.length) {
      box.replaceChildren(h("div", { class: "card" }, "У межах цієї перевірки проблем не знайдено."));
    } else if (!visible.length) {
      box.replaceChildren(h("div", { class: "card muted" }, "Під вибрані фільтри знахідок немає."));
    } else {
      box.replaceChildren(...visible.map(({ f, n }) => findingCard(f, n)));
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

  async function loadHistory() {
    let items;
    try {
      items = await api("/api/reports");
    } catch (e) {
      toast(e.message);
      return;
    }
    const list = $("#h-list");
    if (!items.length) {
      $("#h-trends").replaceChildren();
      list.replaceChildren(h("div", { class: "empty" }, h("h2", null, "Перевірок ще не було"), h("p", null, "Тут з'являться всі звіти з папки reports.")));
      return;
    }
    // Тренди: оцінка в часі для кожної адреси, яку перевіряли ≥ 2 рази.
    const byTarget = new Map();
    for (const item of [...items].reverse()) {
      const key = item.targets.join(", ");
      if (item.score === null) continue;
      if (!byTarget.has(key)) byTarget.set(key, []);
      byTarget.get(key).push(item.score);
    }
    $("#h-trends").replaceChildren(...Array.from(byTarget.entries()).filter(([, s]) => s.length >= 2).map(([target, scores]) =>
      h("div", { class: "card trend" }, h("b", null, target), h("div", { class: "muted" }, `${scores[0]} → ${scores[scores.length - 1]} балів`), sparkline(scores))));

    list.replaceChildren(...items.map((item) => {
      const delta = item.previous_score !== undefined && item.score !== null && item.previous_score !== null
        ? item.score - item.previous_score : null;
      const diff = item.new !== undefined
        ? h("span", { class: "muted" }, ` · нових: ${item.new}, виправлено: ${item.fixed}`) : null;
      return h("div", { class: "card h-item" },
        h("div", { class: `grade-sm ${gradeClass(item.grade)}` }, item.grade),
        h("div", null,
          h("b", null, item.targets.join(", ")),
          h("div", { class: "meta" },
            `${fmtDate(item.started_at)} · ${MODE_LABEL[item.mode] || item.mode} · ${INTENSITY_LABEL[item.intensity] || item.intensity} · `,
            item.score === null ? "без оцінки" : `${item.score}/100`,
            delta === null || delta === 0 ? null : h("span", { class: delta > 0 ? "delta-up" : "delta-down" }, ` (${delta > 0 ? "+" : ""}${delta})`),
            diff)),
        h("div", { class: "h-actions" },
          h("button", { type: "button", onclick: () => openResult(item.scan_id) }, "Відкрити"),
          // Папку проєкту перевіряють лише на самому комп'ютері — з телефона кнопки немає.
          state.viaLan && (item.kinds || []).includes("code") ? null
            : h("button", { type: "button", class: "primary", onclick: () => retest(item.scan_id) }, "Перевірити ще раз")));
    }));
  }

  async function retest(scanId) {
    show("chat");
    addTurn({ role: "user", text: "Перевірити ще раз" });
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

  function initSettings() {
    let saved = "system";
    try { saved = localStorage.getItem(THEME_KEY) || "system"; } catch (e) { /* немає сховища */ }
    applyTheme(saved);
    $$("[data-theme-choice]").forEach((b) => b.addEventListener("click", () => {
      applyTheme(b.dataset.themeChoice);
      try { localStorage.setItem(THEME_KEY, b.dataset.themeChoice); } catch (e) { /* немає сховища */ }
    }));
    const rate = $("#rate");
    $("#remote-toggle").addEventListener("click", toggleRemote);
    $("#remote-newcode").addEventListener("click", () => remoteAction("/api/remote/code"));
    $("#quit-btn").addEventListener("click", quitApp);
    rate.addEventListener("input", () => { $("#rate-out").textContent = `${rate.value}/с`; });
    rate.addEventListener("change", async () => {
      try {
        renderSettings(await api("/api/settings", { method: "POST", body: { rate: Number(rate.value) } }));
        toast("Збережено: нові перевірки підуть з цією швидкістю.");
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
    $("#rate-out").textContent = `${s.rate}/с`;
    $("#max-rate").textContent = s.max_rate;
    $("#reports-dir").textContent = s.reports_dir;
    const rows = [
      ["Запитів на секунду на сайт", `${s.rate} (максимум ${s.max_rate})`],
      ["Одночасних з'єднань на сайт", `${s.concurrency} (максимум ${s.max_concurrency})`],
      ["Тайм-аути", `з'єднання ${s.connect_timeout} с · читання ${s.read_timeout} с · перевірка ${s.check_timeout} с`],
      ["Бюджет запитів на ціль", "швидко 40 · стандартно 100 · глибоко 300 · максимально 800"],
      ["Папка проєкту", "лише читання; назовні — лише назви й версії пакетів до OSV.dev / deps.dev і лише зі згоди"],
      ["Circuit breaker", "зупинка, якщо сайт сповільнюється або сиплеться помилками"],
      ["Методи HTTP", "лише GET, HEAD, OPTIONS — нічого не змінюю на сайті"],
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
      const details = h("details", null, h("summary", null, "Що саме буде надіслано"), h("pre", { class: "consent-text" }, c.text));
      const status = c.granted ? `дозволено ${c.granted_at ? fmtDate(c.granted_at) : ""}`
        : c.outdated ? "текст змінився — потрібна нова згода" : "не дозволено";
      const button = h("button", {
        type: "button",
        class: c.granted ? "" : "primary",
        onclick: async () => {
          try {
            renderConsents(await api(`/api/consents/${encodeURIComponent(sid)}`, { method: "POST", body: { granted: !c.granted } }));
            toast(c.granted ? "Згоду відкликано — запитів туди більше не буде." : "Згоду записано.");
          } catch (e) { toast(e.message); }
        },
      }, c.granted ? "Відкликати" : "Дозволити");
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
    if (m >= 60) return `${Math.floor(m / 60)} год ${m % 60} хв`;
    return m > 0 ? `${m} хв ${s % 60} с` : `${s} с`;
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
        h("div", null, "Контрольне число: ", h("span", { class: "pair-check" }, p.check), " — має збігатися з числом на телефоні"),
      ),
      h("div", { class: "remote-actions" },
        h("button", { type: "button", class: "primary", onclick: () => remoteAction("/api/remote/approve", { id: p.id }) }, "Дозволити"),
        h("button", { type: "button", onclick: () => remoteAction("/api/remote/deny", { id: p.id }) }, "Відхилити"),
      ),
    );
  }

  function deviceRow(d) {
    return h("div", { class: "remote-item" },
      h("div", null,
        h("b", null, d.name), ` · ${d.ip}`,
        h("div", { class: "muted small" }, `діє ще ${fmtLeft(d.expires_in_s)} · остання активність ${fmtLeft(d.last_seen_s)} тому`),
      ),
      h("div", { class: "remote-actions" },
        h("button", { type: "button", onclick: () => remoteAction("/api/remote/revoke", { id: d.id }) }, "Відключити"),
      ),
    );
  }

  function renderRemote(r) {
    clearTimeout(remote.timer);
    const toggle = $("#remote-toggle");
    toggle.dataset.on = r.enabled ? "1" : "0";
    toggle.textContent = r.enabled ? "Вимкнути" : "Увімкнути";
    toggle.className = r.enabled ? "danger" : "primary";
    toggle.disabled = !r.enabled && (!r.available || r.container);
    $("#remote-warning").textContent = r.warning;
    const lim = r.limits;
    $("#remote-limits").textContent = `Кожен пристрій підтверджуєте окремо, його токен діє ${lim.device_hours} год. ` +
      `Доступ вимикається сам після ${lim.idle_minutes} хв без активності або через ${lim.max_hours} год. ` +
      `Не більше ${lim.max_devices} пристроїв. З телефона не можна додавати дозволи, змінювати налаштування чи підтверджувати «це моя мережа».`;
    let why = "";
    if (r.container) why = "У контейнері Docker доступ з телефона недоступний: адреса контейнера — не ваша домашня мережа.";
    else if (!r.available && !r.enabled) why = "Не бачу домашньої мережі: потрібне підключення Wi-Fi або кабелем з приватною адресою (192.168.x.x, 10.x.x.x).";
    else if (!r.enabled && r.off_reason) why = `Доступ вимкнено: ${r.off_reason}.`;
    $("#remote-status").textContent = why;
    $("#remote-status").hidden = !why;
    $("#remote-on").hidden = !r.enabled;
    const pending = r.pending || [];
    $("#nav-remote").hidden = pending.length === 0;
    if (r.enabled) {
      $("#remote-url").textContent = r.url;
      $("#remote-code").textContent = r.code ? `${r.code.slice(0, 3)} ${r.code.slice(3)}` : "— — —";
      $("#remote-code-ttl").textContent = r.code ? `діє ще ${fmtLeft(r.code_expires_in_s)}` : "код використано або він застарів — створіть новий";
      $("#remote-pending").replaceChildren(...pending.map(pendingRow));
      const devices = r.devices || [];
      $("#remote-devices").replaceChildren(...(devices.length ? devices.map(deviceRow) : [h("p", { class: "muted" }, "Поки жодного.")]));
      $("#remote-autooff").textContent = `Вимкнеться автоматично через ${fmtLeft(r.auto_off_in_s)}.`;
      if (pending.length > remote.pendingSeen) toast(`«${pending[pending.length - 1].name}» просить доступ — підтвердіть у Налаштуваннях.`);
      remote.timer = setTimeout(loadRemote, 3000);
    }
    remote.pendingSeen = pending.length;
  }

  async function quitApp() {
    if (!confirm("Закрити varta? Запущені перевірки буде зупинено.")) return;
    try {
      await api("/api/quit", { method: "POST" });
      document.body.replaceChildren(h("div", { class: "locked" },
        h("div", { class: "card" }, h("h2", null, "varta закрито"), h("p", null, "Цю вкладку можна закрити."))));
    } catch (e) { toast(e.message); }
  }

  function applyPhoneMode(device) {
    document.body.classList.add("via-lan");
    const banner = $("#phone-banner");
    banner.textContent = `Телефон${device ? ` «${device}»` : ""}: дозволи й налаштування змінюються лише на комп'ютері.`;
    banner.hidden = false;
    $("#nav-where").textContent = "Підключено з телефона в домашній мережі. Зв'язок без шифрування — лише вдома.";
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
      toast("Лист скопійовано — вставте його у свою пошту.");
    } catch (e) {
      $("#wz-body").select(); // запасний варіант: виділити, щоб скопіювати вручну
      toast("Не вдалося скопіювати автоматично — текст виділено, натисніть Ctrl+C.");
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
        h("span", { class: "pill" }, `${a.kind} · ${a.size < 1024 ? `${a.size} Б` : `${Math.round(a.size / 1024)} КБ`}`),
      ),
      h("p", { class: "muted" }, "Це підказки, а не гарантія: справжність листа програма перевірити не може."),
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
    if (!file && !text) { toast("Вставте текст відповіді або додайте файл."); return; }
    try {
      wizard.evidence = file
        ? { name: file.name, data_b64: toBase64(await file.arrayBuffer()) }
        : { text };
      const targets = currentTargets();
      if (!targets.length) { toast("Спершу вкажіть цілі на кроці 1."); return; }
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
    if (!wizard.evidence) { toast("Додайте відповідь власника на кроці 2."); wizardStep(2); return; }
    if (!f.user_attested.checked) { toast("Підтвердіть, що дозвіл справді від власника."); return; }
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
      toast(`Дозвіл ${permit.id} збережено: діє ${permit.valid_from} – ${permit.valid_to}.`);
      loadPermits();
    } catch (e) {
      toast(e.message);
    }
  }

  async function revokePermit(permit) {
    // Відкликання незворотне, тому питаємо підтвердження.
    if (!confirm(`Відкликати дозвіл ${permit.id} (${permit.targets.join(", ")})? Активні запити за ним припиняться одразу, навіть у запущеному скані.`)) return;
    try {
      await api(`/api/permits/${encodeURIComponent(permit.id)}/revoke`, { method: "POST", body: { reason: "відкликано в інтерфейсі" } });
      toast(`Дозвіл ${permit.id} відкликано.`);
      loadPermits();
    } catch (e) {
      toast(e.message);
    }
  }

  function permitCard(p) {
    const excluded = [...p.excluded_hosts, ...p.excluded_paths];
    const rows = [
      ["Хто дозволив", p.grantor_display + (p.organization ? `, ${p.organization}` : "")],
      ["Хто перевіряє", p.requested_by],
      ["Інтенсивність до", INTENSITY_LABEL[p.max_intensity] || p.max_intensity],
      ["Виключення", excluded.length ? excluded.join(", ") : "немає"],
      ["Екстрена зупинка", p.emergency_contact],
      ["Доказ", `${p.evidence.strength_label} · ${p.evidence.kind}${p.evidence.original_name ? ` · ${p.evidence.original_name}` : ""}`],
      ["SHA-256 доказу", p.evidence.sha256],
      ["SHA-256 запису", p.record_sha256],
    ];
    if (p.revoked_at) rows.push(["Відкликано", fmtDate(p.revoked_at)]);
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
        canRevoke ? h("button", { type: "button", class: "danger", onclick: () => revokePermit(p) }, "Відкликати") : null,
      ),
      h("details", null,
        h("summary", null, "Подробиці"),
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
          h("h3", null, "Дозволів ще немає"),
          h("p", null, "Тому перевірки чужих сайтів зараз пасивні: я бачу лише те, що бачить будь-який відвідувач."),
          h("p", { class: "muted" }, "Натисніть «Додати дозвіл»: програма складе лист-запит власнику, а його відповідь стане доказом."),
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
    $$(".nav nav button").forEach((b) => b.addEventListener("click", () => show(b.dataset.screen)));
    $("#stop-btn").addEventListener("click", stopScan);
    $("#open-html").addEventListener("click", openHtmlReport);
    $("#dl-json").addEventListener("click", downloadJson);
    $("#dl-sbom").addEventListener("click", downloadSbom);
    if (!token) { showLocked(); return; }
    let initial;
    try {
      initial = await api("/api/state");
    } catch (e) {
      return;
    }
    state.viaLan = Boolean(initial.via_lan);
    if (state.viaLan) applyPhoneMode(initial.device);
    $("#quit-row").hidden = !initial.can_quit;
    // Вікно програми: серцебиття, щоб після закриття вікна застосунок зупинив сервер.
    if (initial.heartbeat) {
      const beat = () => api("/api/heartbeat", { method: "POST" }).catch(() => {});
      beat();
      setInterval(beat, 2000);
    }
    if (!state.viaLan && initial.remote && initial.remote.enabled) loadRemote();
    $("#version").textContent = `версія ${initial.version}`;
    state.lastScanId = initial.last_scan_id;
    const history = initial.history || [];
    history.forEach((turn, i) => addTurn(turn, { interactive: i === history.length - 1 }));
    updateQuickStart();
    if (initial.job && !initial.job.done) watchJob(initial.job.id);
    if (!ON_PHONE) $("#chat-input").focus();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
