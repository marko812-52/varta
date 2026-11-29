/*
 * main.js — уся поведінка сторінки. Без бібліотек.
 *
 * Принципи:
 *   - сторінка читається й без JS (статичний HTML), а JS лише додає анімації та інтерактив;
 *   - prefers-reduced-motion → жодного друку, лічильників і автопрогравання: одразу кінцевий стан;
 *   - дані з sample-data.js вставляються лише через textContent (не innerHTML) — так навіть
 *     зіпсований файл даних не зможе вставити в сторінку розмітку чи скрипт;
 *   - жодних вбудованих стилів у розмітці: змінні CSS ставимо через style.setProperty (CSSOM),
 *     це дозволяє сувора CSP style-src 'self'.
 */
(function () {
  "use strict";

  const CONFIG = window.SA_CONFIG || { features: {}, statusLabels: {}, release: {}, facts: {} };
  const SAMPLE = window.SA_SAMPLE || null;
  const root = document.documentElement;
  const motionQuery = window.matchMedia("(prefers-reduced-motion: reduce)");
  const reducedMotion = () => motionQuery.matches;
  const fmt = new Intl.NumberFormat("uk-UA");

  // ---------- Дрібні помічники ----------

  /** Створити елемент з класом і текстом (лише textContent — без HTML). */
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  /** Викликати fn один раз, коли елемент уперше з'явиться на екрані. */
  function onceVisible(target, fn, options) {
    if (!target) return;
    if (!("IntersectionObserver" in window)) {
      fn(target);
      return;
    }
    const io = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          io.unobserve(entry.target);
          fn(entry.target);
        }
      });
    }, options || { threshold: 0.2 });
    io.observe(target);
  }

  const EVIDENCE_LABELS = { detected: "Виявлено", confirmed: "Підтверджено", proven: "Доведено" };
  const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
  const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

  // ---------- 1. Статуси можливостей (з status.js) ----------

  // note — необов'язкове застереження з status.js: «Доступно (ще не перевірено…)».
  function badge(status, note) {
    const label = CONFIG.statusLabels[status] || status;
    const node = el("span", "badge", note ? `${label} (${note})` : label);
    node.dataset.status = status;
    if (note) node.classList.add("badge-long"); // довгий підпис може переноситись на телефоні
    return node;
  }

  function renderStatuses() {
    document.querySelectorAll("[data-feature]").forEach((node) => {
      const key = node.dataset.feature;
      const feature = CONFIG.features[key];
      if (!feature) {
        console.warn(`status.js: немає можливості «${key}»`);
        return;
      }
      node.dataset.status = feature.status;
      // Значок уже є в статичному HTML (видно й без JS) — замінюємо, щоб не дублювати.
      const fresh = badge(feature.status, feature.note);
      const old = node.querySelector(":scope > .badge");
      if (old) old.replaceWith(fresh);
      else node.append(" ", fresh);
    });

    // Легенда в герої: три значки замість тексту «доступно, скоро чи пізніше».
    const legend = document.querySelector("[data-legend]");
    if (legend) {
      legend.replaceChildren(badge("available"), badge("soon"), badge("later"));
    }

    // Блок «Стан можливостей»: три колонки, порядок — як у status.js.
    const roadmap = document.querySelector("[data-roadmap]");
    if (roadmap) {
      const cols = el("div", "roadmap-cols");
      ["available", "soon", "later"].forEach((status) => {
        const items = Object.values(CONFIG.features).filter((f) => f.status === status);
        if (!items.length) return;
        const col = el("div", "roadmap-col");
        const head = el("p", "roadmap-head");
        head.append(badge(status), el("span", "roadmap-count", items.length));
        const list = el("ul");
        items.forEach((f) => {
          const li = el("li", null, f.title);
          if (f.note) li.append(" ", el("span", "roadmap-note", `(${f.note})`));
          list.append(li);
        });
        col.append(head, list);
        cols.append(col);
      });
      roadmap.append(cols);
    }
  }

  // ---------- 2. Реліз і цифри ----------

  function renderRelease() {
    const rel = CONFIG.release || {};
    // Статичний HTML уже містить опублікований реліз; якщо published: false — ховаємо кнопки.
    if (!rel.published) {
      document.querySelectorAll("[data-release-link]").forEach((n) => (n.hidden = true));
      return;
    }
    document.querySelectorAll("[data-release-pending]").forEach((n) => (n.hidden = true));
    document.querySelectorAll("[data-release-link]").forEach((link) => {
      const url = rel[link.dataset.releaseLink];
      // Лише https-адреси: навіть помилка в status.js не дасть вставити javascript:-посилання.
      if (typeof url === "string" && /^https:\/\//.test(url)) {
        link.href = url;
        link.hidden = false;
      }
    });
  }

  function renderFacts() {
    document.querySelectorAll("[data-fact]").forEach((node) => {
      const value = (CONFIG.facts || {})[node.dataset.fact];
      if (typeof value === "number") {
        node.dataset.to = String(value);
        node.textContent = fmt.format(value);
      }
    });
  }

  // ---------- 3. Тема ----------

  function initTheme() {
    const button = document.querySelector("[data-theme-toggle]");
    const meta = document.querySelector('meta[name="theme-color"]');
    if (!button) return;

    const sync = () => {
      const light = root.dataset.theme === "light";
      button.setAttribute("aria-pressed", String(light));
      if (meta) meta.content = light ? "#f7f7f5" : "#0b0d12";
    };
    sync();

    button.addEventListener("click", () => {
      const next = root.dataset.theme === "light" ? "dark" : "light";
      const apply = () => {
        root.dataset.theme = next;
        sync();
      };
      try {
        localStorage.setItem("sa-theme", next);
      } catch (e) {
        /* сховище недоступне — тема діятиме до перезавантаження */
      }

      // Нова тема «розкривається» колом від кнопки (View Transitions API), якщо браузер уміє
      // і людина не просила менше руху. Інакше — миттєва зміна.
      if (!document.startViewTransition || reducedMotion()) {
        apply();
        return;
      }
      const rect = button.getBoundingClientRect();
      const x = rect.left + rect.width / 2;
      const y = rect.top + rect.height / 2;
      const radius = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
      const transition = document.startViewTransition(apply);
      transition.ready.then(() => {
        root.animate(
          { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${radius}px at ${x}px ${y}px)`] },
          { duration: 550, easing: "cubic-bezier(0.2, 0.7, 0.2, 1)", pseudoElement: "::view-transition-new(root)" }
        );
      }).catch(() => {
        // Швидке подвійне натискання: новий перехід скасовує попередній (AbortError).
        // Тема все одно змінюється (apply виконується), тож це не помилка — просто без анімації.
      });
    });
  }

  // ---------- 4. Шапка й навігація ----------

  function initHeader() {
    const header = document.querySelector("[data-header]");
    const toggle = document.querySelector("[data-nav-toggle]");
    const list = document.querySelector("[data-nav-list]");

    // Напівпрозоре тло шапки після початку прокручування.
    let ticking = false;
    const update = () => {
      header.classList.toggle("is-scrolled", window.scrollY > 8);
      ticking = false;
    };
    window.addEventListener(
      "scroll",
      () => {
        if (!ticking) {
          ticking = true;
          requestAnimationFrame(update);
        }
      },
      { passive: true }
    );
    // Не синхронно: читання scrollY одразу після змін DOM змусило б браузер перерахувати
    // розмітку всієї сторінки посеред запуску (forced reflow). У rAF — разом із першим кадром.
    requestAnimationFrame(update);

    // Мобільне меню.
    const setOpen = (open) => {
      toggle.setAttribute("aria-expanded", String(open));
      list.classList.toggle("is-open", open);
    };
    toggle.addEventListener("click", () => setOpen(toggle.getAttribute("aria-expanded") !== "true"));
    list.addEventListener("click", (event) => {
      if (event.target.closest("a")) setOpen(false);
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && toggle.getAttribute("aria-expanded") === "true") {
        setOpen(false);
        toggle.focus();
      }
    });
    document.addEventListener("click", (event) => {
      if (!event.target.closest(".nav")) setOpen(false);
    });

    // Підсвітити пункт меню розділу, який зараз посередині екрана.
    if (!("IntersectionObserver" in window)) return;
    const links = new Map();
    list.querySelectorAll('a[href^="#"]').forEach((a) => links.set(a.getAttribute("href").slice(1), a));
    const clear = () =>
      links.forEach((a) => {
        a.classList.remove("is-active");
        a.removeAttribute("aria-current");
      });
    const spy = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          clear();
          const link = links.get(entry.target.id); // для героя (#top) пункту немає — лише очищаємо
          if (link) {
            link.classList.add("is-active");
            link.setAttribute("aria-current", "true");
          }
        });
      },
      { rootMargin: "-45% 0px -50% 0px" }
    );
    ["top", ...links.keys()].forEach((id) => {
      const section = document.getElementById(id);
      if (section) spy.observe(section);
    });
  }

  // ---------- 5. Поява секцій при прокручуванні ----------

  function initReveal() {
    const targets = document.querySelectorAll(".reveal, [data-steps]");
    if (reducedMotion() || !("IntersectionObserver" in window)) {
      targets.forEach((t) => t.classList.add("is-visible"));
      return;
    }
    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            io.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12, rootMargin: "0px 0px -6% 0px" }
    );
    targets.forEach((t) => io.observe(t));
  }

  // ---------- 6. Лічильники ----------

  function animateNumber(node, from, to, duration, onDone) {
    const start = performance.now();
    const ease = (t) => 1 - Math.pow(1 - t, 3); // easeOutCubic: швидко на початку, м'яко в кінці
    const frame = (now) => {
      const t = Math.min(1, (now - start) / duration);
      node.textContent = fmt.format(Math.round(from + (to - from) * ease(t)));
      if (t < 1) requestAnimationFrame(frame);
      else if (onDone) onDone();
    };
    requestAnimationFrame(frame);
  }

  function initCounters() {
    document.querySelectorAll("[data-counter]").forEach((node) => {
      const to = Number(node.dataset.to);
      if (!Number.isFinite(to)) return;
      // Читачі екрана отримують кінцеве число одразу; анімоване — лише для очей.
      const sr = el("span", "sr-only", fmt.format(to));
      node.after(sr);
      node.setAttribute("aria-hidden", "true");
      if (reducedMotion()) return;
      node.textContent = "0";
      onceVisible(node, () => animateNumber(node, 0, to, 1400), { threshold: 0.6 });
    });
  }

  // ---------- 7. Жива стрічка перевірки ----------

  function initFeed() {
    const list = document.querySelector("[data-feed]");
    const feed = list && list.closest(".feed");
    const toggle = document.querySelector("[data-feed-toggle]");
    const toggleLabel = document.querySelector("[data-feed-toggle-label]");
    if (!list || reducedMotion()) return; // без руху — список показується повністю, як у HTML

    // Кожен рядок ділимо на «надруковано» + «ще ні». Ненадрукована частина прозора, але займає
    // своє місце: висота стрічки не змінюється, і читач екрана бачить повний текст.
    const lines = Array.from(list.children).map((li) => {
      const text = li.querySelector(".fl-text");
      const full = text.textContent;
      const done = el("span", "typed-done");
      const rest = el("span", "typed-rest", full);
      text.replaceChildren(done, rest);
      return { li, full, done, rest };
    });

    let index = 0;
    let chars = 0;
    let timer = null;
    let paused = false;
    let visible = true;

    const setTyped = (line, n) => {
      line.done.textContent = line.full.slice(0, n);
      line.rest.textContent = line.full.slice(n);
    };

    const reset = () => {
      lines.forEach((line) => {
        line.li.classList.remove("is-typing");
        line.li.classList.add("is-pending");
        setTyped(line, 0);
      });
      index = 0;
      chars = 0;
    };

    // Один «такт» стрічки: надрукувати ще кілька символів або перейти до наступного рядка.
    const step = () => {
      timer = null;
      if (paused || !visible) return;
      const line = lines[index];
      if (!line) {
        // Усе надруковано: пауза, плавне згасання й повтор.
        timer = setTimeout(() => {
          feed.classList.add("is-resetting");
          timer = setTimeout(() => {
            reset();
            feed.classList.remove("is-resetting");
            schedule(500);
          }, 450);
        }, 6000);
        return;
      }
      if (chars === 0) {
        line.li.classList.remove("is-pending");
        line.li.classList.add("is-typing");
      }
      const isCommand = line.li.classList.contains("fl-cmd");
      chars = Math.min(line.full.length, chars + (isCommand ? 1 : 3));
      setTyped(line, chars);
      if (chars < line.full.length) {
        schedule(isCommand ? 38 : 16);
      } else {
        line.li.classList.remove("is-typing");
        index += 1;
        chars = 0;
        schedule(isCommand ? 520 : 300);
      }
    };

    const schedule = (ms) => {
      clearTimeout(timer);
      timer = setTimeout(step, ms);
    };

    // Кнопка «Пауза» — вимога WCAG 2.2.2 для руху, що триває довше 5 секунд.
    toggle.hidden = false;
    toggle.addEventListener("click", () => {
      paused = !paused;
      toggle.classList.toggle("is-paused", paused);
      toggleLabel.textContent = paused ? "Продовжити" : "Пауза";
      if (!paused) schedule(120);
    });

    // Не витрачаємо ресурси, коли стрічки не видно або вкладка у фоні.
    if ("IntersectionObserver" in window) {
      new IntersectionObserver((entries) => {
        visible = entries[0].isIntersecting;
        if (visible && !timer) schedule(200);
      }).observe(feed);
    }
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && !timer) schedule(200);
    });

    reset();
    schedule(700);
  }

  // ---------- 8. Зразок звіту: підсумок ----------

  function renderSummary() {
    if (!SAMPLE) return;
    const q = (name) => document.querySelector(`[data-sample="${name}"]`);
    q("grade").textContent = SAMPLE.grade;
    q("score").textContent = SAMPLE.score;
    q("target").textContent = SAMPLE.target;
    q("caps").textContent = SAMPLE.caps.length ? SAMPLE.caps.join("; ") : "";

    // Смуги за серйозністю: ширина відносно найбільшої групи.
    const bars = q("severity");
    const max = Math.max(...SEVERITY_ORDER.map((s) => SAMPLE.severity[s] || 0), 1);
    SEVERITY_ORDER.forEach((sev) => {
      const count = SAMPLE.severity[sev] || 0;
      const row = el("div", "sev-row");
      row.setAttribute("role", "listitem");
      const label = el("span", "sev", cap(sev));
      label.dataset.sev = sev;
      const track = el("span", "sev-track");
      track.setAttribute("aria-hidden", "true");
      const fill = el("span", "sev-fill");
      fill.style.setProperty("--w", String(count / max));
      track.append(fill);
      row.append(label, track, el("span", "sev-count", count));
      bars.append(row);
    });
    onceVisible(bars, () => bars.classList.add("is-visible"), { threshold: 0.4 });

    const evidence = ["proven", "confirmed", "detected"]
      .map((lvl) => `${EVIDENCE_LABELS[lvl]} ${SAMPLE.evidence[lvl] || 0}`)
      .join(" · ");
    const meta = [
      ["Режим", `${SAMPLE.mode}, ${SAMPLE.intensity}`],
      ["Підстава", SAMPLE.basis],
      ["Запитів", `${SAMPLE.requests} з ${SAMPLE.budget}`],
      ["Тривалість", `${fmt.format(SAMPLE.duration_s)} с`],
      ["Знахідок", `${SAMPLE.total}: ${evidence}`],
      ["Звіт", `varta ${SAMPLE.version}, ${SAMPLE.date}`],
    ];
    const dl = q("meta");
    meta.forEach(([k, v]) => dl.append(el("dt", null, k), el("dd", null, v)));

    const pri = q("priorities");
    SAMPLE.priorities.forEach((title) => pri.append(el("li", null, title)));
  }

  // ---------- 9. Сегментований перемикач з «повзунком» ----------

  /** Додає під вибрану radio-опцію плашку, що плавно переїжджає між опціями. */
  function initThumb(options) {
    const thumb = el("span", "seg-thumb");
    thumb.setAttribute("aria-hidden", "true");
    options.prepend(thumb);
    let shown = false; // чи перемикач уже був на екрані й «повзунок» поставлено
    const place = () => {
      const checked = options.querySelector("input:checked");
      if (!checked) return;
      if (!shown) {
        // Перше розміщення — без анімації, і лише тепер ховаємо звичайну підкладку
        // вибраної опції (до того вона видна, тож вибраний пункт ніколи не «зникає»).
        shown = true;
        thumb.classList.add("no-anim");
        options.classList.add("has-thumb");
        requestAnimationFrame(() => requestAnimationFrame(() => thumb.classList.remove("no-anim")));
      }
      // Позиція відносно всього перемикача (offsetLeft тут не годиться: він рахується від
      // найближчого позиціонованого предка, тобто від самої опції, і завжди дорівнює 0).
      const span = checked.nextElementSibling;
      const box = options.getBoundingClientRect();
      const r = span.getBoundingClientRect();
      thumb.style.setProperty("--tw", `${r.width}px`);
      thumb.style.setProperty("--th", `${r.height}px`);
      thumb.style.setProperty("--tx", `${r.left - box.left - options.clientLeft}px`);
      thumb.style.setProperty("--ty", `${r.top - box.top - options.clientTop}px`);
    };
    // Вимірюємо лише перемикач, який уже на екрані. Розділ нижче екрана браузер ще не
    // розраховував (content-visibility: auto), і getBoundingClientRect змусив би його
    // розрахувати весь розділ посеред завантаження — це був окремий довгий таск у Lighthouse.
    const placeIfShown = () => shown && place();
    options.addEventListener("change", place);
    window.addEventListener("resize", placeIfShown, { passive: true });
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(placeIfShown);
    onceVisible(options, place, { threshold: 0 });
    return place;
  }

  // ---------- 10. Інтерактивна картка знахідки ----------

  const SHORT_NAMES = {
    "WEB-SQLI-ERROR": "SQL-ін'єкція",
    "WEB-XSS-REFLECTED": "Відбитий XSS",
    "WEB-EXPOSED-SECRET-FILE": "Файл .env",
  };

  function initFinding() {
    const card = document.querySelector("[data-finding]");
    if (!card || !SAMPLE || !SAMPLE.findings.length) return;
    const optionsBox = card.querySelector("[data-finding-options]");
    const title = card.querySelector("[data-finding-title]");
    const tags = card.querySelector("[data-finding-tags]");
    const body = card.querySelector("[data-finding-body]");
    const more = card.querySelector("[data-finding-more]");
    const levelBox = card.querySelector(".seg-levels .seg-options");

    // Перемикач знахідок: справжні radio, тож стрілки на клавіатурі працюють самі.
    SAMPLE.findings.forEach((f, i) => {
      const label = el("label", "seg-opt");
      const input = document.createElement("input");
      input.type = "radio";
      input.name = "finding";
      input.value = String(i);
      input.checked = i === 0;
      label.append(input, el("span", null, SHORT_NAMES[f.code] || f.title));
      optionsBox.append(label);
    });

    const current = () => {
      const fi = Number(card.querySelector('input[name="finding"]:checked').value);
      const level = card.querySelector('input[name="level"]:checked').value;
      return { f: SAMPLE.findings[fi], level };
    };

    const renderStatic = (f) => {
      title.textContent = f.title;
      const sev = el("span", "sev", `${cap(f.severity)}${f.cvss ? ` · CVSS ${f.cvss}` : ""}`);
      sev.dataset.sev = f.severity;
      const ev = el("span", f.evidence_level === "proven" ? "ev ev-proven" : "ev", EVIDENCE_LABELS[f.evidence_level]);
      tags.replaceChildren(sev, ev, el("span", null, `впевненість: ${f.confidence}`), el("code", null, f.location));

      const blocks = [];
      const impact = el("div");
      impact.append(el("h4", null, "Чим загрожує"), el("p", null, f.impact));
      blocks.push(impact);

      const fix = el("div");
      fix.append(el("h4", null, "Як виправити"), el("p", null, f.fix));
      if (f.fix_code) {
        fix.append(el("span", "code-label", f.fix_platform));
        const pre = el("pre", "code");
        pre.tabIndex = 0;
        pre.setAttribute("aria-label", `Приклад виправлення: ${f.fix_platform}`);
        pre.append(el("code", null, f.fix_code));
        fix.append(pre);
      }
      blocks.push(fix);

      const evidence = el("div");
      const list = el("ul");
      f.evidence.forEach((e) => list.append(el("li", null, e)));
      evidence.append(el("h4", null, "Докази"), list);
      blocks.push(evidence);

      const cls = el("div");
      const chips = el("p", "class-chips");
      f.classification.forEach((c) => chips.append(el("span", "chip", c)));
      cls.append(el("h4", null, "Класифікація"), chips);
      if (f.vector) cls.append(el("p", "muted small", f.vector));
      blocks.push(cls);

      more.replaceChildren(...blocks);
    };

    let swapTimer = null;
    const renderText = (animate) => {
      const { f, level } = current();
      const apply = () => body.replaceChildren(el("p", null, f.levels[level]));
      if (!animate || reducedMotion()) {
        apply();
        return;
      }
      // Коротке згасання → новий текст → поява.
      clearTimeout(swapTimer);
      body.classList.add("is-swapping");
      swapTimer = setTimeout(() => {
        apply();
        body.classList.remove("is-swapping");
      }, 170);
    };

    renderStatic(current().f);
    renderText(false);

    optionsBox.addEventListener("change", () => {
      renderStatic(current().f);
      renderText(true);
    });
    levelBox.addEventListener("change", () => renderText(true));

    initThumb(optionsBox);
    initThumb(levelBox);
  }

  // ---------- 11. Кільцевий індикатор: від F до A ----------

  function initSim() {
    const box = document.querySelector("[data-sim]");
    if (!box || !SAMPLE || !SAMPLE.steps.length) return;
    const steps = SAMPLE.steps;
    const ring = box.querySelector("[data-ring-value]");
    const ticks = box.querySelector("[data-ring-ticks]");
    const letter = box.querySelector("[data-ring-letter]");
    const scoreNode = box.querySelector("[data-ring-score]");
    const list = box.querySelector("[data-sim-steps]");
    const status = box.querySelector("[data-sim-status]");
    const playBtn = box.querySelector("[data-sim-play]");
    const playLabel = box.querySelector("[data-sim-play-label]");
    const prevBtn = box.querySelector("[data-sim-prev]");
    const nextBtn = box.querySelector("[data-sim-next]");
    const scale = box.querySelectorAll("[data-scale]");

    const R = 52;
    const C = 2 * Math.PI * R; // довжина кола: dashoffset = C означає «порожньо», 0 — «повне»
    ring.setAttribute("stroke-dasharray", C.toFixed(2));
    ring.setAttribute("stroke-dashoffset", C.toFixed(2));

    // Поділки на межах літер (50, 60, 70, 80, 90) — «прорізи» в кільці.
    const NS = "http://www.w3.org/2000/svg";
    [50, 60, 70, 80, 90].forEach((score) => {
      const angle = (score / 100) * 2 * Math.PI - Math.PI / 2;
      const line = document.createElementNS(NS, "line");
      line.setAttribute("x1", (60 + 46.5 * Math.cos(angle)).toFixed(2));
      line.setAttribute("y1", (60 + 46.5 * Math.sin(angle)).toFixed(2));
      line.setAttribute("x2", (60 + 57.5 * Math.cos(angle)).toFixed(2));
      line.setAttribute("y2", (60 + 57.5 * Math.sin(angle)).toFixed(2));
      ticks.append(line);
    });

    // Список кроків — кнопки, щоб можна було перейти до будь-якого.
    const buttons = steps.map((s, i) => {
      const li = el("li");
      const b = el("button", "sim-step");
      b.type = "button";
      const fixed = i === 0 ? "початок" : `−${s.fixed}`;
      b.append(
        el("span", "sim-step-n", i),
        el("span", null, s.label),
        el("span", "sim-step-grade", `${fixed} · ${s.grade} ${s.score}`)
      );
      b.setAttribute("aria-label", `${s.label}: оцінка ${s.grade}, ${s.score} зі 100`);
      b.addEventListener("click", () => {
        stopPlay();
        go(i, true);
      });
      li.append(b);
      list.append(li);
      return b;
    });

    let index = -1;
    let shownScore = 0;
    let playTimer = null;

    function go(i, announce) {
      const s = steps[i];
      const prev = index >= 0 ? steps[index] : null;
      index = i;

      ring.setAttribute("stroke-dashoffset", (C * (1 - s.score / 100)).toFixed(2));
      ring.style.setProperty("opacity", s.score > 0 ? "1" : "0"); // при 0 круглий кінець лінії дав би «крапку»

      if (!prev || prev.grade !== s.grade) {
        letter.textContent = s.grade;
        // Анімація лише при зміні оцінки, не при першому показі (тоді offsetWidth нижче
        // примусово перерахував би розмітку всієї сторінки під час запуску).
        if (prev && !reducedMotion()) {
          letter.classList.remove("is-changing");
          void letter.offsetWidth; // перезапуск CSS-анімації
          letter.classList.add("is-changing");
        }
      }
      if (reducedMotion()) scoreNode.textContent = s.score;
      else animateNumber(scoreNode, shownScore, s.score, 900);
      shownScore = s.score;

      scale.forEach((n) => n.classList.toggle("is-active", n.dataset.scale === s.grade));
      buttons.forEach((b, j) => {
        if (j === i) b.setAttribute("aria-current", "step");
        else b.removeAttribute("aria-current");
        b.classList.toggle("is-done", j <= i);
      });

      // Оголошуємо зміну лише тоді, коли її викликала людина (не автопрогравання).
      status.setAttribute("aria-live", announce ? "polite" : "off");
      const text = el("span", null, `Крок ${i} з ${steps.length - 1}: ${s.score}/100, оцінка ${s.grade} — ${s.reason}.`);
      const pen = el("span", "pen", s.penalties.length ? `Штрафи: ${s.penalties.join(" · ")}` : "Штрафів немає.");
      status.replaceChildren(text, pen);

      prevBtn.disabled = i === 0;
      nextBtn.disabled = i === steps.length - 1;
      if (!playTimer) playLabel.textContent = i === steps.length - 1 ? "Спочатку" : "Програти";
    }

    function stopPlay() {
      clearInterval(playTimer);
      playTimer = null;
      playBtn.classList.remove("is-playing");
      playLabel.textContent = index === steps.length - 1 ? "Спочатку" : "Програти";
    }

    function play(announce) {
      if (index === steps.length - 1) go(0, announce);
      playLabel.textContent = "Пауза";
      playBtn.classList.add("is-playing");
      playTimer = setInterval(() => {
        if (index >= steps.length - 1) {
          stopPlay();
          return;
        }
        go(index + 1, announce);
        if (index >= steps.length - 1) stopPlay();
      }, 1700);
    }

    playBtn.addEventListener("click", () => {
      if (playTimer) stopPlay();
      else play(true);
    });
    prevBtn.addEventListener("click", () => {
      stopPlay();
      if (index > 0) go(index - 1, true);
    });
    nextBtn.addEventListener("click", () => {
      stopPlay();
      if (index < steps.length - 1) go(index + 1, true);
    });

    go(0, false);
    // Один раз програємо F → A, коли кільце з'являється на екрані (якщо рух дозволено).
    // Стежимо саме за кільцем, а не за всією карткою: на телефоні картка вища за екран,
    // і умову «видно наполовину» вона не виконала б ніколи.
    if (!reducedMotion()) {
      const autoplay = () => setTimeout(() => !playTimer && index === 0 && play(false), 600);
      onceVisible(ring.closest("svg") || box, autoplay, { threshold: 0.6 });
    }
  }

  // ---------- 12. Вкладки з кодом ----------

  function initTabs() {
    document.querySelectorAll("[data-tabs]").forEach((box) => {
      const tabs = Array.from(box.querySelectorAll('[role="tab"]'));
      const select = (tab) => {
        tabs.forEach((t) => {
          const on = t === tab;
          t.setAttribute("aria-selected", String(on));
          t.tabIndex = on ? 0 : -1;
          document.getElementById(t.getAttribute("aria-controls")).hidden = !on;
        });
      };
      tabs.forEach((tab, i) => {
        tab.addEventListener("click", () => select(tab));
        // Стрілки ←/→ між вкладками, як радить WAI-ARIA для tablist.
        tab.addEventListener("keydown", (event) => {
          let next = null;
          if (event.key === "ArrowRight") next = tabs[(i + 1) % tabs.length];
          if (event.key === "ArrowLeft") next = tabs[(i - 1 + tabs.length) % tabs.length];
          if (event.key === "Home") next = tabs[0];
          if (event.key === "End") next = tabs[tabs.length - 1];
          if (next) {
            event.preventDefault();
            select(next);
            next.focus();
          }
        });
      });
    });
  }

  // ---------- 13. Копіювання команд ----------

  function initCopy() {
    const live = el("p", "sr-only");
    live.setAttribute("aria-live", "polite");
    document.body.append(live);

    document.querySelectorAll("[data-copy]").forEach((button) => {
      button.addEventListener("click", async () => {
        const text = button.closest("[data-copy-wrap]").querySelector("code").textContent;
        try {
          await navigator.clipboard.writeText(text);
        } catch (e) {
          // Буфер обміну недоступний (наприклад, сторінка не по HTTPS) — виділяємо текст,
          // щоб людина скопіювала сама.
          const range = document.createRange();
          range.selectNodeContents(button.closest("[data-copy-wrap]").querySelector("code"));
          const sel = window.getSelection();
          sel.removeAllRanges();
          sel.addRange(range);
          live.textContent = "Команду виділено — натисніть Ctrl+C";
          return;
        }
        button.classList.add("is-copied");
        live.textContent = "Команду скопійовано";
        setTimeout(() => {
          button.classList.remove("is-copied");
          live.textContent = "";
        }, 1600);
      });
    });
  }

  // ---------- 14. «Прожектор» на картках за курсором ----------

  function initSpotlight() {
    if (!window.matchMedia("(hover: hover) and (pointer: fine)").matches) return;
    document.addEventListener(
      "pointermove",
      (event) => {
        const card = event.target.closest && event.target.closest(".card");
        if (!card) return;
        const rect = card.getBoundingClientRect();
        card.style.setProperty("--mx", `${event.clientX - rect.left}px`);
        card.style.setProperty("--my", `${event.clientY - rect.top}px`);
      },
      { passive: true }
    );
  }

  // ---------- 15. Смуги прогресу в ілюстраціях ----------

  function initBars() {
    document.querySelectorAll("[data-bar]").forEach((bar) => {
      bar.style.setProperty("--w", String(Number(bar.dataset.bar) / 100));
    });
  }

  // ---------- Прогрів розділів нижче екрана ----------

  /**
   * Розділи нижче першого екрана мають content-visibility: auto — браузер не рахує їх, доки вони
   * далеко, і перший кадр швидкий. Але перший («холодний») розрахунок тексту дорогий, і якщо
   * він трапиться для всіх розділів разом (так робить, напр., вбудоване вилучення вмісту
   * сторінки в Chrome), вийде один довгий таск. Тому у вільний час рахуємо розділи по одному:
   * читання offsetHeight змушує браузер розрахувати саме цей розділ. Потім і прокручування
   * плавніше — розділи вже «прогріті».
   *
   * Після прогріву content-visibility вимикаємо (клас .sections-ready): доки розділ не
   * показувався, його висота лише умовна (contain-intrinsic-size), і плавний перехід за
   * якорем «#faq» приземлявся б не там. Якщо людина клацне якір раніше — вимикаємо одразу,
   * ще до переходу (браузер тоді рахує позицію вже за справжніми висотами). Так само одразу —
   * якщо сторінку відкрили за посиланням із якорем (…/#faq): браузер саме туди й прокручує.
   */
  function warmSections() {
    const sections = Array.from(document.querySelectorAll(".section"));
    const ready = () => root.classList.add("sections-ready");
    // Відкрили одразу на якорі — справжні висоти потрібні вже зараз, не чекаючи прогріву.
    if (location.hash.length > 1) {
      ready();
      return;
    }
    const idle = window.requestIdleCallback
      ? (fn) => window.requestIdleCallback(fn, { timeout: 1500 })
      : (fn) => setTimeout(fn, 60);
    const next = () => {
      const section = sections.shift();
      if (!section) {
        ready();
        return;
      }
      const inner = section.firstElementChild;
      if (inner) void inner.offsetHeight;
      idle(next);
    };
    idle(next);
    document.addEventListener(
      "click",
      (event) => {
        if (event.target.closest('a[href^="#"]')) ready();
      },
      true // фаза перехоплення: спрацьовує раніше за перехід за посиланням
    );
  }

  // ---------- Запуск ----------

  function start() {
    renderStatuses();
    renderRelease();
    renderFacts();
    renderSummary();
    initTheme();
    initHeader();
    initBars();
    initReveal();
    initCounters();
    initFeed();
    initFinding();
    initSim();
    initTabs();
    initCopy();
    initSpotlight();
    warmSections();
    root.classList.add("js-ready"); // theme-init.js більше не потрібен «запобіжник»
  }

  // theme-init.js підключає цей файл уже після першого кадру, тож можна запускатись одразу.
  start();
})();
