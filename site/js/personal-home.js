(() => {
  "use strict";
  const root = document.getElementById("tools");
  const english = document.documentElement.lang === "en";
  const languageLink = document.querySelector(".site-lang");
  const languagePath = languageLink.getAttribute("href");
  // Українська сторінка керує темою через main.js разом з інтерактивним звітом.
  if (english) {
    const theme = document.querySelector("[data-theme-toggle]");
    function applyTheme(light) {
      document.documentElement.dataset.theme = light ? "light" : "dark";
      document.querySelector('meta[name="theme-color"]').content = light ? "#f7f7f5" : "#080d17";
      theme.setAttribute("aria-pressed", String(light));
    }
    try { applyTheme(localStorage.getItem("sa-theme") === "light"); } catch {}
    theme.addEventListener("click", () => {
      applyTheme(document.documentElement.dataset.theme !== "light");
      try { localStorage.setItem("sa-theme", document.documentElement.dataset.theme); } catch {}
    });
  }
  const subtitles = english ? {
    device:"Compare JSON snapshots and review settings",
    vpn:"Official VPN clients and setup guides",
    breaches:"Browse public breaches and sign up at HIBP",
    connection:"Browser connection details",
  } : {
    device:"Де перевірити захист вручну й порівняти JSON",
    vpn:"Офіційні клієнти та інструкція",
    breaches:"Каталог HIBP і підписка на його сайті",
    connection:"Відомості про з’єднання у браузері",
  };
  const personal = window.mountPersonal(root, key => {
    const hash = "#personal" + (key ? "/" + key : "");
    if (hash !== location.hash) history.pushState(null, "", hash);
    route();
  }, null, english ? "en" : "uk");
  function route() {
    const match = /^#personal(?:\/([a-z]+))?$/.exec(location.hash);
    if (!match) personal.reset();
    personal.show(match?.[1], !!match);
    // Передаємо тільки відомий маршрут. Вміст форми й параметри URL залишаються на сторінці.
    const hash = match && root.querySelector(".tool-body") ? match[0] : match ? "#personal" : "";
    languageLink.setAttribute("href", languagePath + hash);
    // На статичній сторінці відсутній локальний API Windows.
    for (const [id, subtitle] of Object.entries(subtitles)) {
      const label = root.querySelector('[data-tool="' + id + '"] span');
      if (label) label.textContent = subtitle;
    }
  }
  addEventListener("hashchange", route);
  document.querySelector(".hero").addEventListener("click", event => {
    if (event.target.closest("a")?.hash === location.hash) route();
  });
  addEventListener("pageshow", e => { if (e.persisted) route(); });
  route();

  // Декорація без даних перевірок. Точки на сфері з різною глибиною й нахилом.
  const canvas = document.querySelector(".orb canvas");
  const ctx = canvas.getContext?.("2d");
  if (!ctx) return;
  const motion = matchMedia("(prefers-reduced-motion: reduce)");
  const simple = navigator.hardwareConcurrency <= 2 || navigator.deviceMemory <= 2;
  const tau = Math.PI * 2;
  const points = [];
  for (let y = -1.54; y < 1.55; y += .053) {
    const n = Math.round(124 * Math.cos(y));
    for (let i = 0; i < n; i++) points.push([y, tau * i / n]);
  }
  let angle = 0, frame, previous = 0, visible = false, tilt = 0, target = 0;
  function draw() {
    ctx.setTransform(2,0,0,2,560,490);
    ctx.clearRect(-280,-245,560,490);
    const light = document.documentElement.dataset.theme === "light";
    const mint = light ? "#00765f" : "#78ffd7", blue = light ? "#305fd1" : "#77a4ff";
    ctx.save();
    ctx.rotate(-.38 + tilt);
    for (const [lat, lon] of points) {
      const phase = lon + angle;
      const wave = Math.sin(3 * lon + lat * 4 + angle * 3);
      const radius = 177 + 7 * wave;
      const x = Math.cos(phase) * Math.cos(lat) * radius;
      const z = Math.sin(phase) * Math.cos(lat);
      const y = Math.sin(lat) * radius + z * 17 + wave * 6;
      const size = 1.45 + z * .9 + wave * .32;
      ctx.globalAlpha = (.43 + z * .33) * (Math.hypot(x,y) < 75 ? .3 : 1);
      ctx.fillStyle = wave + lat > .15 ? mint : blue;
      ctx.fillRect(x,y,size,size);
    }
    for (const [i, color] of [mint, blue, mint].entries()) {
      const r = 226 + 16 * i;
      ctx.save();
      ctx.rotate(i * 1.03 - .7);
      ctx.strokeStyle = color;
      ctx.lineWidth = .9;
      ctx.globalAlpha = .46;
      ctx.beginPath();
      ctx.ellipse(0,0,r,83 + i * 11,0,0,tau);
      ctx.stroke();
      ctx.globalAlpha = 1;
      const a = angle * (i + 1) + i * 2 + .35;
      ctx.beginPath();
      ctx.arc(Math.cos(a)*r, Math.sin(a)*(83+i*11), 4, 0, tau);
      ctx.shadowColor = ctx.fillStyle = color;
      ctx.shadowBlur = 16;
      ctx.fill();
      ctx.restore();
    }
    ctx.restore();
  }
  function tick(now) {
    if (now - previous >= 40) {
      angle += Math.min(now - previous, 100) * .00012;
      previous = now;
      tilt += .1 * (target - tilt);
      draw();
    }
    frame = requestAnimationFrame(tick);
  }
  function refresh() {
    cancelAnimationFrame(frame);
    draw();
    if (visible && !document.hidden && !simple && !motion.matches) frame = requestAnimationFrame(tick);
  }
  canvas.addEventListener("pointermove", event => {
    target = .25 * (event.offsetX / canvas.clientWidth - .5);
  });
  canvas.addEventListener("pointerleave", () => { target = 0; });
  motion.addEventListener("change", refresh);
  document.addEventListener("visibilitychange", refresh);
  new MutationObserver(refresh).observe(document.documentElement, {attributes:true, attributeFilter:["data-theme"]});
  if ("IntersectionObserver" in window) new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    refresh();
  }).observe(canvas);
  refresh();
})();
