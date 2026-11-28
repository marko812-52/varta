/*
 * theme-init.js — виконується синхронно в <head>, до першого малювання сторінки.
 *
 * 1. Ставить збережену тему (інакше світла тема на мить «блимала» б темною).
 * 2. Додає клас "js": CSS ховає блоки для анімації появи лише тоді, коли JavaScript точно працює.
 *    Якщо main.js з якоїсь причини не запуститься за 3 секунди, клас знімається — і весь вміст
 *    просто показується без анімації (сторінка не лишиться порожньою).
 * 3. Підключає status.js, sample-data.js і main.js після першого кадру. Зі звичайним defer
 *    Chrome виконував їх і одразу в тому ж таску робив перший розрахунок розмітки — виходив
 *    один довгий таск (~0,2 с, на телефоні вчетверо довше), а перший кадр чекав на скрипти.
 *    Тепер сторінка спершу малюється, а потім «оживає». Файли завантажуються заздалегідь
 *    (<link rel="preload"> в index.html), тож мережа тут не гальмує.
 */
(function () {
  var root = document.documentElement;
  root.classList.add("js");
  try {
    var saved = localStorage.getItem("sa-theme");
    if (saved === "light" || saved === "dark") root.setAttribute("data-theme", saved);
  } catch (e) {
    // Приватний режим або заблоковане сховище — лишаємо тему за замовчуванням (темну).
  }
  setTimeout(function () {
    if (!root.classList.contains("js-ready")) root.classList.remove("js");
  }, 3000);

  var loaded = false;
  function loadScripts() {
    if (loaded) return; // спрацьовує лише один із двох шляхів нижче
    loaded = true;
    ["js/status.js", "js/sample-data.js", "js/main.js"].forEach(function (src) {
      var s = document.createElement("script");
      s.src = src;
      s.async = false; // динамічні скрипти з async = false виконуються по черзі, у порядку списку
      document.head.appendChild(s);
    });
  }
  function afterFirstFrame() {
    // rAF — перед першим кадром, setTimeout із нього — вже після того, як кадр намальовано.
    requestAnimationFrame(function () {
      setTimeout(loadScripts, 0);
    });
    // Запасний шлях: у прихованій (фоновій) вкладці rAF не спрацьовує, доки її не відкриють,
    // а запобіжник вище за 3 с зняв би анімації. Таймер працює й у фоні.
    setTimeout(loadScripts, 1000);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", afterFirstFrame);
  else afterFirstFrame();
})();
