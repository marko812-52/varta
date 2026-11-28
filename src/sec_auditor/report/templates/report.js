(function () {
  "use strict";
  var body = document.body;
  function setLevel(level) {
    body.classList.remove("lvl-short", "lvl-simple", "lvl-technical");
    body.classList.add("lvl-" + level);
    document.querySelectorAll("[data-level]").forEach(function (b) {
      b.setAttribute("aria-pressed", b.getAttribute("data-level") === level ? "true" : "false");
    });
  }
  document.querySelectorAll("[data-level]").forEach(function (b) {
    b.addEventListener("click", function () { setLevel(b.getAttribute("data-level")); });
  });
  var info = document.getElementById("toggle-info");
  if (info) {
    info.addEventListener("click", function () {
      var hidden = body.classList.toggle("hide-info");
      info.setAttribute("aria-pressed", hidden ? "false" : "true");
    });
  }
  // Перед друком (або збереженням у PDF) розгортаємо всі інструкції з виправлення.
  window.addEventListener("beforeprint", function () {
    document.querySelectorAll("details").forEach(function (d) { d.open = true; });
  });
})();
