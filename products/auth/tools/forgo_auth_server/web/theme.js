/* theme.js — render-blocking theme initialisation (loaded in <head>)
   CSP-safe: no inline handlers, no eval. */
(function () {
  var KEY = "forgo-theme";

  function stored() {
    try { return localStorage.getItem(KEY); } catch (e) { return null; }
  }

  function system() {
    var mql = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)");
    return mql && mql.matches ? "light" : "dark";
  }

  function apply(t) { document.documentElement.setAttribute("data-theme", t); }

  function toggle() {
    var next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
    try { localStorage.setItem(KEY, next); } catch (e) { /* ignore */ }
    apply(next);
  }

  /* Apply immediately — blocks render so no FOUC */
  apply(stored() || system());

  /* Live-track OS preference changes (only when no stored override) */
  if (window.matchMedia) {
    try {
      window.matchMedia("(prefers-color-scheme: light)")
        .addEventListener("change", function () { if (!stored()) apply(system()); });
    } catch (e) { /* Safari <14 lacks addEventListener on MQL */ }
  }

  window.forgoTheme = { toggle: toggle };
})();
