/* utils.js — shared helpers for forgo frontend */

/* Text as HTML, also inside quoted attributes */
function esc(s) {
  var map = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  return s == null || s === false
    ? ''
    : String(s).replace(/[&<>"']/g, function (c) { return map[c]; });
}
