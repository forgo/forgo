// Text as HTML, also inside quoted attributes. Ours and not the library's: its
// releases up to v0.2.0 leave quotes as they are.
const MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

export function esc(s) {
  return s == null || s === false
    ? ''
    : String(s).replace(/[&<>"']/g, (c) => MAP[c]);
}
