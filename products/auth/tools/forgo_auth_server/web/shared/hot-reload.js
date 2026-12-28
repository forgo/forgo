/**
 * Dev hot reload — polls /dev/change and reloads when assets change.
 * Only active when the server runs with --dev-assets.
 */
(function () {
  let last = 0;
  async function check() {
    try {
      const r = await fetch('/dev/change');
      const d = await r.json();
      if (last && d.mtime > last) location.reload();
      last = d.mtime;
    } catch (e) { /* server not running or no dev mode */ }
  }
  setInterval(check, 1000);
  check();
})();
