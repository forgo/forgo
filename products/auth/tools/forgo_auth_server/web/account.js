/* account.js — what the account page does by itself */
import '/static/shell.js';
import { ForgoConfirm } from '/static/ui/src/components/modal/modal.js';
import { ForgoToast } from '/static/ui/src/components/toast/toast.js';

const $ = (id) => document.getElementById(id);

/* Say what was saved, once: not again when the page is reloaded */
const SAVED = { name: 'Display name changed', username: 'Username changed', email: 'Email address changed' };
const saved = SAVED[new URLSearchParams(location.search).get('saved')];
if (saved) {
  ForgoToast.ok(saved);
  history.replaceState(null, '', '/account');
}

/* /account/security and /account/domains are addresses of old */
const part = $(location.pathname.split('/')[2] || '');
if (part) part.scrollIntoView();

const username = $('username');
const current = username.getAttribute('value');
forgoNameCheck(username, $('username-field'), $('username-save'), (name) => !name || name === current);

$('delete-account').addEventListener('click', async () => {
  const sure = await ForgoConfirm.show(
    'Your profile and your access to every app go at once. This can\u2019t be undone.',
    { title: 'Delete your account?', intent: 'danger', confirmText: 'Delete my account' });
  if (sure) $('delete-form').submit();
});

fetch('/admin/me').then((r) => r.json()).then((me) => {
  if (!me.is_admin) return;
  const item = el('forgo-menu-item', { icon: 'shield' }, 'Go to admin');
  item.addEventListener('click', () => { location.href = '/admin/'; });
  document.querySelector('.bar forgo-avatar').after(item);
}).catch(() => {});

/* ── Apps ─────────────────────────────────────────────────────────── */

function el(name, attrs = {}, ...children) {
  const e = document.createElement(name);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  e.append(...children);
  return e;
}

function appCard(app) {
  const name = app.display_name || app.domain_id;
  const card = el('forgo-card', {}, el('div', { class: 'app' },
    el('forgo-avatar', { name, shape: 'square', 'aria-hidden': 'true' }),
    el('div', {}, el('strong', {}, name), el('p', {}, app.description || ''))));
  if (app.user_has_role) {
    for (const link of app.links || [])
      card.append(el('a', { slot: 'footer', href: link.url, target: '_blank', rel: 'noopener' }, link.label));
  } else if (app.default_role) {
    const start = el('forgo-button', { slot: 'footer', size: 'sm' }, 'Get started');
    start.addEventListener('click', async () => {
      start.loading = true;
      try {
        const r = await fetch(`/account/domains/${encodeURIComponent(app.domain_id)}/join`, { method: 'POST' });
        if (!(await r.json()).ok) throw new Error();
        ForgoToast.ok(`${name} is yours to use`);
        loadApps();
      } catch {
        start.loading = false;
        ForgoToast.err('That didn\u2019t work. Please try again.');
      }
    });
    card.append(start);
  }
  return card;
}

function showApps(apps) {
  const mine = apps.filter((a) => a.user_has_role);
  const more = apps.filter((a) => a.discoverable && !a.user_has_role);
  $('my-apps').removeAttribute('aria-busy');
  $('my-apps').replaceChildren(...(mine.length ? mine.map(appCard)
    : [el('forgo-empty', { heading: 'No apps yet', size: 'sm' }, 'The ones you use show up here.')]));
  $('more-apps').replaceChildren(...more.map(appCard));
  $('more').hidden = !more.length;
}

/* The list doesn't need the stream: there may be too many already */
function loadApps() {
  return fetch('/account/domains.json').then((r) => r.json()).then((d) => showApps(d.domains || []))
    .catch(() => showApps([]));
}
loadApps();

const events = new EventSource('/account/events');
events.addEventListener('domains', (e) => showApps(JSON.parse(e.data).domains || []));
events.addEventListener('kick', (e) => {
  location.href = '/kicked?reason=' + encodeURIComponent(JSON.parse(e.data).reason || '');
});
