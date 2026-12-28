/* Which page shows, the palette, and what the server tells while it is open. */
import '/static/shell.js';
import '/static/ui/src/components/accordion/accordion.js';
import '/static/ui/src/components/breadcrumbs/breadcrumbs.js';
import '/static/ui/src/components/checkbox/checkbox.js';
import '/static/ui/src/components/icon/icon.js';
import '/static/ui/src/components/kbd/kbd.js';
import '/static/ui/src/components/segmented/segmented.js';
import '/static/ui/src/components/select/select.js';
import '/static/ui/src/components/switch/switch.js';
import '/static/ui/src/components/table/table.js';
import '/static/ui/src/components/tabs/tab.js';
import '/static/ui/src/components/tabs/tabs-line.js';
import '/static/ui/src/components/tags/tags.js';
import '/static/ui/src/components/command/command.js';
import { api, act, el, item, closePanel, ForgoToast } from './lib.js';
import { overview } from './overview.js';
import { users, newUser } from './users.js';
import { invites, newInvite, sessions, usernames } from './people.js';
import { domains, newDomain } from './domains.js';
import { logs } from './log.js';

const $ = (id) => document.getElementById(id);
const PAGES = { '': overview, users, invites, sessions, usernames, domains, logs };

/* ── Pages ────────────────────────────────────────────────────────── */

let shown = {};
let turn = 0;

async function show() {
  const [, , page = '', ...rest] = location.pathname.replace(/\/$/, '').split('/').map(decodeURIComponent);
  /* addresses of old */
  if (page === 'users' && ['sessions', 'invites', 'usernames'].includes(rest[0])) return go(`/admin/${rest[0]}`, true);
  if (!PAGES[page]) return go('/admin', true);

  for (const a of $('menu').querySelectorAll('a'))
    a.toggleAttribute('aria-current', a.pathname === (page ? `/admin/${page}` : '/admin'));
  for (const a of $('menu').querySelectorAll('a[aria-current]')) a.setAttribute('aria-current', 'page');

  /* a user opens over the list that is there already */
  if (page === 'users' && shown.page === page && shown.detail && !location.search) return shown.detail(rest[0]);

  const mine = ++turn;
  closePanel();
  if (shown.page !== page) $('view').replaceChildren(el('forgo-skeleton', { lines: 4 }));
  try {
    const next = await PAGES[page]($('view'), rest, new URLSearchParams(location.search), go) || {};
    if (mine === turn) shown = { ...next, page };
  } catch (e) {
    if (mine !== turn) return;
    shown = { page };
    $('view').replaceChildren(el('forgo-empty', { icon: 'alert-triangle', heading: e.message }, 'Try again, or go to another page.'));
  }
}

function go(to, instead) {
  if (to === location.pathname + location.search) return;
  history[instead ? 'replaceState' : 'pushState'](null, '', to);
  show();
}

addEventListener('popstate', show);
document.addEventListener('click', (e) => {
  const jump = e.target.closest('[data-go]');
  if (jump) return go(jump.dataset.go);
  const a = e.composedPath().find((n) => n.localName === 'a');
  if (!a || a.origin !== location.origin || !/^\/admin(\/|$)/.test(a.pathname) || a.target
    || e.defaultPrevented || e.button || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  e.preventDefault();
  go(a.pathname + a.search);
});

/* ── The palette ──────────────────────────────────────────────────── */

const DO = {
  'new-user': ['New user', () => { go('/admin/users'); newUser(go); }],
  'new-invite': ['New invite', () => { go('/admin/invites'); newInvite(() => shown.refresh?.()); }],
  'new-domain': ['New domain', () => { go('/admin/domains'); newDomain(go); }],
  theme: ['Light or dark', () => forgoTheme.toggle()],
};
const palette = $('palette');
palette.setOptions([
  ...[...$('menu').querySelectorAll('a')].map((a) => ({ group: 'Pages', value: a.pathname, label: a.textContent })),
  ...Object.entries(DO).map(([value, [label]]) => ({ group: 'Do', value, label })),
]);
palette.setAttribute('source-mode', 'add');
palette.source = async (query, { signal }) => {
  if (query.trim().length < 2) return [];
  const q = encodeURIComponent(query.trim());
  const [u, d] = await Promise.all([api('GET', `/users?limit=6&q=${q}`, null, signal), api('GET', `/domains?limit=6&q=${q}`, null, signal)]);
  return [
    ...u.users.map((x) => ({ group: 'Users', value: `/admin/users/${x.user_id}`, label: x.display_name || x.username, description: `@${x.username}` })),
    ...d.domains.map((x) => ({ group: 'Domains', value: `/admin/domains/${x.domain_id}`, label: x.display_name || x.domain_id, description: x.description })),
  ];
};
palette.addEventListener('pick', (e) => {
  e.preventDefault();
  const { value } = e.detail;
  if (DO[value]) DO[value][1]();
  else go(value);
});

/* ── Who is here ──────────────────────────────────────────────────── */

$('reload-config').addEventListener('click', () => act(() => api('POST', '/config/reload'), 'Configuration read again').then(show));
fetch('/admin/me').then((r) => r.json()).then((me) => {
  if (!me.is_user) return;
  $('me').querySelector('forgo-avatar').after(item('Your account', () => { location.href = '/account'; }, { icon: 'user' }));
}).catch(() => {});

/* ── What changes meanwhile ───────────────────────────────────────── */

const events = new EventSource('/admin/events');
let soon = null;
for (const kind of ['audit', 'stats', 'users', 'sessions']) events.addEventListener(kind, (e) => {
  if (kind === 'audit') {
    const { severity, event } = JSON.parse(e.data);
    if (severity > 1) ForgoToast.show(event, { intent: 'warn' });
  }
  /* several come at once: look again when they're over */
  if (!PAGES[shown.page]?.live?.includes(kind)) return;
  clearTimeout(soon);
  soon = setTimeout(() => (shown.refresh ? shown.refresh() : show()), 400);
});

show();
