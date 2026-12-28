/* What the admin pages have in common: requests, pieces of page, lists and the
   panel at the side. Text always goes in as text, never as HTML. */
import { ForgoToast } from '/static/ui/src/components/toast/toast.js';
import { useFields } from '/static/ui/src/shared/fields.js';
import { writeDelimited } from '/static/ui/src/shared/delimited.js';
import { ForgoConfirm, ForgoPrompt } from '/static/ui/src/components/modal/modal.js';

/* What tables' searches and filters are made of. src/fields.js of forgo-ui would
   bring every kind of field; these two are here already. */
useFields({ text: 'forgo-input', boolean: 'forgo-checkbox' });

const API = '/admin/api/v1';

/* ── Requests ─────────────────────────────────────────────────────── */

/* The server's words are like username_taken */
function plain(error) {
  const text = String(error || 'That didn\u2019t work').replaceAll('_', ' ');
  return text[0].toUpperCase() + text.slice(1);
}

export async function api(method, path, body, signal) {
  const r = await fetch(path.startsWith('/username/') ? path : API + path, {
    method,
    signal,
    headers: { 'Content-Type': 'application/json' },
    body: body && JSON.stringify(body),
  });
  if (r.status === 401) {
    location.href = '/admin/';
    await new Promise(() => {}); /* the page is leaving */
  }
  const data = await r.json().catch(() => ({}));
  if (!r.ok || data.error) {
    /* of a list: each that is wrong, and why */
    const each = (Array.isArray(data.details) ? data.details : []).map((e) => `@${e.username}: ${e.error}`).join('; ');
    throw new Error(each || plain(data.error));
  }
  return data;
}

export const at = (strings, ...values) =>
  String.raw({ raw: strings }, ...values.map(encodeURIComponent));

/* Do something, and say how it went. True if it went well. */
export async function act(doing, done, options) {
  try {
    await doing();
    if (done) ForgoToast.show(done, { intent: 'success', ...options });
    return true;
  } catch (e) {
    ForgoToast.err(e.message);
    return false;
  }
}

export const sure = (text, title, confirmText) =>
  ForgoConfirm.show(text, { title, confirmText, intent: 'danger' });

/* The same for what cuts off many: only once its name is typed */
export async function sureByName(text, title, name) {
  const typed = await ForgoPrompt.show(`${text} To go on, type ${name}.`, { title, placeholder: name, confirmText: 'Delete', intent: 'danger' });
  if (typed === null) return false;
  if (typed.trim() === name) return true;
  ForgoToast.err(`That isn\u2019t ${name}. Nothing was deleted.`);
  return false;
}

/* ── Pieces of page ───────────────────────────────────────────────── */

/* el('a', { href: '/x', onclick: f }, 'text', node…). Attributes that are false
   or null are left out. */
export function el(name, attrs = {}, ...children) {
  const e = document.createElement(name);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...children.flat().filter((c) => c != null && c !== false && c !== 0));
  return e;
}

export const button = (text, onclick, attrs = {}) => {
  const { icon, ...rest } = attrs;
  return el('forgo-button', { type: 'button', onclick, ...rest },
    icon && el('forgo-icon', { slot: 'left', name: icon }), text);
};
export const main = (text, onclick, attrs) =>
  button(text, onclick, { variant: 'solid', intent: 'accent', ...attrs });
export const badge = (text, intent) => el('forgo-badge', { intent }, text);
export const item = (text, onclick, attrs) => el('forgo-menu-item', { onclick, ...attrs }, text);
export const more = (label, ...items) => el('forgo-menu', {},
  el('forgo-icon-button', { icon: 'dots-vertical', label, size: 'sm' }), ...items);
export const field = (label, control, attrs) => el('forgo-form-field', { label, ...attrs }, control);
export const input = (name, attrs) => el('forgo-input', { name, autocomplete: 'off', ...attrs });
export const toggle = (name, text, checked) => el('forgo-switch', { name, checked: !!checked }, text);
export const options = (pairs) => pairs.map(([value, text]) => el('option', { value }, text));

export function heading(title, text, ...actions) {
  document.title = `${title} \u00b7 Admin \u00b7 forgo`;
  return el('div', { class: 'heading' },
    el('div', {}, el('h1', {}, title), text && el('p', {}, text)), ...actions);
}

/* What can't be taken back: always last, and as wide as what is over it */
export const lastResort = (title, text, action, onclick) => el('forgo-card', { class: 'last-resort', heading: title, 'heading-level': 2 },
  text, button(`${action}\u2026`, onclick, { slot: 'footer', intent: 'danger' }));

/* [name, value, action?]… */
export const lines = (...rows) => el('dl', { class: 'lines' },
  rows.filter(Boolean).map(([name, value, action]) =>
    el('div', {}, el('dt', {}, name), el('dd', {}, value), action)));

export const when = (seconds) => new Date(seconds * 1000).toLocaleString([], {
  dateStyle: 'medium', timeStyle: 'short',
});
export function ago(seconds) {
  const past = Math.round(Date.now() / 1000 - seconds);
  const words = new Intl.RelativeTimeFormat([], { numeric: 'auto' });
  for (const [unit, size] of [['day', 86400], ['hour', 3600], ['minute', 60]])
    if (Math.abs(past) >= size) return words.format(-Math.trunc(past / size), unit);
  return 'just now';
}
export const time = (seconds) =>
  el('time', { datetime: new Date(seconds * 1000).toISOString(), title: when(seconds) }, ago(seconds));

/* "Firefox 162 on macOS" */
export function device(agent) {
  if (!agent) return '\u2014';
  const find = (pairs) => pairs.find(([, re]) => re.test(agent));
  const os = find([['iPhone', /iPhone/], ['iPad', /iPad/], ['Android', /Android/], ['macOS', /Mac OS/],
    ['Windows', /Windows/], ['ChromeOS', /CrOS/], ['Linux', /Linux/]]);
  const browser = find([['Edge', /Edg\w*\/(\d+)/], ['Opera', /OPR\/(\d+)/], ['Firefox', /Firefox\/(\d+)/],
    ['Safari', /Version\/(\d+).*Safari/], ['Chrome', /Chrome\/(\d+)/]]);
  if (!browser) return agent.slice(0, 40);
  return `${browser[0]} ${agent.match(browser[1])[1]}${os ? ` on ${os[0]}` : ''}`;
}

/* An address on one line; one of IPv6, which is long, on two at most */
export function address(ip) {
  if (!ip) return '\u2014';
  const half = ip.split(':').length > 4 ? ip.indexOf(':', ip.length / 2 - 3) + 1 : 0;
  return el('code', { class: 'ip' }, el('span', {}, ip.slice(0, half || ip.length)),
    half && el('wbr'), half && el('span', {}, ip.slice(half)));
}

/* A user as a link to their panel */
export const person = (u) => el('a', { class: 'person', href: at`/admin/users/${u.user_id}` },
  el('forgo-avatar', { name: u.display_name || u.username, size: 'sm', 'aria-hidden': 'true' }),
  el('span', {}, el('strong', {}, u.display_name || `@${u.username}`), u.display_name && el('small', {}, `@${u.username}`)));

/* ── Lists ────────────────────────────────────────────────────────── */

/* A table that asks the server for a page at a time.
     path, key   where from, and the name of the rows in the answer
     params      column key → name of the server's parameter for its filter
     also        more parameters, from controls of the page's own */
export function list({ path, key, id, columns, sort, params = {}, also = () => ({}), empty, tools = [], selection, ...attrs }) {
  const table = el('forgo-table', {
    sortable: true, sticky: true, hover: true, searchable: true, narrow: 'cards',
    filterable: Object.keys(params).length > 0, 'page-size': 25, 'row-key': id,
    selectable: selection && 'many', ...attrs,
  });
  table.columns = columns;
  if (sort) table.sort = sort;
  table.append(...tools.map((t) => (t.slot = 'toolbar', t)));
  if (selection) table.append(el('div', { slot: 'selection', class: 'row' }, selection(table)));
  table.append(el('forgo-empty', { slot: 'empty', size: 'sm', ...empty.attrs }, empty.text || ''));
  const ask = async ({ page, pageSize, sort: by, query, filters, signal }) => {
    const q = new URLSearchParams({ limit: pageSize, offset: (page - 1) * pageSize });
    if (query) q.set('q', query);
    for (const [k, v] of Object.entries(also())) if (v) q.set(k, v);
    if (by) {
      q.set('sort', columns.find((c) => c.key === by.key)?.sortKey || by.key);
      q.set('dir', by.direction === 'descending' ? 'desc' : 'asc');
    }
    for (const [k, f] of Object.entries(filters || {}))
      if (params[k] && f?.values?.length) {
        /* the table's filters have an option's words, the server wants its value */
        const known = columns.find((c) => c.key === k).options || [];
        q.set(params[k], f.values.map((v) => known.find((o) => o.label === v)?.value ?? v).join(','));
      }
    const data = await api('GET', `${path}?${q}`, null, signal);
    return { rows: data[key], total: data.total };
  };
  table.source = ask;

  /* everything that is found, not only this page */
  const download = button('Download', async () => {
    download.loading = true;
    await act(async () => {
      const all = [];
      for (let page = 1, total = 1; all.length < total && page <= 100; page++) {
        const got = await ask({ page, pageSize: 250, sort: table.sort, query: table.query, filters: table.filters });
        all.push(...got.rows);
        total = got.rows.length ? got.total : 0;
      }
      /* not an invite's code: whoever has it can make an account */
      const names = [...new Set(all.flatMap(Object.keys))].filter((n) => !['code', 'invite_code'].includes(n));
      const value = (v) => (v && typeof v === 'object' ? JSON.stringify(v) : v);
      const text = writeDelimited([names, ...all.map((row) => names.map((n) => value(row[n])))], { safe: true });
      const url = URL.createObjectURL(new Blob(['\ufeff', text], { type: 'text/csv' }));
      el('a', { href: url, download: `${key}.csv` }).click();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
    });
    download.loading = false;
  }, { slot: 'toolbar', class: 'last' });
  table.append(download);
  return table;
}

/* Do something to each of the chosen rows */
export async function toEach(table, doing, said) {
  const rows = [...table.selected];
  let failed = '';
  for (const row of rows) await doing(row).catch((e) => { failed = e.message; });
  table.selected = [];
  table.refresh();
  if (failed) ForgoToast.err(failed);
  else ForgoToast.ok(said(rows.length));
}
export const count = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/* ── The panel at the side ────────────────────────────────────────── */

const panel = document.getElementById('panel');
let onclose = null;

panel.addEventListener('close', () => {
  const f = onclose;
  onclose = null;
  f?.();
});

/* closed: called when it closes, unless something else took its place */
export function openPanel(title, content, closed) {
  onclose = closed;
  panel.replaceChildren(el('span', { slot: 'header' }, title), ...[content].flat());
  panel.show();
}
export const closePanel = () => panel.hide();

/* A form in the panel. send gets the values by name, and what it throws shows
   over the form. */
export function askInPanel(title, fields, submit, send) {
  const go = el('forgo-button', { variant: 'solid', intent: 'accent' }, submit);
  const wrong = el('forgo-alert', { intent: 'danger', live: true, hidden: true });
  const form = el('form', { class: 'stack' }, wrong, ...fields,
    el('div', { class: 'row' }, go, button('Cancel', closePanel, { variant: 'ghost' })));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    go.loading = true;
    wrong.hidden = true;
    try {
      await send(Object.fromEntries(new FormData(form)), form);
    } catch (err) {
      wrong.textContent = err.message;
      wrong.hidden = false;
    }
    go.loading = false;
  });
  openPanel(title, form);
  return form;
}

/* Something to copy that is shown once */
export function showOnce(title, text, value, label) {
  const id = 'shown-once';
  openPanel(title, el('div', { class: 'stack' },
    el('forgo-alert', { intent: 'warn' }, text),
    el('div', { class: 'once' }, el('code', { id }, value),
      el('forgo-copy-button', { for: id, label })),
    el('div', { class: 'row' }, main('Done', closePanel))));
}

export { ForgoToast };
