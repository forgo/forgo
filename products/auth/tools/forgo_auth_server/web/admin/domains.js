/* Domains: the applications people sign in to, each with its clients, what they
   may ask for, and its links. */
import {
  api, act, at, sure, el, heading, button, main, badge, item, more, field, input, toggle, options,
  count, openPanel, closePanel, askInPanel, showOnce, ForgoToast,
} from './lib.js';

const TABS = { clients: 'Clients', permissions: 'Permissions', links: 'Links', settings: 'Settings' };
const domain = (id) => at`/domains/${id}`;
const page = (id, tab = '') => at`/admin/domains/${id}` + (tab && `/${tab}`);

/* ── All of them ──────────────────────────────────────────────────── */

export async function domains(view, [id, tab, client], _, go) {
  if (id) return oneDomain(view, id, tab in TABS ? tab : 'clients', client, go);
  const { domains: all } = await api('GET', '/domains?limit=250&sort=display_name');
  view.replaceChildren(
    heading('Domains', 'The applications people sign in to. Each has its own clients, permissions and links.',
      main('New domain', () => newDomain(go), { icon: 'plus' })),
    all.length ? el('div', { class: 'cards' }, all.map((d) => el('forgo-card', { linked: true },
      el('div', { class: 'app' }, el('forgo-avatar', { name: d.display_name || d.domain_id, shape: 'square', src: d.icon_url || null, 'aria-hidden': 'true' }),
        el('div', {}, el('a', { href: page(d.domain_id) }, el('strong', {}, d.display_name || d.domain_id)), el('p', {}, d.description || d.domain_id))),
      el('small', { slot: 'footer' }, [count(d.client_ids.length, 'client'), count(d.num_scopes, 'scope'), count(d.num_roles, 'role')].join(' \u00b7 ')))))
      : el('forgo-empty', { icon: 'folder', heading: 'No domains yet' }, 'Make one for each application that people sign in to.',
        main('New domain', () => newDomain(go), { slot: 'actions' })));
}

export function newDomain(go) {
  const name = input('display_name', { required: true, autofocus: true, placeholder: 'Shop' });
  const id = input('domain_id', { required: true, pattern: '[a-z0-9][a-z0-9-]*', title: 'Lowercase letters, digits and dashes' });
  /* the ID follows the name until somebody writes one */
  let own = false;
  id.addEventListener('input', () => { own = true; });
  name.addEventListener('input', () => {
    if (!own) id.value = name.value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
  });
  askInPanel('New domain', [
    field('Name', name),
    field('ID', id, { hint: 'It can\u2019t be changed later.' }),
    field('Description', input('description'), { optional: 'optional', hint: 'People see it on their account page.' }),
    field('Audience', input('audience_url', { type: 'url', placeholder: 'https://api.shop.example.com' }), { optional: 'optional', hint: 'Who its tokens are for, usually its API\u2019s address. Each domain needs its own, or one\u2019s tokens work at another.' }),
    toggle('discoverable', 'Show it to everybody on their account page'),
  ], 'Create domain', async (v) => {
    await api('POST', '/domains', { ...v, discoverable: 'discoverable' in v });
    ForgoToast.ok(`${v.display_name} is created`);
    closePanel();
    go(page(v.domain_id));
  });
}

/* ── One domain ───────────────────────────────────────────────────── */

async function oneDomain(view, id, tab, client, go) {
  const d = await api('GET', domain(id));
  const again = () => oneDomain(view, id, tab, null, go);
  const tabs = el('forgo-tabs-line', { value: tab, span: 'fit-content', justify: 'left', overflow: 'scroll', 'aria-label': 'Parts of the domain' },
    Object.entries(TABS).map(([value, text]) => el('forgo-tab', { value }, text)));
  tabs.addEventListener('change', (e) => go(page(id, e.detail.value)));
  const [actions, ...content] = await { clients, permissions, links, settings }[tab](d, again, go);
  view.replaceChildren(
    el('forgo-breadcrumbs', {}, el('a', { href: '/admin/domains' }, 'Domains'), el('span', {}, d.display_name || id)),
    heading(d.display_name || id, d.description, actions), tabs, ...content);
  if (client) editClient(await api('GET', at`/clients/${client}`), again);
}

/* ── Clients ──────────────────────────────────────────────────────── */

const KINDS = [['public', 'Public'], ['confidential', 'Confidential']];
const kindField = (value) => field('Kind', el('forgo-segmented', { name: 'kind', value }, options(KINDS)),
  { hint: 'Public: apps on phones and in browsers. Confidential: servers, which can keep a secret.' });
const secret = (id, value) => showOnce(`Secret of ${id}`, 'Copy it now. It isn\u2019t shown again.', value, 'Copy secret');

async function clients(d, again) {
  const { clients: all } = await api('GET', '/clients?limit=250');
  const rows = all.filter((c) => c.domain_id === d.domain_id);
  const add = () => askInPanel('New client', [
    field('ID', input('client_id', { required: true, autofocus: true, placeholder: `${d.domain_id}-web` })),
    kindField('public'),
    field('Redirect address', input('redirect_uri', { placeholder: 'https://shop.example.com/callback' }), { hint: 'Where people go back to after they sign in. It has to match exactly.', optional: 'if people sign in' }),
    field('Description', input('description'), { optional: 'optional' }),
  ], 'Create client', async (v) => {
    const made = await api('POST', '/clients', { client_id: v.client_id, domain_id: d.domain_id, redirect_uri: v.redirect_uri, description: v.description, confidential: v.kind === 'confidential' });
    again();
    if (made.client_secret) secret(v.client_id, made.client_secret);
    else { closePanel(); ForgoToast.ok(`${v.client_id} is created`); }
  });
  const table = el('forgo-table', { sortable: true, hover: true, narrow: 'cards', 'row-key': 'client_id' },
    el('forgo-empty', { slot: 'empty', heading: 'No clients yet', size: 'sm' }, 'A client is one program that signs people in: the website, the phone app, a server.', main('New client', add, { slot: 'actions' })));
  table.columns = [
    { key: 'client_id', label: 'Client', cell: (c) => el('a', { href: page(d.domain_id, at`clients/${c.client_id}`) }, c.client_id) },
    { key: 'confidential', label: 'Kind', cell: (c) => (c.confidential ? 'Confidential' : 'Public') },
    { key: 'redirect_uri', label: 'Redirect address', cell: (c) => (c.redirect_uri ? el('code', { class: 'long' }, c.redirect_uri) : '\u2014') },
    { key: 'description', label: 'Description', cell: (c) => c.description || '\u2014' },
  ];
  table.rows = rows;
  return [main('New client', add, { icon: 'plus' }), table];
}

function editClient(c, again) {
  const path = at`/clients/${c.client_id}`;
  const form = askInPanel(c.client_id, [
    kindField(c.confidential ? 'confidential' : 'public'),
    field('Redirect address', input('redirect_uri', { value: c.redirect_uri }), { hint: 'It has to match exactly.' }),
    field('Description', input('description', { value: c.description }), { optional: 'optional' }),
  ], 'Save', async (v) => {
    const r = await api('PUT', path, { redirect_uri: v.redirect_uri, description: v.description, confidential: v.kind === 'confidential' });
    again();
    if (r.client_secret) secret(c.client_id, r.client_secret);
    else { closePanel(); ForgoToast.ok('Client changed'); }
  });
  form.after(el('section', { class: 'apart' },
    c.confidential && el('div', { class: 'split' }, el('p', {}, 'The secret it has now stops working at once.'), button('New secret\u2026', async () => {
      if (!(await sure('Until the server has the new one, it can\u2019t get tokens.', `Make a new secret for ${c.client_id}?`, 'Make a new secret'))) return;
      const r = await api('PUT', path, { regenerate_secret: true }).catch((e) => ForgoToast.err(e.message));
      if (r?.client_secret) secret(c.client_id, r.client_secret);
    }, { size: 'sm' })),
    el('div', { class: 'split' }, el('p', {}, 'People can\u2019t sign in through it any more.'), button('Delete client\u2026', async () => {
      if (await sure('People can\u2019t sign in through it any more.', `Delete ${c.client_id}?`, 'Delete client')
        && await act(() => api('DELETE', path), `${c.client_id} is deleted`)) { closePanel(); again(); }
    }, { size: 'sm', intent: 'danger' }))));
}

/* ── Permissions: which role may do what ──────────────────────────── */

async function permissions(d, again) {
  const of = at`?domain_id=${d.domain_id}`;
  const [{ scopes }, { roles }] = await Promise.all([api('GET', `/scopes${of}`), api('GET', `/roles${of}`)]);
  const names = Object.keys(scopes), roleNames = Object.keys(roles);
  const addScope = () => askInPanel('New scope', [
    field('Name', input('name', { required: true, autofocus: true, placeholder: 'orders:read' })),
    field('Description', input('description', { placeholder: 'See your orders' }), { hint: 'People read it when an app asks for it.' }),
  ], 'Add scope', async (v) => {
    await api('POST', '/scopes', { ...v, domain_id: d.domain_id });
    ForgoToast.ok(`${v.name} is added`); closePanel(); again();
  });
  const addRole = () => askInPanel('New role', [
    field('Name', input('name', { required: true, autofocus: true, placeholder: 'editor' }), { hint: 'You choose what it may do in the table.' }),
  ], 'Add role', async (v) => {
    await api('POST', '/roles', { name: v.name, scopes: [], domain_id: d.domain_id });
    ForgoToast.ok(`${v.name} is added`); closePanel(); again();
  });
  const dropScope = async (name) => {
    if (await sure('Roles lose it, and apps can\u2019t ask for it any more.', `Delete the scope ${name}?`, 'Delete scope')
      && await act(() => api('DELETE', at`/scopes/${name}` + of), `${name} is deleted`)) again();
  };
  const dropRole = async (name) => {
    if (await sure('Everybody who has it loses what it allows.', `Delete the role ${name}?`, 'Delete role')
      && await act(() => api('DELETE', at`/roles/${name}` + of), `${name} is deleted`)) again();
  };
  const box = (role, scope) => el('forgo-checkbox', {
    checked: roles[role].scopes.includes(scope), 'aria-label': `${role} may use ${scope}`,
    onchange: async (e) => {
      const had = roles[role].scopes, on = e.target.checked;
      const now = on ? [...had, scope] : had.filter((s) => s !== scope);
      if (await act(() => api('PUT', at`/roles/${role}` + of, { scopes: now }), `${role} ${on ? 'may' : 'may no longer'} use ${scope}`)) roles[role].scopes = now;
      else e.target.checked = !on;
    },
  });
  const actions = el('div', { class: 'row' }, button('New scope', addScope, { icon: 'plus' }), button('New role', addRole, { icon: 'plus', disabled: !names.length }));
  if (!names.length) return [actions, el('forgo-empty', { icon: 'key', heading: 'No scopes yet' }, 'A scope is one thing an app may do, such as reading orders. Roles put them together for people.', main('New scope', addScope, { slot: 'actions' }))];
  return [actions, el('p', { class: 'quiet' }, 'Each column is a role, each line something an app may do. Ticks count at once.'),
    el('div', { class: 'matrix' }, el('table', {},
      el('thead', {}, el('tr', {}, el('th', { scope: 'col' }, 'Scope'), roleNames.map((r) => el('th', { scope: 'col' },
        el('span', { class: 'row' }, r, r === d.default_role && badge('Default'), more(`More for ${r}`, item('Delete role\u2026', () => dropRole(r), { icon: 'trash', intent: 'danger' }))))), el('th', {}))),
      el('tbody', {}, names.map((s) => el('tr', {}, el('th', { scope: 'row' }, el('code', {}, s), el('small', {}, scopes[s])),
        roleNames.map((r) => el('td', {}, box(r, s))),
        el('td', {}, el('forgo-icon-button', { icon: 'trash', size: 'sm', label: `Delete ${s}`, onclick: () => dropScope(s) })))))))];
}

/* ── Links ────────────────────────────────────────────────────────── */

function links(d) {
  const rows = el('div', { class: 'stack' });
  const add = (l = {}) => {
    const row = el('div', { class: 'link-row' }, input('label', { value: l.label, required: true, placeholder: 'Open Shop', 'aria-label': 'Text' }),
      input('url', { value: l.url, type: 'url', required: true, placeholder: 'https://shop.example.com', 'aria-label': 'Address' }),
      el('forgo-icon-button', { icon: 'x', label: 'Remove', onclick: () => row.remove() }));
    rows.append(row);
    return row;
  };
  (d.links?.length ? d.links : [{}]).forEach(add);
  const form = el('form', { class: 'stack', onsubmit: (e) => {
    e.preventDefault();
    const v = new FormData(form), label = v.getAll('label'), url = v.getAll('url');
    act(() => api('PUT', domain(d.domain_id), { links: label.map((text, i) => ({ label: text, url: url[i] })) }), 'Links saved');
  } }, rows, el('div', { class: 'row' }, el('forgo-button', { variant: 'solid', intent: 'accent' }, 'Save'),
    button('Another link', () => add().firstChild.focus(), { icon: 'plus' })));
  return [null, el('p', { class: 'quiet' }, 'People see these on their account page.'), el('forgo-card', { class: 'form' }, form)];
}

/* ── Settings ─────────────────────────────────────────────────────── */

async function settings(d, again, go) {
  const { roles } = await api('GET', at`/roles?domain_id=${d.domain_id}`);
  const form = el('form', { class: 'stack', onsubmit: async (e) => {
    e.preventDefault();
    const v = Object.fromEntries(new FormData(form));
    if (await act(() => api('PUT', domain(d.domain_id), { ...v, discoverable: 'discoverable' in v, members_only: 'members_only' in v }), 'Domain saved')) again();
  } },
  field('Name', input('display_name', { value: d.display_name, required: true })),
  field('Description', input('description', { value: d.description }), { hint: 'People see it on their account page.' }),
  field('Icon', input('icon_url', { value: d.icon_url, type: 'url' }), { optional: 'optional', hint: 'The address of a square picture.' }),
  field('Audience', input('audience_url', { value: d.audience_url, type: 'url' }), { hint: 'Who its tokens are for. Each domain needs its own.' }),
  field('Default role', el('forgo-select', { name: 'default_role', value: d.default_role || '' }, options([['', 'None'], ...Object.keys(roles).map((r) => [r, r])])), { hint: 'What people have when they start using it.' }),
  toggle('discoverable', 'Show it to everybody on their account page', d.discoverable),
  toggle('members_only', 'Only people with a role may sign in', d.members_only),
  el('div', { class: 'row' }, el('forgo-button', { variant: 'solid', intent: 'accent' }, 'Save')));
  return [null, el('forgo-card', { class: 'form' }, form),
    el('div', { class: 'danger' }, el('p', {}, 'Its clients, scopes and roles go with it, and nobody can sign in to it any more.'),
      button('Delete domain\u2026', async () => {
        if (await sure('Its clients, scopes and roles go with it. This can\u2019t be undone.', `Delete ${d.display_name || d.domain_id}?`, 'Delete domain')
          && await act(() => api('DELETE', domain(d.domain_id)), 'Domain deleted')) go('/admin/domains');
      }, { intent: 'danger' }))];
}
