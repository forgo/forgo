/* Users, with one of them in the panel. */
import { ForgoPrompt } from '/static/ui/src/components/modal/modal.js';
import {
  api, act, at, sure, el, heading, button, main, badge, item, more, field, input, toggle, options,
  lines, list, toEach, count, person, device, time, when, openPanel, closePanel, askInPanel, ForgoToast,
} from './lib.js';

export const STATUS = {
  0: ['Waiting for approval', 'warn'],
  1: ['Active', 'success'],
  2: ['Disabled', 'danger'],
  3: ['Email not verified', 'neutral'],
  4: ['No authenticator yet', 'neutral'],
};
const status = (u) => badge(...(STATUS[u.status] || [u.status_name]));
const user = (id, rest = '') => at`/users/${id}` + rest;

let table = null;
const changed = () => table?.refresh();

export function users(view, [id], query, go) {
  table = list({
    path: '/users', key: 'users', id: 'user_id', 'column-menu': true,
    sort: { key: 'username', direction: 'ascending' },
    params: { status: 'status' },
    columns: [
      { key: 'username', label: 'User', filter: 'none', cell: person },
      { key: 'status', label: 'Status', type: 'choice', cell: status,
        options: Object.entries(STATUS).map(([value, [label]]) => ({ value, label })) },
      { key: 'has_totp', label: 'Signs in with', filter: 'none', noSort: true,
        cell: (u) => (u.has_totp ? 'Authenticator' : u.has_email ? 'Code by email' : 'Nothing yet') },
      { key: 'created_at', label: 'Joined', align: 'start', filter: 'none', cell: (u) => time(u.created_at) },
    ],
    selection: (t) => [
      button('Approve', () => toEach(t, (u) => api('POST', user(u.user_id, '/approve')), (n) => `${count(n, 'user')} approved`), { size: 'sm' }),
      button('Sign out', () => toEach(t, (u) => api('DELETE', user(u.user_id, '/sessions')), (n) => `${count(n, 'user')} signed out`), { size: 'sm' }),
      button('Disable', async () => {
        if (await sure('They are signed out, and can\u2019t sign in until you enable them again.', `Disable ${count(t.selected.length, 'user')}?`, 'Disable'))
          toEach(t, (u) => api('POST', user(u.user_id, '/disable')), (n) => `${count(n, 'user')} disabled`);
      }, { size: 'sm', intent: 'danger' }),
    ],
    empty: { attrs: { icon: 'user', heading: 'Nobody found' }, text: 'Try fewer letters, or another filter.' },
  });
  if (query.has('status')) table.filters = { status: { values: [STATUS[query.get('status')]?.[0]] } };
  view.replaceChildren(heading('Users', 'Everybody who can sign in, and those who will.',
    main('New user', () => newUser(go), { icon: 'plus' })), table);
  if (id) showUser(id, go);
  return { refresh: changed, detail: (d) => (d ? showUser(d, go) : closePanel()) };
}
users.live = ['users'];

/* ── One user ─────────────────────────────────────────────────────── */

async function showUser(id, go) {
  const close = () => go('/admin/users');
  let u, roles, sessions, domains;
  try {
    [u, { roles }, { sessions }, { domains }] = await Promise.all([
      api('GET', user(id)), api('GET', user(id, '/roles')), api('GET', user(id, '/sessions')), api('GET', '/domains?limit=100')]);
  } catch (e) {
    ForgoToast.err(e.message);
    close();
    return;
  }
  const again = () => { changed(); showUser(id, go); };
  const change = async (what, body, said, undo) => {
    if (await act(() => api('PUT', user(id), body), said,
      undo && { action: 'Undo', onAction: () => change(what, undo, `${what} changed back`) })) again();
  };
  const ask = (text, title, value) => ForgoPrompt.show(text, { title, value, confirmText: 'Change' });

  const rename = async () => {
    const v = (await ask('What other people see.', 'Change display name', u.display_name))?.trim();
    if (v && v !== u.display_name) change('Name', { display_name: v }, 'Name changed', { display_name: u.display_name });
  };
  const username = async () => {
    const v = (await ask(`They sign in with it, and aren\u2019t told. Anybody can take @${u.username} then.`, 'Change username', u.username))?.trim();
    if (v && v !== u.username) change('Username', { username: v }, `Now @${v}`, { username: u.username });
  };
  const email = async () => {
    const v = (await ask('They aren\u2019t told, and the new address isn\u2019t verified.', 'Change email address', ''))?.trim();
    if (v) change('Email', { email: v }, 'Email address changed');
  };
  const disable = () => act(() => api('POST', user(id, '/disable')), `@${u.username} is disabled`,
    { action: 'Undo', onAction: enable }).then(again);
  const enable = () => act(() => api('POST', user(id, '/enable')), `@${u.username} is enabled`).then(again);
  const approve = () => act(() => api('POST', user(id, '/approve')), `@${u.username} is approved`).then(again);
  const remove = async () => {
    if (!(await sure('They are signed out and lose access to every app. This can\u2019t be undone.', `Delete @${u.username}?`, 'Delete user'))) return;
    if (await act(() => api('DELETE', user(id)), `@${u.username} is deleted`)) { changed(); closePanel(); }
  };

  const unverified = u.has_email && !u.email_verified;
  const next = u.status === 0 ? main('Approve', approve) : u.status === 2 ? main('Enable', enable) : null;

  openPanel(el('span', { class: 'person' },
    el('forgo-avatar', { name: u.display_name, 'aria-hidden': 'true' }),
    el('span', {}, el('strong', {}, u.display_name), el('small', {}, `@${u.username}`))),
  el('div', { class: 'stack loose' },
    el('div', { class: 'row' }, status(u), el('span', { class: 'gap' }), next,
      unverified && button('Send verification', () => act(() => api('POST', user(id, '/send-verification')), 'Email sent')),
      more(`More for @${u.username}`,
        unverified && item('Mark email as verified', () => change('Email', { email_verified: 1, status: 1 }, 'Email marked as verified'), { icon: 'check' }),
        item('Sign out everywhere', () => act(() => api('DELETE', user(id, '/sessions')), 'Signed out everywhere').then(again)),
        el('hr'),
        u.status !== 2 && u.status !== 0 && item('Disable', disable, { intent: 'danger' }),
        item('Delete\u2026', remove, { icon: 'trash', intent: 'danger' }))),
    lines(
      ['Display name', u.display_name, button('Change', rename, { size: 'sm' })],
      ['Username', `@${u.username}`, button('Change', username, { size: 'sm' })],
      ['Email', u.has_email ? badge(u.email_verified ? 'Verified' : 'Not verified', u.email_verified ? 'success' : 'warn') : 'None', button('Change', email, { size: 'sm' })],
      ['Authenticator', u.has_totp ? badge('On', 'success') : 'Not set up'],
      ['Joined', when(u.created_at)],
      ['ID', [el('code', { id: 'user-id' }, u.user_id), el('forgo-copy-button', { for: 'user-id', label: 'Copy ID', size: 'sm' })]]),
    rolesOf(u, roles, domains, again),
    sessionsOf(u, sessions, again)), close);
}

function rolesOf(u, roles, domains, again) {
  const name = (id) => domains.find((d) => d.domain_id === id)?.display_name || id;
  const pick = el('forgo-select', { placeholder: 'Add a role\u2026', 'aria-label': 'Role to add' });
  Promise.all(domains.map((d) => api('GET', at`/roles?domain_id=${d.domain_id}`))).then((all) => {
    const has = new Set(roles.map((r) => `${r.domain_id} ${r.role_name}`));
    pick.setOptions(all.flatMap((r) => Object.keys(r.roles).filter((role) => !has.has(`${r.domain_id} ${role}`))
      .map((role) => ({ value: `${r.domain_id} ${role}`, label: `${role} in ${name(r.domain_id)}` }))));
  }).catch(() => {});
  /* neither name has a space */
  pick.addEventListener('change', async () => {
    const [domain_id, role] = pick.value.split(' ');
    if (role && await act(() => api('POST', user(u.user_id, '/roles'), { role, domain_id }), `${role} in ${name(domain_id)}: added`)) again();
  });
  return el('section', {}, el('h2', {}, 'Roles'),
    roles.length ? el('ul', { class: 'items' }, roles.map((r) => el('li', {},
      el('span', {}, el('strong', {}, r.role_name), ` in ${r.domain_id ? name(r.domain_id) : 'no domain, so it does nothing'}`),
      el('forgo-icon-button', { icon: 'x', size: 'sm', label: `Remove ${r.role_name}`, onclick: () => {
        const add = () => act(() => api('POST', user(u.user_id, '/roles'), { role: r.role_name, domain_id: r.domain_id }), 'Role given back').then(again);
        act(() => api('DELETE', user(u.user_id, at`/roles/${r.role_name}?domain_id=${r.domain_id}`)), `${r.role_name} removed`,
          { action: 'Undo', onAction: add }).then(again);
      } })))) : el('p', { class: 'quiet' }, 'None. They get a domain\u2019s default role when they start using it.'), pick);
}

function sessionsOf(u, sessions, again) {
  return el('section', {}, el('h2', {}, 'Signed in'),
    sessions.length ? el('ul', { class: 'items' }, sessions.map((s) => el('li', {},
      el('span', { title: s.user_agent }, el('strong', {}, device(s.user_agent)), el('small', {}, `${s.ip || ''} \u00b7 `, time(s.created_at))),
      button('Sign out', () => act(() => api('DELETE', user(u.user_id, at`/sessions/${s.session_id}`)), 'Signed out').then(again), { size: 'sm' }))))
      : el('p', { class: 'quiet' }, 'Nowhere right now.'));
}

/* ── A new one ────────────────────────────────────────────────────── */

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const base32 = (bytes) => [...bytes].map((b) => b.toString(2).padStart(8, '0')).join('').match(/.{1,5}/g)
  .map((b) => BASE32[parseInt(b.padEnd(5, '0'), 2)]).join('');

export function newUser(go) {
  let secret = '';
  const name = input('username', { prefix: '@', id: 'new-username', required: true, autofocus: true, pattern: '[a-z][a-z0-9_]{0,31}', title: '1-32 lowercase letters, digits, underscores' });
  const nameField = field('Username', name, { hint: 'They sign in with it.' });
  const code = el('div', { class: 'stack' }, el('p', { class: 'quiet' }, 'For somebody beside you, who scans the code now. Others set it up themselves when they sign in.'),
    button('Make a code', (e) => {
      const bytes = crypto.getRandomValues(new Uint8Array(20));
      secret = [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
      const issuer = encodeURIComponent(location.hostname), key = base32(bytes);
      const qr = el('div', { class: 'qr' });
      qr.innerHTML = QR.toSVG(`otpauth://totp/${issuer}:${encodeURIComponent(name.value || 'user')}?secret=${key}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`, 5);
      e.currentTarget.replaceWith(qr, el('p', { class: 'note' }, 'Or by hand: ', el('code', {}, key)));
    }, { size: 'sm' }));
  const form = askInPanel('New user', [
    nameField,
    field('Display name', input('display_name', { required: true, maxlength: 127 })),
    field('Email', input('email', { type: 'email' }), { hint: 'Codes for signing in go there.', optional: 'optional' }),
    toggle('email_verified', 'I know that the address is theirs'),
    el('forgo-accordion-item', { heading: 'More' }, el('div', { class: 'stack' },
      field('Status', el('forgo-select', { name: 'status', value: '1' }, options(Object.entries(STATUS).map(([v, [text]]) => [v, text])))),
      el('h3', {}, 'Authenticator'), code)),
  ], 'Create user', async (v) => {
    const body = { username: v.username, display_name: v.display_name.trim(), status: Number(v.status ?? 1) };
    if (v.email) body.email = v.email;
    if (v.email_verified) body.email_verified = 1;
    if (secret) body.totp_secret = secret;
    const made = await api('POST', '/users', body);
    ForgoToast.ok(`@${v.username} is created`);
    changed();
    go(at`/admin/users/${made.user_id}`);
  });
  forgoNameCheck(name, nameField, form.querySelector('forgo-button:not([type])'), (n) => !n);
}
