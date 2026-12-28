/* Invites, sessions and usernames. */
import {
  api, act, at, el, heading, button, main, badge, field, input, options, list, toEach, count,
  person, device, time, address, askInPanel, showOnce, ForgoToast,
} from './lib.js';

/* ── Invites ──────────────────────────────────────────────────────── */

export function invites(view) {
  const table = list({
    path: '/invites', key: 'invites', id: 'code',
    columns: [
      { key: 'code', label: 'Invite', cell: (i) => el('code', {}, `\u2026${i.code.slice(-8)}`) },
      { key: 'reserved_username', label: 'For', noSort: true, cell: (i) => (i.reserved_username ? `@${i.reserved_username}` : 'Anybody') },
      { key: 'created_by', label: 'Made by' },
      { key: 'expires_at', label: 'Status', align: 'start', cell: (i) => (i.used ? badge('Used', 'success')
        : i.expires_at * 1000 < Date.now() ? badge('Expired') : el('span', {}, 'Expires ', time(i.expires_at))) },
      { key: 'act', label: 'Actions', noSort: true, align: 'end', cell: (i) => (i.used ? '' : el('span', { class: 'row end' },
        el('forgo-copy-button', { value: `${location.origin}/invite/${i.code}`, label: 'Copy link', size: 'sm' }),
        button('Withdraw', () => act(() => api('DELETE', at`/invites/${i.code}`), 'Invite withdrawn').then(() => table.refresh()), { size: 'sm' }))) },
    ],
    empty: { attrs: { icon: 'mail', heading: 'No invites' }, text: 'An invite is a link with which somebody makes their own account.' },
  });
  view.replaceChildren(heading('Invites', 'Links with which people make their own account.',
    main('New invite', () => newInvite(() => table.refresh()), { icon: 'plus' })), table);
  return { refresh: () => table.refresh() };
}

export function newInvite(made) {
  const name = input('reserved_username', { prefix: '@', autofocus: true, pattern: '[a-z][a-z0-9_]{0,31}', title: '1-32 lowercase letters, digits, underscores' });
  const nameField = field('Username', name, { hint: 'Kept for them. Without one they choose.', optional: 'optional' });
  const form = askInPanel('New invite', [nameField,
    field('Works for', el('forgo-select', { name: 'ttl', value: '86400' }, options([['3600', '1 hour'], ['86400', '1 day'], ['604800', '1 week'], ['2592000', '1 month']]))),
  ], 'Create invite', async (v) => {
    const body = { ttl: Number(v.ttl) };
    if (v.reserved_username) body.reserved_username = v.reserved_username;
    const { code } = await api('POST', '/invites', body);
    made?.();
    showOnce('Invite created', 'Whoever has this link can make an account. It works once.', `${location.origin}/invite/${code}`, 'Copy link');
  });
  forgoNameCheck(name, nameField, form.querySelector('forgo-button:not([type])'), (n) => !n);
}

/* ── Sessions ─────────────────────────────────────────────────────── */

const METHODS = { email_otp: 'Code by email', totp: 'Authenticator', recovery: 'Recovery code', invite: 'Invite' };

export function sessions(view) {
  const end = (s) => api('DELETE', at`/users/${s.user_id}/sessions/${s.session_id}`);
  const table = list({
    path: '/sessions', key: 'sessions', id: 'session_id',
    sort: { key: 'created_at', direction: 'descending' },
    params: { auth_method: 'method' },
    columns: [
      { key: 'username', label: 'User', noSort: true, filter: 'none', cell: person },
      { key: 'user_agent', label: 'Device', noSort: true, filter: 'none', cell: (s) => el('span', { title: s.user_agent }, device(s.user_agent)) },
      { key: 'ip', label: 'From', noSort: true, filter: 'none', cell: (s) => address(s.ip) },
      { key: 'auth_method', label: 'Signed in with', type: 'choice', options: Object.entries(METHODS).map(([value, label]) => ({ value, label })), cell: (s) => METHODS[s.auth_method] || s.auth_method },
      { key: 'created_at', label: 'Since', align: 'start', filter: 'none', cell: (s) => time(s.created_at) },
      { key: 'act', label: 'Actions', noSort: true, filter: 'none', align: 'end', cell: (s) => button('Sign out',
        () => act(() => end(s), 'Signed out').then(() => table.refresh()), { size: 'sm' }) },
    ],
    selection: (t) => button('Sign out', () => toEach(t, end, (n) => `${count(n, 'session')} ended`), { size: 'sm', intent: 'danger' }),
    empty: { attrs: { icon: 'user', heading: 'No user is signed in' }, text: 'Signing in with the admin token isn\u2019t a session of a user, so it doesn\u2019t show here. The audit log has it.' },
  });
  view.replaceChildren(heading('Sessions', 'Where users are signed in right now.'), table);
  return { refresh: () => table.refresh() };
}
sessions.live = ['sessions'];

/* ── Usernames ────────────────────────────────────────────────────── */

const LISTS = {
  reserved: { title: 'Reserved', text: 'Kept for an invite, or for you. Nobody else can take them.', add: 'Reserve names', undo: 'Release', none: 'No reserved names' },
  blocked: { title: 'Blocked', text: 'Nobody can have them.', add: 'Block names', undo: 'Unblock', none: 'No blocked names' },
};

/* A name an invite brought has the server's words for it; one that was reserved
   before has its own reason, and stays reserved when the invite goes. */
const why = (n) => (!n.invite_code ? n.reason || '\u2014'
  : !n.reason || n.reason === 'pre-reserved for invite' ? 'Kept for an invite' : `${n.reason}, and kept for an invite`);

export function usernames(view, [which = 'reserved'], _, go) {
  const l = LISTS[which] || LISTS.reserved;
  const path = `/usernames/${which}`;
  const drop = (rows) => api('POST', `${path}/batch-delete`, { usernames: rows.map((r) => r.username) });
  const table = list({
    path, key: which, id: 'username',
    columns: [
      { key: 'username', label: 'Name', cell: (n) => `@${n.username}` },
      { key: 'reason', label: 'Why', noSort: true, cell: why },
    ],
    selection: (t) => button(l.undo, async () => {
      const rows = [...t.selected];
      if (await act(() => drop(rows), `${count(rows.length, 'name')}: done`)) { t.selected = []; t.refresh(); }
    }, { size: 'sm' }),
    empty: { attrs: { icon: 'user', heading: l.none } },
  });
  const tabs = el('forgo-tabs-line', { value: which, span: 'fit-content', justify: 'left', 'aria-label': 'Usernames' },
    Object.entries(LISTS).map(([value, x]) => el('forgo-tab', { value }, x.title)));
  tabs.addEventListener('change', (e) => go(`/admin/usernames/${e.detail.value}`));
  view.replaceChildren(heading('Usernames', l.text, main(l.add, () => {
    askInPanel(l.add, [
      field('Names', el('forgo-tags', { name: 'names', required: true, placeholder: 'One or more, with Enter after each' })),
      field('Why', input('reason'), { optional: 'optional' }),
    ], l.add, async (v, form) => {
      const names = new FormData(form).getAll('names').map((n) => n.trim().replace(/^@/, '')).filter(Boolean);
      const { count: n } = await api('POST', `${path}/batch`, { items: names.map((username) => ({ username, reason: v.reason || '' })) });
      ForgoToast.ok(`${count(n ?? names.length, 'name')} added`);
      table.refresh();
      document.getElementById('panel').hide();
    });
  }, { icon: 'plus' })), tabs, table);
  return { refresh: () => table.refresh() };
}
