/* The audit log, and its events in words. */
import { el, heading, badge, list, at, time, api, address, device, options } from './lib.js';

const EVENTS = {
  'user.login.success': 'Signed in',
  'user.login.failed': 'Failed to sign in',
  'user.logout': 'Signed out',
  'user.registered': 'Registered',
  'user.recovery.success': 'Used a recovery code',
  'user.recovery.failed': 'Entered a wrong recovery code',
  'user.appeal': 'Appealed',
  'oauth.token.granted': 'Got a token',
  'oauth.token.revoked': 'Gave up a token',
  'oauth.authorize': 'Approved an app',
  'oauth.device': 'Answered a device',
  'invite.redeemed': 'Used an invite',
};
const MORE = {
  'user.totp_enrolled': 'Set up an authenticator',
  'user.domain.joined': 'Started using a domain',
  'user.display_name.changed': 'Changed their name',
  'user.username.changed': 'Changed their username',
  'user.email.changed': 'Changed their email address',
  'user.email_verified': 'Verified their email address',
  'user.self_deleted': 'Deleted their account',
  'oauth.authorize.denied': 'Refused an app',
  'oauth.device.approved': 'Approved a device',
  'oauth.device.denied': 'Refused a device',
  'admin.login': 'Signed in as admin',
  'admin.login.failed': 'Failed to sign in as admin',
  'admin.logout': 'Signed out as admin',
  'admin.user.created': 'Created a user',
  'admin.user.updated': 'Changed a user',
  'admin.user.approved': 'Approved a user',
  'admin.user.enabled': 'Enabled a user',
  'admin.user.disabled': 'Disabled a user',
  'admin.user.deleted': 'Deleted a user',
  'admin.user.role.added': 'Gave a role',
  'admin.user.role.removed': 'Took a role away',
  'admin.verification_sent': 'Sent a verification email',
  'admin.client.created': 'Created a client',
  'admin.client.deleted': 'Deleted a client',
  'admin.domain.created': 'Created a domain',
  'admin.domain.updated': 'Changed a domain',
  'admin.domain.deleted': 'Deleted a domain',
  'admin.invite.created': 'Made an invite',
  'admin.config.reloaded': 'Read the configuration again',
  'key.signing.rotated': 'Made a new signing key',
  'key.signing.retired': 'Retired a signing key',
};
/* What the server takes as the beginning of a type */
const KINDS = [...Object.entries(EVENTS),
  ['admin.user', 'Admin: users'], ['admin.client', 'Admin: clients'], ['admin.domain', 'Admin: domains'],
  ['admin.invite', 'Admin: invites'], ['admin.config', 'Admin: configuration'], ['key.', 'Keys']];

export function describe(e) {
  const known = MORE[e.event] || EVENTS[e.event];
  if (known) return known;
  const words = e.event.split('.').join(' ').replaceAll('_', ' ');
  return words[0].toUpperCase() + words.slice(1);
}

/* IDs of users to their names, as they become known */
const names = new Map();
let asked = new Set();
let answer = null;
function learn(id) {
  asked.add(id);
  answer ||= Promise.resolve().then(async () => {
    const ids = [...asked];
    asked = new Set();
    answer = null;
    const { users } = await api('GET', `/users/resolve?ids=${ids.join(',')}`).catch(() => ({ users: {} }));
    for (const i of ids) names.set(i, users[i]?.username || null);
  });
  return answer;
}

/* A user as a link with their name, anything else as it is */
function who(id) {
  if (!id?.startsWith('usr_')) return el('span', {}, id || '\u2014');
  const link = el('a', { href: at`/admin/users/${id}` }, names.get(id) ? `@${names.get(id)}` : id);
  if (!names.has(id)) learn(id).then(() => { if (names.get(id)) link.textContent = `@${names.get(id)}`; });
  return link;
}
export const actor = (e) => who(e.actor_id);

const REASONS = { bad_email_otp: 'Wrong code from an email', bad_totp: 'Wrong code from the authenticator', totp_reused: 'Code used twice',
  bad_code: 'Wrong recovery code', no_recovery_codes: 'Has no recovery codes', user_not_found: 'No such user', disabled: 'Is disabled', pending: 'Isn\u2019t approved yet' };
const METHODS = { email_otp: 'Code by email', totp: 'Authenticator', recovery_code: 'Recovery code' };

/* "reason=bad_totp ua=Mozilla/5.0 …" in words, with all of it on hovering */
function details(e) {
  const text = e.detail || '';
  const [, name, word] = /^(reason|method)=(\S+)/.exec(text) || [];
  const agent = / ?ua=(.*)$/s.exec(text)?.[1];
  const known = name === 'reason' ? REASONS[word] || word.replaceAll('_', ' ') : METHODS[word] || word;
  const said = name ? [known, agent && device(agent)].filter(Boolean).join(', ') : text;
  return el('span', { class: 'long', title: said === text ? null : text }, said || '\u2014');
}

/* What was done, and to whom or what */
export const what = (e) => el('span', {}, describe(e),
  e.target_id && e.target_id !== e.actor_id && [': ', who(e.target_id)]);

export function logs(view, _, query) {
  const period = el('forgo-segmented', { value: '', 'aria-label': 'How far back' },
    options([['3600', 'Hour'], ['86400', 'Day'], ['604800', 'Week'], ['', 'All']]));
  period.addEventListener('change', () => { table.page = 1; table.refresh(); });
  const table = list({
    path: '/logs', key: 'events', id: 'seq',
    sort: { key: 'timestamp', direction: 'descending' },
    params: { event: 'type' },
    also: () => ({ since: period.value && Math.floor(Date.now() / 1000 - period.value) }),
    tools: [period],
    columns: [
      { key: 'timestamp', label: 'When', filter: 'none', align: 'start', cell: (e) => time(e.timestamp) },
      { key: 'event', label: 'What', type: 'choice', options: KINDS.map(([value, label]) => ({ value, label })),
        cell: (e) => (e.severity ? badge(describe(e), e.severity > 1 ? 'danger' : 'warn') : what(e)) },
      { key: 'actor_id', label: 'Who', filter: 'none', cell: actor },
      { key: 'ip', label: 'From', filter: 'none', noSort: true, cell: (e) => address(e.ip) },
      { key: 'detail', label: 'Details', filter: 'none', noSort: true, cell: details },
    ],
    empty: { attrs: { icon: 'search', heading: 'Nothing found' } },
  });
  const type = query.get('type');
  if (type) table.filters = { event: { values: KINDS.filter(([k]) => k.startsWith(type)).map(([, label]) => label) } };
  view.replaceChildren(heading('Audit log', 'What happened, who did it, and where from.'), table);
  return { refresh: () => { if (table.page === 1) table.refresh(); } };
}
logs.live = ['audit'];
