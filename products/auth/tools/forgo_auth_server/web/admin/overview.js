/* Overview: what needs somebody first, then how things are. */
import { api, el, heading, button, person, time, count } from './lib.js';
import { what, actor } from './log.js';

const tile = (n, label, href) => el('a', { class: 'tile', href },
  el('strong', {}, Number(n || 0).toLocaleString()), el('span', {}, label));

export async function overview(view) {
  const [stats, pending, log] = await Promise.all([
    api('GET', '/logs/stats'), api('GET', '/users?status=0&limit=5'), api('GET', '/logs?limit=8&dir=desc')]);

  const needs = [];
  if (pending.total) needs.push(el('forgo-card', { heading: `${count(pending.total, 'person', 'people')} waiting for approval` },
    el('div', { class: 'stack' }, pending.users.map(person)),
    button('Review them', null, { slot: 'footer', size: 'sm', 'data-go': '/admin/users?status=0' })));
  const failed = stats.login_failures_24h;
  if (failed) needs.push(el('forgo-card', { heading: `${count(failed, 'failed sign-in')} in 24 hours` },
    el('p', {}, failed > stats.logins_24h ? 'More than those that worked. Somebody may be guessing codes.'
      : 'Some are normal: a mistyped code, or one that came too late.'),
    button('See them', null, { slot: 'footer', size: 'sm', 'data-go': '/admin/logs?type=user.login.failed' })));

  view.replaceChildren(
    heading('Overview'),
    needs.length ? el('section', {}, el('h2', {}, 'Needs you'), el('div', { class: 'cards' }, needs))
      : el('forgo-alert', { intent: 'success' }, 'Nothing needs you right now.'),
    el('section', {}, el('h2', {}, 'In 24 hours'), el('div', { class: 'tiles' },
      tile(stats.logins_24h, 'Sign-ins', '/admin/logs?type=user.login.success'),
      tile(stats.login_failures_24h, 'Failed sign-ins', '/admin/logs?type=user.login.failed'),
      tile(stats.tokens_granted_24h, 'Tokens given', '/admin/logs?type=oauth.token.granted'),
      tile(stats.admin_actions_24h, 'Changes by admins', '/admin/logs?type=admin.'))),
    el('section', {}, el('h2', {}, 'Now'), el('div', { class: 'tiles' },
      tile(stats.users, 'Users', '/admin/users'), tile(stats.sessions, 'Users signed in', '/admin/sessions'),
      tile(stats.invites, 'Open invites', '/admin/invites'), tile(stats.domains, 'Domains', '/admin/domains'))),
    el('section', {}, el('h2', {}, 'Latest'), el('ul', { class: 'latest' }, log.events.map((e) =>
      el('li', {}, what(e), actor(e), time(e.timestamp))))));
}
overview.live = ['stats', 'users'];
