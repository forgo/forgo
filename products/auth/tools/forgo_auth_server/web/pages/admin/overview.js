/**
 * Overview tab — stat cards and summary data.
 */
import { api } from '../../shared/api.js';
import { esc } from '../../shared/escape.js';
import { loadedTabs } from './state.js';

export async function loadOverview() {
  const { data } = await api('GET', '/admin/api/v1/logs/stats');
  renderOverviewStats(data);
}

export function renderOverviewStats(data) {
  var el = document.getElementById('overview-stats');
  if (!el) return;

  function card(value, label, href) {
    return (
      '<a class="stat-card" href="' +
      esc(href) +
      '"><span class="stat-value">' +
      value +
      '</span><span class="stat-label">' +
      esc(label) +
      '</span></a>'
    );
  }

  var h =
    '<div class="stat-section">' +
    '<div class="stat-section-title">Resources</div>' +
    '<div class="stat-row">' +
    card(data.domains || 0, 'Domains', '/admin/domains') +
    card(data.users || 0, 'Users', '/admin/users') +
    card(data.invites || 0, 'Pending Invites', '/admin/users/invites') +
    card(data.sessions || 0, 'Active Sessions', '/admin/users/sessions') +
    '</div></div>' +
    '<div class="stat-section">' +
    '<div class="stat-section-title">Activity (24h)</div>' +
    '<div class="stat-row">' +
    card(
      data.logins_24h || 0,
      'Logins',
      '/admin/logs?l_type=user.login.success',
    ) +
    card(
      data.login_failures_24h || 0,
      'Failed Logins',
      '/admin/logs?l_type=user.login.failed',
    ) +
    card(
      data.tokens_granted_24h || 0,
      'Tokens Granted',
      '/admin/logs?l_type=oauth.token.granted',
    ) +
    card(
      data.admin_actions_24h || 0,
      'Admin Actions',
      '/admin/logs?l_type=admin.user,admin.client,admin.domain,admin.invite,admin.config',
    ) +
    '</div></div>';

  el.innerHTML = h;
}

export function updateOverview(data) {
  renderOverviewStats(data);
}

export function refreshOverview() {
  if (loadedTabs['overview']) {
    loadedTabs['overview'] = false;
    const active = document.querySelector('.nav-item.active');
    if (active && active.dataset.tab === 'overview') loadOverview();
  }
}
