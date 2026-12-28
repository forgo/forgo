/**
 * User detail view — profile, roles, sessions for a single user.
 */
import { api } from '../../../shared/api.js';
import { esc } from '../../../shared/escape.js';
import {
  _detailUserId,
  _prevTab,
  STATUS_LABELS,
  STATUS_BADGE,
  setDetailUserId,
  setPrevTab,
} from '../state.js';
import { msg, parseUA } from '../util.js';

/* switchTab is injected from the orchestrator to avoid circular deps */
let _switchTab = null;
export function setSwitchTab(fn) { _switchTab = fn; }

/* buildUserActions is injected from users.js to avoid circular deps */
let _buildUserActions = null;
export function setBuildUserActions(fn) { _buildUserActions = fn; }

export function refreshUserDetailIfOpen(id) {
  const panel = document.getElementById('tab-user-detail');
  if (panel && panel.classList.contains('active')) showUserDetail(id);
}

export async function showUserDetail(userId, push) {
  if (push === undefined) push = true;
  setDetailUserId(userId);

  const active = document.querySelector('.nav-item.active');
  if (active) setPrevTab(active.dataset.tab);

  if (push) {
    history.pushState(
      { tab: 'user-detail', userId: userId },
      '',
      '/admin/users/' + userId,
    );
  }

  document
    .querySelectorAll('.tab-panel')
    .forEach((el) => el.classList.remove('active'));
  document
    .querySelectorAll('.nav-item')
    .forEach((el) => el.classList.remove('active'));

  const panel = document.getElementById('tab-user-detail');
  panel.style.display = '';
  panel.classList.add('active');

  const el = document.getElementById('user-detail-content');
  el.innerHTML = '<div class="empty">Loading...</div>';

  const [userRes, rolesRes, sessionsRes] = await Promise.all([
    api('GET', '/admin/api/v1/users/' + userId),
    api('GET', '/admin/api/v1/users/' + userId + '/roles'),
    api('GET', '/admin/api/v1/users/' + userId + '/sessions'),
  ]);
  const u = userRes.data;
  if (u.error) {
    el.innerHTML = '<div class="empty">User not found.</div>';
    return;
  }
  const roles = rolesRes.data.roles || [];
  const sessions = sessionsRes.data.sessions || [];

  const statusBadge = STATUS_BADGE[u.status] || '';
  const statusLabel = u.status_name || STATUS_LABELS[u.status] || 'unknown';

  const userActions = _buildUserActions ? _buildUserActions(u) : '';

  let h =
    '<div class="detail-header">' +
    '<h2>@' +
    esc(u.username) +
    '</h2>' +
    '<span class="text-muted text-sm">' +
    esc(u.display_name) +
    '</span>' +
    '<span class="badge ' +
    statusBadge +
    '">' +
    esc(statusLabel) +
    '</span>' +
    '</div>';

  h +=
    '<div class="table-wrap mb-4"><table>' +
    '<tr><td class="text-muted" style="width:100px">User ID</td>' +
    '<td><code class="text-xs">' +
    esc(u.user_id) +
    '</code></td></tr>' +
    '<tr><td class="text-muted">Email</td><td>' +
    (u.has_email
      ? u.email_verified
        ? '<span class="badge badge-public">verified</span>'
        : '<span class="badge badge-pending">unverified</span>'
      : '<span class="text-muted">none</span>') +
    '</td></tr>' +
    '<tr><td class="text-muted">TOTP</td><td>' +
    (u.has_totp
      ? '<span class="badge badge-public">enabled</span>'
      : '<span class="text-muted">none</span>') +
    '</td></tr>' +
    '<tr><td class="text-muted">Created</td><td>' +
    new Date(u.created_at * 1000).toLocaleDateString() +
    '</td></tr>' +
    '</table></div>';

  h += '<div class="mb-4">' + userActions + '</div>';

  h += '<h3>Roles</h3>';
  if (roles.length) {
    h += '<div class="mb-2">';
    roles.forEach((r) => {
      h +=
        '<span class="scope-pill" style="margin-right:6px">' +
        esc(r.role_name) +
        ' <span class="text-muted">' +
        (r.domain_id ? 'in ' + esc(r.domain_id) : 'in no domain: no effect') +
        '</span>' +
        ' <a href="#" data-action="remove-user-role" data-id="' +
        esc(u.user_id) +
        '" data-id2="' +
        esc(roleKey(r.domain_id, r.role_name)) +
        '" class="link-danger" style="margin-left:4px" title="Remove">&times;</a></span>';
    });
    h += '</div>';
  } else {
    h += '<div class="text-muted mb-2">No roles assigned.</div>';
  }
  h +=
    '<div class="form-inline mb-4">' +
    '<forgo-select id="ud-role-select" placeholder="Add role..."></forgo-select>' +
    '<button class="btn-primary btn-sm" data-action="add-user-role" data-id="' +
    esc(u.user_id) +
    '">Add</button></div>';

  h += '<h3>Sessions</h3><div id="ud-sessions">';
  if (sessions.length) {
    h +=
      '<div class="table-wrap"><table><tr><th>Method</th><th>IP</th><th>Device</th><th>Created</th><th>Expires</th><th></th></tr>';
    sessions.forEach((s) => {
      h +=
        '<tr><td>' +
        esc(s.auth_method) +
        '</td>' +
        '<td>' +
        (s.ip
          ? '<span class="text-mono text-xs">' + esc(s.ip) + '</span>'
          : '<span class="text-muted">\u2014</span>') +
        '</td>' +
        '<td>' +
        (s.user_agent
          ? '<span title="' +
            esc(s.user_agent) +
            '" class="text-xs" style="cursor:help">' +
            esc(parseUA(s.user_agent)) +
            '</span>'
          : '<span class="text-muted">\u2014</span>') +
        '</td>' +
        '<td class="text-muted text-xs">' +
        new Date(s.created_at * 1000).toLocaleString() +
        '</td>' +
        '<td class="text-muted text-xs">' +
        new Date(s.expires_at * 1000).toLocaleString() +
        '</td>' +
        '<td><button class="btn-danger btn-sm" data-action="revoke-session" data-id="' +
        esc(u.user_id) +
        '" data-id2="' +
        esc(s.session_id) +
        '">Revoke</button></td></tr>';
    });
    h += '</table></div>';
    h +=
      '<div class="mt-2"><button class="btn-danger btn-sm" data-action="revoke-user-sessions" data-id="' +
      esc(u.user_id) +
      '">Revoke All Sessions</button></div>';
  } else {
    h += '<div class="text-muted">No active sessions.</div>';
  }
  h += '</div>';

  el.innerHTML = h;

  const { data: dData } = await api('GET', '/admin/api/v1/domains?limit=100');
  const domList = dData.domains || [];
  const options = [];
  const assigned = new Set(roles.map((r) => roleKey(r.domain_id, r.role_name)));
  for (const dom of domList) {
    const { data: rData } = await api(
      'GET',
      '/admin/api/v1/roles?domain_id=' + encodeURIComponent(dom.domain_id),
    );
    Object.keys(rData.roles || {}).forEach((r) => {
      const value = roleKey(dom.domain_id, r);
      if (!assigned.has(value))
        options.push({
          value,
          label: r + ' in ' + (dom.display_name || dom.domain_id),
        });
    });
  }
  const sel = document.getElementById('ud-role-select');
  if (sel && sel.setOptions) sel.setOptions(options);
}

export function closeUserDetail() {
  setDetailUserId(null);
  document.getElementById('tab-user-detail').style.display = 'none';
  document.getElementById('tab-user-detail').classList.remove('active');
  if (_switchTab) _switchTab(_prevTab);
}

/* A role belongs to a domain. Neither name has a space. */
function roleKey(domainId, role) {
  return domainId + ' ' + role;
}

function splitRoleKey(key) {
  const at = key.indexOf(' ');
  return [key.slice(0, at), key.slice(at + 1)];
}

export async function addUserRoleFromDetail(userId) {
  const sel = document.getElementById('ud-role-select');
  if (!sel || !sel.value) {
    msg('Select a role first', false);
    return;
  }
  const [domain_id, role] = splitRoleKey(sel.value);
  const { status, data } = await api(
    'POST',
    '/admin/api/v1/users/' + userId + '/roles',
    { role, domain_id },
  );
  if (status < 300) {
    msg('Role "' + role + '" added', true);
    showUserDetail(userId);
  } else {
    msg(data.error || 'Failed', false);
  }
}

export async function removeUserRole(userId, key) {
  const [domain_id, role] = splitRoleKey(key);
  if (
    !(await ForgoConfirm.show('Remove role "' + role + '" from this user?', {
      title: 'Remove Role',
      danger: true,
    }))
  )
    return;
  const { status, data } = await api(
    'DELETE',
    '/admin/api/v1/users/' +
      userId +
      '/roles/' +
      encodeURIComponent(role) +
      '?domain_id=' +
      encodeURIComponent(domain_id),
  );
  if (status < 300) {
    msg('Role "' + role + '" removed', true);
    showUserDetail(userId);
  } else {
    msg(data.error || 'Failed', false);
  }
}

export async function revokeUserSessions(userId) {
  if (
    !(await ForgoConfirm.show(
      'Revoke all sessions for this user? They will be signed out.',
      { title: 'Revoke Sessions', danger: true },
    ))
  )
    return;
  const { status, data } = await api(
    'DELETE',
    '/admin/api/v1/users/' + userId + '/sessions',
  );
  if (status < 300) {
    msg('Sessions revoked (' + (data.revoked || 0) + ')', true);
    refreshUserDetailSessions(userId);
  } else {
    msg(data.error || 'Failed', false);
  }
}

export async function revokeSession(userId, sessionId) {
  const { status, data } = await api(
    'DELETE',
    '/admin/api/v1/users/' + userId + '/sessions/' + sessionId,
  );
  if (status < 300) {
    msg('Session revoked', true);
    refreshUserDetailSessions(userId);
  } else {
    msg(data.error || 'Failed', false);
  }
}

export async function refreshUserDetailSessions(userId) {
  const panel = document.getElementById('tab-user-detail');
  if (!panel || !panel.classList.contains('active')) return;
  const target = document.getElementById('ud-sessions');
  if (!target) return;
  const { data } = await api(
    'GET',
    '/admin/api/v1/users/' + userId + '/sessions',
  );
  const sessions = data.sessions || [];
  let h = '';
  if (sessions.length) {
    h +=
      '<div class="table-wrap"><table><tr><th>Method</th><th>IP</th><th>Device</th><th>Created</th><th>Expires</th><th></th></tr>';
    sessions.forEach((s) => {
      h +=
        '<tr><td>' +
        esc(s.auth_method) +
        '</td>' +
        '<td>' +
        (s.ip
          ? '<span class="text-mono text-xs">' + esc(s.ip) + '</span>'
          : '<span class="text-muted">\u2014</span>') +
        '</td>' +
        '<td>' +
        (s.user_agent
          ? '<span title="' +
            esc(s.user_agent) +
            '" class="text-xs" style="cursor:help">' +
            esc(parseUA(s.user_agent)) +
            '</span>'
          : '<span class="text-muted">\u2014</span>') +
        '</td>' +
        '<td class="text-muted text-xs">' +
        new Date(s.created_at * 1000).toLocaleString() +
        '</td>' +
        '<td class="text-muted text-xs">' +
        new Date(s.expires_at * 1000).toLocaleString() +
        '</td>' +
        '<td><button class="btn-danger btn-sm" data-action="revoke-session" data-id="' +
        esc(userId) +
        '" data-id2="' +
        esc(s.session_id) +
        '">Revoke</button></td></tr>';
    });
    h += '</table></div>';
    h +=
      '<div class="mt-2"><button class="btn-danger btn-sm" data-action="revoke-user-sessions" data-id="' +
      esc(userId) +
      '">Revoke All Sessions</button></div>';
  } else {
    h += '<div class="text-muted">No active sessions.</div>';
  }
  target.innerHTML = h;
}
