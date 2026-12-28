/**
 * Users table — DataTable instance, user CRUD, buildUserActions.
 */
import { api } from '../../../shared/api.js';
import { esc } from '../../../shared/escape.js';
import { DataTable } from '../data-table.js';
import {
  _userCache,
  STATUS_LABELS,
  STATUS_BADGE,
} from '../state.js';
import { msg, requireField, clearError, showError, validateEmail } from '../util.js';
import { refreshOverview } from '../overview.js';
import { showUserDetail, closeUserDetail, refreshUserDetailIfOpen } from './user-detail.js';

export let usersTable;

export function initUsersTable() {
  usersTable = new DataTable({
    el: '#users-list',
    endpoint: '/admin/api/v1/users',
    dataKey: 'users',
    idKey: 'user_id',
    tabKey: 'users_list',
    urlKey: 'u',
    matchSSE: function (item, fv) {
      if (fv.status) {
        var vals = fv.status.split(',');
        if (!vals.includes(String(item.status))) return false;
      }
      if (fv.q) {
        var q = fv.q.toLowerCase();
        if (
          !(item.username || '').toLowerCase().includes(q) &&
          !(item.display_name || '').toLowerCase().includes(q)
        )
          return false;
      }
      return true;
    },
    columns: [
      {
        key: 'username',
        label: 'Username',
        sortable: true,
        filter: { type: 'text', placeholder: 'Search users...', paramKey: 'q' },
        render: (u) =>
          '<a href="/admin/users/' +
          esc(u.user_id) +
          '" data-action="show-user-detail" data-id="' +
          esc(u.user_id) +
          '"><code>@' +
          esc(u.username) +
          '</code></a>',
      },
      { key: 'display_name', label: 'Display Name', sortable: true },
      {
        key: 'status_name',
        label: 'Status',
        sortable: true,
        sortKey: 'status',
        filter: {
          type: 'multiselect',
          paramKey: 'status',
          options: [
            { value: '0', label: 'Pending' },
            { value: '1', label: 'Active' },
            { value: '2', label: 'Disabled' },
            { value: '3', label: 'Email unverified' },
            { value: '4', label: 'Setup required' },
          ],
        },
        render: (u) => {
          const badge = STATUS_BADGE[u.status] || '';
          const label = u.status_name || STATUS_LABELS[u.status] || 'unknown';
          return '<span class="badge ' + badge + '">' + esc(label) + '</span>';
        },
      },
      {
        key: 'has_email',
        label: 'Email',
        filter: {
          type: 'boolean',
          paramKey: 'has_email',
          trueLabel: 'Has email',
          falseLabel: 'No email',
        },
        render: (u) =>
          u.has_email
            ? u.email_verified
              ? '<span class="badge badge-public">verified</span>'
              : '<span class="badge badge-pending">unverified</span>'
            : '<span class="badge badge-muted">no email</span>',
      },
      {
        key: 'has_totp',
        label: 'TOTP',
        filter: {
          type: 'boolean',
          paramKey: 'has_totp',
          trueLabel: 'Enabled',
          falseLabel: 'Disabled',
        },
        render: (u) =>
          u.has_totp
            ? '<span class="badge badge-public">enabled</span>'
            : '<span class="badge badge-muted">disabled</span>',
      },
      {
        key: 'user_id',
        label: 'User ID',
        render: (u) => '<code class="scope-pill">' + esc(u.user_id) + '</code>',
      },
    ],
    actions: (u) => buildUserActions(u),
    pageSize: 10,
    defaultSort: 'username',
    emptyMessage: 'No users yet.',
    onLoad: function (rows) {
      rows.forEach(function (u) {
        if (u.user_id)
          _userCache[u.user_id] = {
            username: u.username,
            display_name: u.display_name,
          };
      });
    },
  });
  return usersTable;
}

export function buildUserActions(u) {
  const id = esc(u.user_id);
  let items = '';
  if (u.status === 0)
    items +=
      '<forgo-menu-item icon="check" data-action="approve-user" data-id="' +
      id +
      '">Approve</forgo-menu-item>';
  if (u.status === 2)
    items +=
      '<forgo-menu-item icon="check" data-action="enable-user" data-id="' +
      id +
      '">Enable</forgo-menu-item>';
  if (u.status === 1 || u.status === 3 || u.status === 4)
    items +=
      '<forgo-menu-item icon="x" data-action="disable-user" data-id="' +
      id +
      '">Disable</forgo-menu-item>';
  items +=
    '<forgo-menu-item icon="pencil" data-action="edit-display-name" data-id="' +
    id +
    '" data-id2="' +
    esc(u.display_name) +
    '">Edit Name</forgo-menu-item>';
  items +=
    '<forgo-menu-item icon="user" data-action="edit-username" data-id="' +
    id +
    '" data-id2="' +
    esc(u.username) +
    '">Edit Username</forgo-menu-item>';
  items +=
    '<forgo-menu-item icon="mail" data-action="edit-email" data-id="' +
    id +
    '">Edit Email</forgo-menu-item>';
  if (u.has_email && !u.email_verified) {
    items +=
      '<forgo-menu-item icon="mail" data-action="send-verification" data-id="' +
      id +
      '">Send Verification</forgo-menu-item>';
    items +=
      '<forgo-menu-item icon="shield" data-action="force-verify-email" data-id="' +
      id +
      '">Force Verify</forgo-menu-item>';
  }
  items +=
    '<forgo-menu-item icon="trash" data-variant="danger" data-action="del-user" data-id="' +
    id +
    '">Delete</forgo-menu-item>';
  return (
    '<forgo-menu>' +
    '<forgo-icon-button icon="dots-vertical" label="User actions" data-size="sm"></forgo-icon-button>' +
    items +
    '</forgo-menu>'
  );
}

/* ── TOTP helpers ─────────────────────────────────────────────────── */

function toBase32(bytes) {
  const c = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0,
    acc = 0,
    out = '';
  bytes.forEach((b) => {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += c[(acc >> bits) & 0x1f];
    }
  });
  if (bits > 0) out += c[(acc << (5 - bits)) & 0x1f];
  return out;
}

export function genTotp() {
  const bytes = new Uint8Array(20);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(
    '',
  );
  document.getElementById('u-totp').value = hex;

  const b32 = toBase32(bytes);
  const username = document.getElementById('u-username').value.trim() || 'user';
  const issuer = encodeURIComponent(location.hostname || 'forgo');
  const uri =
    'otpauth://totp/' +
    issuer +
    ':' +
    encodeURIComponent(username) +
    '?secret=' +
    b32 +
    '&issuer=' +
    issuer +
    '&algorithm=SHA1&digits=6&period=30';

  document.getElementById('u-totp-qr').innerHTML = QR.toSVG(uri, 6);
  document.getElementById('u-totp-b32').textContent = b32;
  document.getElementById('u-totp-setup').classList.remove('hidden');
  document.getElementById('u-totp-clear').classList.remove('hidden');
}

export function clearTotp() {
  document.getElementById('u-totp').value = '';
  document.getElementById('u-totp-setup').classList.add('hidden');
  document.getElementById('u-totp-clear').classList.add('hidden');
}

/* ── User CRUD ────────────────────────────────────────────────────── */

export async function addUser() {
  const username = requireField('u-username', 'Username');
  if (!username) return;
  const display_name = requireField('u-display', 'Display Name');
  if (!display_name) return;
  const status = parseInt(document.getElementById('u-status').value);
  const email = ((document.getElementById('u-email') || {}).value || '').trim();
  if (email) {
    clearError('u-email');
    const emailErr = validateEmail(email);
    if (emailErr) {
      showError('u-email', emailErr);
      return;
    }
  }
  const email_verified = (document.getElementById('u-email-verified') || {})
    .checked
    ? 1
    : 0;
  const totp_secret = document.getElementById('u-totp').value.trim();
  const body = { username, display_name, status };
  if (email) body.email = email;
  if (email_verified) body.email_verified = 1;
  if (totp_secret) body.totp_secret = totp_secret;
  const { status: st, data } = await api('POST', '/admin/api/v1/users', body);
  if (st < 300) {
    msg('User @' + username + ' created (' + data.user_id + ')', true);
    document.getElementById('u-username').value = '';
    document.getElementById('u-display').value = '';
    if (document.getElementById('u-email'))
      document.getElementById('u-email').value = '';
    if (document.getElementById('u-email-verified'))
      document.getElementById('u-email-verified').checked = false;
    document.getElementById('u-status').value = '1';
    clearTotp();
    ['u-username', 'u-display', 'u-email'].forEach(function (i) {
      clearError(i);
    });
    usersTable.load();
    refreshOverview();
  } else {
    msg(data.error || 'Failed to create user', false);
  }
}

export async function enableUser(id) {
  const { status, data } = await api('PUT', '/admin/api/v1/users/' + id, {
    status: 1,
  });
  if (status < 300) {
    msg('User enabled', true);
    usersTable.load();
    refreshUserDetailIfOpen(id);
  } else {
    msg(data.error || 'Failed', false);
  }
}

export async function disableUser(id) {
  if (
    !(await ForgoConfirm.show(
      'Disable this user? They will be signed out and unable to log in.',
      { title: 'Disable User', danger: true },
    ))
  )
    return;
  const { status, data } = await api('PUT', '/admin/api/v1/users/' + id, {
    status: 2,
  });
  if (status < 300) {
    msg('User disabled', true);
    usersTable.load();
    refreshUserDetailIfOpen(id);
  } else {
    msg(data.error || 'Failed', false);
  }
}

export async function approveUser(id) {
  const { status, data } = await api(
    'POST',
    '/admin/api/v1/users/' + id + '/approve',
  );
  if (status < 300) {
    msg('User approved', true);
    usersTable.load();
    refreshUserDetailIfOpen(id);
  } else {
    msg(data.error || 'Failed to approve user', false);
  }
}

export async function editDisplayName(id, current) {
  const val = await ForgoPrompt.show('Enter new display name:', {
    title: 'Edit Display Name',
    value: current,
  });
  if (val === null || val.trim() === '') return;
  const { status, data } = await api('PUT', '/admin/api/v1/users/' + id, {
    display_name: val.trim(),
  });
  if (status < 300) {
    msg('Display name updated', true);
    usersTable.load();
    refreshUserDetailIfOpen(id);
  } else {
    msg(data.error || 'Failed', false);
  }
}

export async function editUsername(id, current) {
  const val = await ForgoPrompt.show(
    'This is an administrative override. The user will NOT be notified. The old username will become immediately available.',
    { title: 'Change Username', value: current, confirmText: 'Change' },
  );
  if (val === null || val.trim() === '' || val.trim() === current) return;
  if (
    !(await ForgoConfirm.show(
      'Change username from @' + current + ' to @' + val.trim() + '?',
      { title: 'Confirm Username Change', danger: true },
    ))
  )
    return;
  const { status, data } = await api('PUT', '/admin/api/v1/users/' + id, {
    username: val.trim(),
  });
  if (status < 300) {
    msg('Username updated', true);
    usersTable.load();
    refreshUserDetailIfOpen(id);
  } else {
    msg(data.error || 'Failed', false);
  }
}

export async function editEmail(id) {
  const val = await ForgoPrompt.show(
    'This is an administrative override. The user will NOT be notified. The email will NOT be automatically verified.',
    {
      title: 'Change Email',
      placeholder: 'user@example.com',
      confirmText: 'Change',
    },
  );
  if (val === null || val.trim() === '') return;
  const emailErr = validateEmail(val.trim());
  if (emailErr) {
    msg(emailErr, false);
    return;
  }
  if (
    !(await ForgoConfirm.show(
      'Set email to ' +
        val.trim() +
        '? The email will NOT be automatically verified.',
      { title: 'Confirm Email Change', danger: true },
    ))
  )
    return;
  const { status, data } = await api('PUT', '/admin/api/v1/users/' + id, {
    email: val.trim(),
  });
  if (status < 300) {
    msg('Email updated', true);
    usersTable.load();
    refreshUserDetailIfOpen(id);
  } else {
    msg(data.error || 'Failed', false);
  }
}

export async function sendVerification(id) {
  const { status, data } = await api(
    'POST',
    '/admin/api/v1/users/' + id + '/send-verification',
  );
  if (status < 300) {
    msg('Verification email sent (check terminal or mailpit)', true);
  } else {
    msg(data.error || 'Failed to send verification', false);
  }
}

export async function forceVerifyEmail(id) {
  const { status, data } = await api('PUT', '/admin/api/v1/users/' + id, {
    email_verified: 1,
    status: 1,
  });
  if (status < 300) {
    msg('Email verified and user activated', true);
    usersTable.load();
    refreshUserDetailIfOpen(id);
  } else {
    msg(data.error || 'Failed', false);
  }
}

export async function delUser(id) {
  if (
    !(await ForgoConfirm.show(
      'Delete user ' +
        id +
        '? All active sessions will be revoked and they will be signed out immediately.',
      { title: 'Delete User', danger: true },
    ))
  )
    return;
  const { status, data } = await api('DELETE', '/admin/api/v1/users/' + id);
  if (status < 300) {
    msg('User deleted', true);
    usersTable.load();
    refreshOverview();
    closeUserDetail();
  } else {
    msg(data.error || 'Failed to delete user', false);
  }
}
