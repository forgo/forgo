/**
 * Username governance — reserved/blocked tables, check, batch operations.
 */
import { api } from '../../../shared/api.js';
import { esc } from '../../../shared/escape.js';
import { DataTable } from '../data-table.js';
import { loadedTabs } from '../state.js';
import { msg, validateUsername } from '../util.js';

export let reservedTable;
export let blockedTable;

export function initReservedTable() {
  reservedTable = new DataTable({
    el: '#reserved-list',
    endpoint: '/admin/api/v1/usernames/reserved',
    dataKey: 'reserved',
    idKey: 'username',
    selectable: true,
    bulkActions: function (sel) {
      return (
        '<button class="btn-danger btn-sm" data-action="bulk-release-reserved">Release ' +
        sel.size +
        '</button>'
      );
    },
    columns: [
      {
        key: 'username',
        label: 'Username',
        sortable: true,
        render: (n) => '@' + esc(n.username),
      },
      {
        key: 'reason',
        label: 'Reason',
        render: (n) => '<span class="text-muted">' + esc(n.reason) + '</span>',
      },
      {
        key: 'invite_code',
        label: 'Invite',
        render: (n) =>
          n.invite_code
            ? '<span class="text-mono text-muted text-xs">' +
              esc(n.invite_code.slice(0, 12)) +
              '&hellip;</span>'
            : '<span class="text-muted">\u2014</span>',
      },
    ],
    emptyMessage: 'No reserved usernames.',
  });
  return reservedTable;
}

export function initBlockedTable() {
  blockedTable = new DataTable({
    el: '#blocked-list',
    endpoint: '/admin/api/v1/usernames/blocked',
    dataKey: 'blocked',
    idKey: 'username',
    selectable: true,
    bulkActions: function (sel) {
      return (
        '<button class="btn-danger btn-sm" data-action="bulk-unblock-blocked">Unblock ' +
        sel.size +
        '</button>'
      );
    },
    columns: [
      {
        key: 'username',
        label: 'Username',
        sortable: true,
        render: (n) => '@' + esc(n.username),
      },
      {
        key: 'reason',
        label: 'Reason',
        render: (n) => '<span class="text-muted">' + esc(n.reason) + '</span>',
      },
    ],
    emptyMessage: 'No blocked usernames.',
  });
  return blockedTable;
}

export async function checkUsername() {
  const name = document.getElementById('un-check').value.trim();
  if (!name) return;
  const { data } = await api(
    'GET',
    '/username/check?q=' + encodeURIComponent(name),
  );
  const el = document.getElementById('un-check-result');
  if (data.status === 'available') {
    el.innerHTML =
      '<span style="color:var(--forgo-color-success)">@' +
      esc(name) +
      ' is available</span>';
  } else if (data.status === 'not_allowed') {
    el.innerHTML =
      '<span style="color:var(--forgo-color-danger)">@' + esc(name) + ' is blocked</span>';
  } else if (data.status === 'invalid') {
    el.innerHTML =
      '<span style="color:var(--forgo-color-danger)">' +
      esc(data.reason || 'Invalid username') +
      '</span>';
  } else {
    el.innerHTML =
      '<span style="color:var(--forgo-color-fg-3)">@' +
      esc(name) +
      ' is unavailable</span>';
  }
}

/* ── Async check for creatable inputs ─────────────────────────────── */

function _usernameAsyncCheck(name) {
  var base = validateUsername(name);
  if (base) return base;
  return api('GET', '/username/check?q=' + encodeURIComponent(name)).then(
    function (res) {
      if (res.data.status === 'available') return '';
      if (res.data.status === 'not_allowed') return 'Blocked';
      if (res.data.status === 'invalid') return res.data.reason || 'Invalid';
      return 'Already taken';
    },
  );
}

export function initUsernameCreatables() {
  var reserveInput = document.getElementById('reserve-input');
  var blockInput = document.getElementById('block-input');
  var reserveBtn = document.getElementById('reserve-btn');
  var blockBtn = document.getElementById('block-btn');
  if (reserveInput) {
    reserveInput.setValidate(_usernameAsyncCheck, { debounce: 250 });
    if (!reserveInput._btnWired) {
      reserveInput._btnWired = true;
      reserveInput.addEventListener('change', function () {
        if (reserveBtn)
          reserveBtn.disabled = !reserveInput.selectedValues.length;
      });
    }
  }
  if (blockInput) {
    blockInput.setValidate(_usernameAsyncCheck, { debounce: 250 });
    if (!blockInput._btnWired) {
      blockInput._btnWired = true;
      blockInput.addEventListener('change', function () {
        if (blockBtn) blockBtn.disabled = !blockInput.selectedValues.length;
      });
    }
  }
}

export async function submitReserve() {
  var input = document.getElementById('reserve-input');
  var names = input.selectedValues;
  if (!names.length) return;
  var reason = 'manual';
  if (names.length === 1) {
    var { status, data } = await api(
      'POST',
      '/admin/api/v1/usernames/reserved',
      { username: names[0], reason },
    );
    if (status < 300) {
      msg('@' + names[0] + ' reserved', true);
    } else {
      msg(data.error || 'Failed to reserve', false);
    }
  } else {
    var items = names.map(function (u) {
      return { username: u, reason: reason };
    });
    var { status, data } = await api(
      'POST',
      '/admin/api/v1/usernames/reserved/batch',
      { items },
    );
    if (status < 300) {
      msg(data.count + ' usernames reserved', true);
    } else {
      var m = data.error || 'Failed';
      if (data.details)
        m +=
          ': ' +
          data.details
            .map(function (d) {
              return '@' + d.username + ' (' + d.error + ')';
            })
            .join(', ');
      msg(m, false);
    }
  }
  input.clear();
  var btn = document.getElementById('reserve-btn');
  if (btn) btn.disabled = true;
  reservedTable.load();
  initUsernameCreatables();
  var trigger = input.querySelector('.forgo-combo-trigger');
  if (trigger) trigger.focus();
}

export async function submitBlock() {
  var input = document.getElementById('block-input');
  var names = input.selectedValues;
  if (!names.length) return;
  var reason = 'blocked';
  if (names.length === 1) {
    var { status, data } = await api(
      'POST',
      '/admin/api/v1/usernames/blocked',
      { username: names[0], reason },
    );
    if (status < 300) {
      msg('@' + names[0] + ' blocked', true);
    } else {
      msg(data.error || 'Failed to block', false);
    }
  } else {
    var items = names.map(function (u) {
      return { username: u, reason: reason };
    });
    var { status, data } = await api(
      'POST',
      '/admin/api/v1/usernames/blocked/batch',
      { items },
    );
    if (status < 300) {
      msg(data.count + ' usernames blocked', true);
    } else {
      var m = data.error || 'Failed';
      if (data.details)
        m +=
          ': ' +
          data.details
            .map(function (d) {
              return '@' + d.username + ' (' + d.error + ')';
            })
            .join(', ');
      msg(m, false);
    }
  }
  input.clear();
  var btn = document.getElementById('block-btn');
  if (btn) btn.disabled = true;
  blockedTable.load();
  initUsernameCreatables();
  var trigger = input.querySelector('.forgo-combo-trigger');
  if (trigger) trigger.focus();
}

export async function bulkReleaseReserved() {
  const names = reservedTable.getSelection();
  if (!names.length) return;
  const label =
    names.length === 1 ? '@' + names[0] : names.length + ' reserved usernames';
  const detail =
    names.length <= 10
      ? names.map((n) => '@' + n).join(', ')
      : names
          .slice(0, 8)
          .map((n) => '@' + n)
          .join(', ') +
        ' and ' +
        (names.length - 8) +
        ' more';
  if (
    !(await ForgoConfirm.show('Release ' + label + '?\n\n' + detail, {
      title: 'Release Usernames',
      danger: true,
    }))
  )
    return;
  if (names.length === 1) {
    const { status, data } = await api(
      'DELETE',
      '/admin/api/v1/usernames/reserved/' + names[0],
    );
    if (status < 300) {
      msg('@' + names[0] + ' released', true);
    } else {
      msg(data.error || 'Failed', false);
      return;
    }
  } else {
    const { status, data } = await api(
      'POST',
      '/admin/api/v1/usernames/reserved/batch-delete',
      { usernames: names },
    );
    if (status < 300) {
      msg(data.count + ' usernames released', true);
    } else {
      msg(data.error || 'Failed', false);
      return;
    }
  }
  reservedTable.clearSelection();
  reservedTable.load();
  initUsernameCreatables();
  loadedTabs['users_invites'] = false;
}

export async function bulkUnblockBlocked() {
  const names = blockedTable.getSelection();
  if (!names.length) return;
  const label =
    names.length === 1 ? '@' + names[0] : names.length + ' blocked usernames';
  const detail =
    names.length <= 10
      ? names.map((n) => '@' + n).join(', ')
      : names
          .slice(0, 8)
          .map((n) => '@' + n)
          .join(', ') +
        ' and ' +
        (names.length - 8) +
        ' more';
  if (
    !(await ForgoConfirm.show('Unblock ' + label + '?\n\n' + detail, {
      title: 'Unblock Usernames',
      danger: true,
    }))
  )
    return;
  if (names.length === 1) {
    const { status, data } = await api(
      'DELETE',
      '/admin/api/v1/usernames/blocked/' + names[0],
    );
    if (status < 300) {
      msg('@' + names[0] + ' unblocked', true);
    } else {
      msg(data.error || 'Failed', false);
      return;
    }
  } else {
    const { status, data } = await api(
      'POST',
      '/admin/api/v1/usernames/blocked/batch-delete',
      { usernames: names },
    );
    if (status < 300) {
      msg(data.count + ' usernames unblocked', true);
    } else {
      msg(data.error || 'Failed', false);
      return;
    }
  }
  blockedTable.clearSelection();
  blockedTable.load();
  initUsernameCreatables();
}
