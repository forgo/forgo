/**
 * Invites table — DataTable instance, create, delete.
 */
import { api } from '../../../shared/api.js';
import { esc } from '../../../shared/escape.js';
import { DataTable } from '../data-table.js';
import { loadedTabs } from '../state.js';
import { msg, openFormModal } from '../util.js';
import { refreshOverview } from '../overview.js';

export let invitesTable;

export function initInvitesTable() {
  invitesTable = new DataTable({
    el: '#invites-list',
    endpoint: '/admin/api/v1/invites',
    dataKey: 'invites',
    idKey: 'code',
    columns: [
      {
        key: 'code',
        label: 'Invite Link',
        render: (inv) => {
          const link = location.origin + '/invite/' + inv.code;
          return (
            '<span class="text-mono text-xs">' +
            '<a href="' +
            esc(link) +
            '" target="_blank">' +
            esc(inv.code.slice(0, 12)) +
            '&hellip;</a></span>'
          );
        },
      },
      {
        key: 'reserved_username',
        label: 'Reserved Username',
        render: (inv) =>
          inv.reserved_username
            ? '@' + esc(inv.reserved_username)
            : '<span class="text-muted">\u2014</span>',
      },
      { key: 'created_by', label: 'Created By', sortable: true },
      {
        key: 'expires_at',
        label: 'Expires',
        sortable: true,
        render: (inv) =>
          inv.expires_at
            ? '<span class="text-muted text-xs">' +
              esc(new Date(inv.expires_at * 1000).toLocaleString()) +
              '</span>'
            : '<span class="text-muted">\u2014</span>',
      },
      {
        key: 'used',
        label: 'Used',
        render: (inv) =>
          inv.used
            ? '<span class="badge badge-confidential">used</span>'
            : '<span class="badge badge-public">active</span>',
      },
    ],
    actions: (inv) =>
      '<button class="btn-danger btn-sm" data-action="del-invite" data-id="' +
      esc(inv.code) +
      '" data-id2="' +
      esc(inv.reserved_username || '') +
      '">Delete</button>',
    defaultSort: 'expires_at',
    defaultSortDir: 'desc',
    emptyMessage: 'No invites yet.',
  });
  return invitesTable;
}

export async function openAddInviteModal() {
  var html =
    '<div class="form-row"><label>Reserved Username <span class="text-muted">(optional)</span></label>' +
    '<forgo-input id="mi-username" placeholder="Leave blank to let user choose"></forgo-input></div>' +
    '<div class="form-row"><label>Expires In</label>' +
    '<forgo-select id="mi-ttl" value="86400">' +
    '<option value="300">5 minutes</option>' +
    '<option value="1800">30 minutes</option>' +
    '<option value="3600">1 hour</option>' +
    '<option value="86400">1 day</option>' +
    '<option value="604800">1 week</option>' +
    '<option value="2592000">1 month</option>' +
    '</forgo-select></div>';
  var body = await openFormModal('Create Invite', html, {
    submitLabel: 'Create Invite',
  });
  if (!body) return;
  var reserved = body.querySelector('#mi-username').value.trim();
  var ttl = parseInt(body.querySelector('#mi-ttl').value) || 86400;

  if (reserved) {
    var { data: check } = await api(
      'GET',
      '/username/check?q=' + encodeURIComponent(reserved),
    );
    if (check.status === 'unavailable') {
      msg('@' + reserved + ' is already taken', false);
      return;
    }
    if (check.status === 'not_allowed') {
      msg('@' + reserved + ' is blocked', false);
      return;
    }
    if (check.status === 'invalid') {
      msg(check.reason || 'Invalid username', false);
      return;
    }
  }

  var reqBody = { ttl: ttl };
  if (reserved) reqBody.reserved_username = reserved;
  var { status, data } = await api('POST', '/admin/api/v1/invites', reqBody);
  if (status < 300) {
    var link = location.origin + '/invite/' + data.code;
    msg('Invite created! Link: ' + link, true);
    invitesTable.load();
    refreshOverview();
  } else {
    msg(data.error || 'Failed to create invite', false);
  }
}

export async function delInvite(code, reservedUsername) {
  let message = 'Delete this invite?';
  if (reservedUsername)
    message +=
      '\n\nThe reserved username @' +
      reservedUsername +
      ' will also be released.';
  if (
    !(await ForgoConfirm.show(message, { title: 'Delete Invite', danger: true }))
  )
    return;
  const { status, data } = await api('DELETE', '/admin/api/v1/invites/' + code);
  if (status < 300) {
    let m = 'Invite deleted';
    if (data.released_username)
      m += ' \u2014 @' + data.released_username + ' released';
    msg(m, true);
    invitesTable.load();
    loadedTabs['users_usernames'] = false;
    refreshOverview();
  } else {
    msg(data.error || 'Failed to delete invite', false);
  }
}
