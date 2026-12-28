/**
 * Logs table — audit log DataTable instance and actor cell formatter.
 */
import { esc } from '../../shared/escape.js';
import { DataTable } from './data-table.js';
import { _userCache, resolveUsers } from './state.js';

export let logsTable;

export function formatActorCell(actor_id) {
  if (!actor_id) return '\u2014';
  if (actor_id.startsWith('usr_')) {
    var cached = _userCache[actor_id];
    var label = cached ? '@' + cached.username : actor_id;
    return (
      '<a href="/admin/users/' +
      esc(actor_id) +
      '" data-action="show-user-detail" data-id="' +
      esc(actor_id) +
      '">' +
      esc(label) +
      '</a>'
    );
  }
  return esc(actor_id);
}

export function initLogsTable() {
  logsTable = new DataTable({
    el: '#logs-list',
    endpoint: '/admin/api/v1/logs',
    dataKey: 'events',
    idKey: 'seq',
    tabKey: 'logs',
    urlKey: 'l',
    defaultSort: 'timestamp',
    defaultSortDir: 'desc',
    matchSSE: function (item, fv) {
      if (fv.type) {
        var types = fv.type.split(',');
        var match = false;
        for (var i = 0; i < types.length; i++) {
          if (item.event.startsWith(types[i])) {
            match = true;
            break;
          }
        }
        if (!match) return false;
      }
      if (fv.q) {
        var q = fv.q.toLowerCase();
        if (
          !(item.event || '').toLowerCase().includes(q) &&
          !(item.actor_id || '').toLowerCase().includes(q) &&
          !(item.detail || '').toLowerCase().includes(q)
        )
          return false;
      }
      return true;
    },
    columns: [
      {
        key: 'timestamp',
        label: 'Time',
        sortable: true,
        render: (e) => {
          var t = new Date(e.timestamp * 1000);
          var time = t.toLocaleTimeString([], {
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
          });
          var date = t.toLocaleDateString([], {
            month: 'short',
            day: 'numeric',
          });
          return (
            '<span class="text-muted text-xs whitespace-nowrap">' +
            esc(date) +
            ' ' +
            esc(time) +
            '</span>'
          );
        },
      },
      {
        key: 'event',
        label: 'Event',
        sortable: true,
        filter: {
          type: 'multiselect',
          paramKey: 'type',
          options: [
            { value: 'user.login.success', label: 'Login success' },
            { value: 'user.login.failed', label: 'Login failed' },
            { value: 'user.logout', label: 'Logout' },
            { value: 'user.registered', label: 'Registration' },
            { value: 'user.recovery.success', label: 'Recovery success' },
            { value: 'user.recovery.failed', label: 'Recovery failed' },
            { value: 'user.appeal', label: 'User appeal' },
            { value: 'oauth.token.granted', label: 'Token granted' },
            { value: 'oauth.token.revoked', label: 'Token revoked' },
            { value: 'oauth.authorize', label: 'OAuth authorize' },
            { value: 'invite.redeemed', label: 'Invite redeemed' },
            { value: 'admin.user', label: 'Admin: users' },
            { value: 'admin.client', label: 'Admin: clients' },
            { value: 'admin.domain', label: 'Admin: domains' },
            { value: 'admin.invite', label: 'Admin: invites' },
            { value: 'admin.config', label: 'Admin: config' },
            { value: 'key.signing', label: 'Key: signing' },
            { value: 'key.encryption', label: 'Key: encryption' },
          ],
        },
        render: (e) => {
          var sevCls = e.severity > 0 ? ' sev-' + e.severity : '';
          return (
            '<span class="log-event' + sevCls + '">' + esc(e.event) + '</span>'
          );
        },
      },
      {
        key: 'actor_id',
        label: 'Actor',
        sortable: true,
        render: (e) =>
          '<span class="text-mono text-xs">' +
          formatActorCell(e.actor_id) +
          '</span>',
      },
      {
        key: 'ip',
        label: 'IP',
        render: (e) =>
          '<span class="text-mono text-muted text-xs">' +
          esc(e.ip || '\u2014') +
          '</span>',
      },
      {
        key: 'detail',
        label: 'Detail',
        render: (e) =>
          '<span class="text-muted text-xs">' +
          esc(e.detail || '\u2014') +
          '</span>',
      },
    ],
    filters: [{ type: 'text', key: 'q', placeholder: 'Search events...' }],
    onLoad: function (events) {
      var userIds = events
        .map(function (e) {
          return e.actor_id;
        })
        .filter(function (id) {
          return id && id.startsWith('usr_');
        });
      if (userIds.length) resolveUsers(userIds).then(() => logsTable.render());
    },
    pageSize: 25,
    emptyMessage: 'No audit events yet.',
  });
  return logsTable;
}
