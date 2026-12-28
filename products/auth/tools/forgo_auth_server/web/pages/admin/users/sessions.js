/**
 * Sessions table — DataTable instance for admin session management.
 */
import { esc } from '../../../shared/escape.js';
import { DataTable } from '../data-table.js';
import { parseUA } from '../util.js';

export let sessionsTable;

export function initSessionsTable() {
  sessionsTable = new DataTable({
    el: '#sessions-list',
    endpoint: '/admin/api/v1/sessions',
    dataKey: 'sessions',
    idKey: 'session_id',
    tabKey: 'users_sessions',
    urlKey: 's',
    matchSSE: function (item, fv) {
      if (fv.method) {
        var vals = fv.method.split(',');
        if (!vals.includes(item.auth_method)) return false;
      }
      if (
        fv.q &&
        !(item.username || '').toLowerCase().includes(fv.q.toLowerCase())
      )
        return false;
      return true;
    },
    columns: [
      {
        key: 'username',
        label: 'User',
        sortable: true,
        filter: { type: 'text', placeholder: 'Search by user...', paramKey: 'q' },
        render: (s) =>
          s.user_id
            ? '<a href="/admin/users/' +
              esc(s.user_id) +
              '" data-action="show-user-detail" data-id="' +
              esc(s.user_id) +
              '">@' +
              esc(s.username || s.user_id) +
              '</a>'
            : '<span class="text-muted">\u2014</span>',
      },
      {
        key: 'auth_method',
        label: 'Method',
        sortable: true,
        filter: {
          type: 'multiselect',
          paramKey: 'method',
          options: [
            { value: 'totp', label: 'TOTP' },
            { value: 'recovery', label: 'Recovery' },
          ],
        },
      },
      {
        key: 'ip',
        label: 'IP',
        render: (s) =>
          s.ip
            ? '<span class="text-mono text-xs">' + esc(s.ip) + '</span>'
            : '<span class="text-muted">\u2014</span>',
      },
      {
        key: 'user_agent',
        label: 'Device',
        render: (s) =>
          s.user_agent
            ? '<span title="' +
              esc(s.user_agent) +
              '" class="text-xs" style="cursor:help">' +
              esc(parseUA(s.user_agent)) +
              '</span>'
            : '<span class="text-muted">\u2014</span>',
      },
      {
        key: 'created_at',
        label: 'Created',
        sortable: true,
        render: (s) =>
          '<span class="text-muted text-xs">' +
          new Date(s.created_at * 1000).toLocaleString() +
          '</span>',
      },
      {
        key: 'expires_at',
        label: 'Expires',
        sortable: true,
        render: (s) =>
          '<span class="text-muted text-xs">' +
          new Date(s.expires_at * 1000).toLocaleString() +
          '</span>',
      },
    ],
    actions: (s) =>
      '<button class="btn-danger btn-sm" data-action="revoke-session" data-id="' +
      esc(s.user_id) +
      '" data-id2="' +
      esc(s.session_id) +
      '">Revoke</button>',
    pageSize: 10,
    defaultSort: 'created_at',
    defaultSortDir: 'desc',
    emptyMessage: 'No active sessions.',
  });
  return sessionsTable;
}
