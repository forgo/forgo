/**
 * Domains table — DataTable instance and expand-row handler.
 */
import { api } from '../../../shared/api.js';
import { esc } from '../../../shared/escape.js';
import { DataTable } from '../data-table.js';
import { msg, openFormModal } from '../util.js';
import { refreshOverview } from '../overview.js';

export let domainsTable;

export function initDomainsTable() {
  domainsTable = new DataTable({
    el: '#domains-list',
    endpoint: '/admin/api/v1/domains',
    dataKey: 'domains',
    idKey: 'domain_id',
    expandRow: true,
    columns: [
      {
        key: 'display_name',
        label: 'Name',
        sortable: true,
        render: (a) =>
          esc(a.display_name) +
          (a.discoverable
            ? ' <span class="badge badge-public">discoverable</span>'
            : ''),
      },
      { key: 'domain_id', label: 'Domain ID', sortable: true },
      {
        key: 'audience_url',
        label: 'Audience URL',
        labelHtml:
          'Audience URL <forgo-tooltip text="The JWT aud (audience) claim value. Tokens issued to clients in this domain will carry this URL as their audience, allowing resource servers to verify the token is intended for them."></forgo-tooltip>',
        render: (a) =>
          '<span class="text-mono text-muted">' +
          esc(a.audience_url || '\u2014') +
          '</span>',
      },
      {
        key: 'created_at',
        label: 'Created',
        render: (a) =>
          a.created_at
            ? '<span class="text-muted text-xs">' +
              esc(new Date(a.created_at * 1000).toLocaleDateString()) +
              '</span>'
            : '<span class="text-muted">\u2014</span>',
      },
    ],
    actions: (a) =>
      '<forgo-menu>' +
      '<forgo-icon-button icon="dots-vertical" label="Domain actions" data-size="sm"></forgo-icon-button>' +
      '<forgo-menu-item icon="pencil" data-action="view-domain" data-id="' +
      esc(a.domain_id) +
      '">Edit</forgo-menu-item>' +
      '<forgo-menu-item icon="trash" data-variant="danger" data-action="del-domain" data-id="' +
      esc(a.domain_id) +
      '">Delete</forgo-menu-item>' +
      '</forgo-menu>',
    defaultSort: 'display_name',
    emptyMessage: 'No domains registered yet.',
  });
  return domainsTable;
}

export async function toggleDomainExpand(domainId) {
  var row = document.querySelector(
    '#domains-list tr[data-id="' + domainId + '"]',
  );
  if (!row) return;
  var btn = row.querySelector('.dt-expand-btn');
  var detailRow = row.nextElementSibling;
  if (detailRow && detailRow.classList.contains('dt-detail-row')) {
    detailRow.remove();
    row.classList.remove('dt-expanded');
    if (btn) btn.classList.remove('dt-expand-open');
    return;
  }
  row.classList.add('dt-expanded');
  if (btn) btn.classList.add('dt-expand-open');
  var { data } = await api('GET', '/admin/api/v1/clients');
  var clients = (data.clients || []).filter(function (c) {
    return c.domain_id === domainId;
  });
  var cols = row.querySelectorAll('td').length;
  var tr = document.createElement('tr');
  tr.className = 'dt-detail-row';
  var td = document.createElement('td');
  td.setAttribute('colspan', cols);
  var h = '<div class="dt-detail-content">';
  if (!clients.length) {
    h += '<div class="text-muted text-sm">No clients registered.</div>';
  } else {
    clients.forEach(function (c) {
      var typeBadge = c.confidential
        ? '<span class="badge badge-confidential">confidential</span>'
        : '<span class="badge badge-public">public</span>';
      h += '<div class="client-card">' +
        '<div class="client-card-info">' +
          '<div class="client-card-name">' +
            '<a href="/admin/domains/' + esc(domainId) + '/clients/' + esc(c.client_id) + '" data-action="show-client-detail" data-id="' + esc(c.client_id) + '">' + esc(c.client_id) + '</a> ' +
            typeBadge +
          '</div>' +
          (c.description ? '<div class="client-card-desc">' + esc(c.description) + '</div>' : '') +
        '</div>' +
      '</div>';
    });
  }
  h += '</div>';
  td.innerHTML = h;
  tr.appendChild(td);
  row.parentNode.insertBefore(tr, row.nextSibling);
}

export async function openAddDomainModal() {
  var html =
    '<div class="form-row"><label>Domain ID</label><forgo-input id="md-id" placeholder="shop"></forgo-input></div>' +
    '<div class="form-row"><label>Display Name</label><forgo-input id="md-name" placeholder="Shop"></forgo-input></div>' +
    '<div class="form-row"><label>Description</label><forgo-input id="md-desc" placeholder="A short description for users"></forgo-input></div>' +
    '<div class="form-row"><label>Audience URL</label><forgo-input id="md-url" placeholder="https://shop.example.com"></forgo-input></div>' +
    '<div class="form-row flex items-center gap-2">' +
    '<forgo-checkbox id="md-discoverable" label="Discoverable" description="Visible to all users in the Explore section"></forgo-checkbox></div>' +
    '<div class="form-row"><label>Scopes <span class="text-muted">(optional)</span></label>' +
    '<div id="md-scopes-rows"></div>' +
    '<button class="btn-ghost btn-sm" type="button" data-action="md-add-scope-row">+ Add Scope</button></div>' +
    '<div id="md-roles-section" style="display:none"><div class="form-row"><label>Roles <span class="text-muted">(optional)</span></label>' +
    '<div id="md-roles-rows"></div>' +
    '<button class="btn-ghost btn-sm" type="button" data-action="md-add-role-row">+ Add Role</button></div></div>';
  var body = await openFormModal('Register Domain', html, {
    submitLabel: 'Create Domain',
  });
  if (!body) return;
  var id = body.querySelector('#md-id').value.trim();
  var name = body.querySelector('#md-name').value.trim();
  if (!id) {
    msg('Domain ID is required', false);
    return;
  }
  if (!name) {
    msg('Display Name is required', false);
    return;
  }
  var scopes = [];
  body.querySelectorAll('#md-scopes-rows > .flex').forEach(function (row) {
    var inputs = row.querySelectorAll('forgo-input');
    var n = inputs[0] ? inputs[0].value.trim() : '';
    var d = inputs[1] ? inputs[1].value.trim() : '';
    if (n) scopes.push({ name: n, description: d });
  });
  var roles = [];
  body.querySelectorAll('#md-roles-rows > .flex').forEach(function (row) {
    var inputs = row.querySelectorAll('forgo-input');
    var ms = row.querySelector('forgo-multiselect');
    var n = inputs[0] ? inputs[0].value.trim() : '';
    var s = ms && ms.selectedValues ? ms.selectedValues : [];
    if (n) roles.push({ name: n, scopes: s });
  });
  var reqBody = {
    domain_id: id,
    display_name: name,
    audience_url: body.querySelector('#md-url').value.trim(),
    description: body.querySelector('#md-desc').value.trim(),
    discoverable: body.querySelector('#md-discoverable').checked ? true : false,
    scopes: scopes,
    roles: roles,
  };
  var { status, data } = await api('POST', '/admin/api/v1/domains', reqBody);
  if (status < 300) {
    msg('Domain "' + id + '" registered', true);
    domainsTable.load();
    refreshOverview();
  } else {
    msg(data.error || 'Failed to add domain', false);
  }
}

export async function delDomain(id) {
  var { data } = await api('GET', '/admin/api/v1/domains/' + id);
  var parts = [];
  if (data.num_clients > 0)
    parts.push(
      data.num_clients + ' client' + (data.num_clients > 1 ? 's' : ''),
    );
  if (data.num_scopes > 0)
    parts.push(data.num_scopes + ' scope' + (data.num_scopes > 1 ? 's' : ''));
  if (data.num_roles > 0)
    parts.push(data.num_roles + ' role' + (data.num_roles > 1 ? 's' : ''));
  var warning = 'Delete domain "' + id + '"?';
  if (parts.length)
    warning +=
      ' This will permanently remove ' +
      parts.join(', ') +
      ' and all associated user role assignments.';
  if (
    !(await ForgoConfirm.show(warning, { title: 'Delete Domain', danger: true }))
  )
    return;
  var { status, data: resp } = await api(
    'DELETE',
    '/admin/api/v1/domains/' + id,
  );
  if (status < 300) {
    msg('Domain "' + id + '" deleted', true);
    domainsTable.load();
    refreshOverview();
  } else {
    msg(resp.error || 'Failed to delete domain', false);
  }
}

export function mdAddScopeRow() {
  var container = document.getElementById('md-scopes-rows');
  if (!container) return;
  var row = document.createElement('div');
  row.className = 'flex gap-2 mb-2 items-center';
  row.innerHTML =
    '<forgo-input class="flex-1" placeholder="Scope name (e.g. api:read)"></forgo-input>' +
    '<forgo-input class="flex-1" placeholder="Description"></forgo-input>' +
    '<button class="btn-ghost btn-sm" type="button" data-action="md-remove-scope-row">&times;</button>';
  container.appendChild(row);
  mdUpdateRolesVisibility();
}

export function mdRemoveScopeRow(btn) {
  var row = btn.closest('.flex');
  if (row) row.remove();
  mdUpdateRolesVisibility();
}

function mdUpdateRolesVisibility() {
  var section = document.getElementById('md-roles-section');
  if (!section) return;
  var scopeRows = document.querySelectorAll('#md-scopes-rows > .flex');
  section.style.display = scopeRows.length > 0 ? '' : 'none';
}

export function mdAddRoleRow() {
  var container = document.getElementById('md-roles-rows');
  if (!container) return;
  var scopeNames = [];
  document.querySelectorAll('#md-scopes-rows > .flex').forEach(function (row) {
    var input = row.querySelector('forgo-input');
    var name = input ? input.value.trim() : '';
    if (name) scopeNames.push(name);
  });
  var row = document.createElement('div');
  row.className = 'flex gap-2 mb-2 items-center';
  row.innerHTML =
    '<forgo-input class="flex-1" placeholder="Role name (e.g. admin)"></forgo-input>' +
    '<forgo-multiselect class="flex-1" placeholder="Select scopes..."></forgo-multiselect>' +
    '<button class="btn-ghost btn-sm" type="button" data-action="md-remove-role-row">&times;</button>';
  container.appendChild(row);
  var ms = row.querySelector('forgo-multiselect');
  if (ms && ms.setOptions) {
    ms.setOptions(
      scopeNames.map(function (s) {
        return { value: s, label: s };
      }),
    );
  }
}

export function mdRemoveRoleRow(btn) {
  var row = btn.closest('.flex');
  if (row) row.remove();
}
