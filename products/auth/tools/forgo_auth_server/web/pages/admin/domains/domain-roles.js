/**
 * Domain roles — list, add, delete.
 */
import { api } from '../../../shared/api.js';
import { esc } from '../../../shared/escape.js';
import { _detailDomainId } from '../state.js';
import { msg, openFormModal } from '../util.js';

export async function loadRoles() {
  if (!_detailDomainId) return;
  const { data } = await api(
    'GET',
    '/admin/api/v1/roles?domain_id=' + encodeURIComponent(_detailDomainId),
  );
  const roles = Object.entries(data.roles || {});
  if (!roles.length) {
    document.getElementById('roles-list').innerHTML =
      '<div class="empty">No roles defined yet.</div>';
    return;
  }
  let h =
    '<div class="table-wrap"><table><tr><th>Role</th><th>Scopes</th><th></th></tr>';
  roles.forEach(([k, v]) => {
    const pills = (v.scopes || [])
      .map((s) => '<span class="scope-pill">' + esc(s) + '</span>')
      .join(' ');
    h +=
      '<tr><td>' +
      esc(k) +
      '</td><td><div class="scope-pills">' +
      (pills || '<span class="text-muted">\u2014</span>') +
      '</div></td><td><button class="btn-danger btn-sm" data-action="del-role" data-id="' +
      esc(k) +
      '">Delete</button></td></tr>';
  });
  h += '</table></div>';
  document.getElementById('roles-list').innerHTML = h;
}

export async function openAddRoleModal() {
  var { data: scopeData } = await api(
    'GET',
    '/admin/api/v1/scopes?domain_id=' + encodeURIComponent(_detailDomainId),
  );
  var scopeNames = Object.keys(scopeData.scopes || {});
  if (!scopeNames.length) {
    msg('Add at least one scope before creating roles', false);
    return;
  }
  var html =
    '<div class="form-row"><label>Name</label><forgo-input id="mr-name" placeholder="admin"></forgo-input></div>' +
    '<div class="form-row"><label>Scopes</label><forgo-multiselect id="mr-scopes" placeholder="Select scopes..."></forgo-multiselect></div>';
  var body = await openFormModal('Create Role', html, {
    submitLabel: 'Add Role',
    onOpen: function (body) {
      var ms = body.querySelector('#mr-scopes');
      if (ms && ms.setOptions) {
        ms.setOptions(
          scopeNames.map(function (s) {
            return { value: s, label: s };
          }),
        );
      }
    },
  });
  if (!body) return;
  var name = body.querySelector('#mr-name').value.trim();
  if (!name) {
    msg('Role name is required', false);
    return;
  }
  var ms = body.querySelector('#mr-scopes');
  var scopes = ms && ms.selectedValues ? ms.selectedValues : [];
  var reqBody = { name: name, scopes: scopes, domain_id: _detailDomainId };
  var { status, data } = await api('POST', '/admin/api/v1/roles', reqBody);
  if (status < 300) {
    msg('Role "' + name + '" created', true);
    loadRoles();
  } else {
    msg(data.error || 'Failed to add role', false);
  }
}

export async function delRole(name) {
  if (
    !(await ForgoConfirm.show(
      'Delete role "' +
        name +
        '"? Users who were given it lose it.',
      { title: 'Delete Role', danger: true },
    ))
  )
    return;
  const { status, data } = await api(
    'DELETE',
    '/admin/api/v1/roles/' +
      name +
      '?domain_id=' +
      encodeURIComponent(_detailDomainId),
  );
  if (status < 300) {
    msg('Role "' + name + '" deleted', true);
    loadRoles();
  } else {
    msg(data.error || 'Failed to delete role', false);
  }
}
