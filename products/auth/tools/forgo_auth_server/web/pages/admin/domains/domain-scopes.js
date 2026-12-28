/**
 * Domain scopes — list, add, delete.
 */
import { api } from '../../../shared/api.js';
import { esc } from '../../../shared/escape.js';
import { _detailDomainId } from '../state.js';
import { msg, openFormModal } from '../util.js';

export async function loadScopes() {
  if (!_detailDomainId) return;
  const { data } = await api(
    'GET',
    '/admin/api/v1/scopes?domain_id=' + encodeURIComponent(_detailDomainId),
  );
  const scopesObj = data.scopes || {};
  const ms = document.getElementById('r-scopes');
  if (ms && ms.setOptions) ms.setOptions(scopesObj);
  const scopes = Object.entries(scopesObj);
  if (!scopes.length) {
    document.getElementById('scopes-list').innerHTML =
      '<div class="empty">No scopes defined yet.</div>';
    return;
  }
  let h =
    '<div class="table-wrap"><table><tr><th>Scope</th><th>Description</th><th></th></tr>';
  scopes.forEach(([k, v]) => {
    h +=
      '<tr><td><span class="scope-pill">' +
      esc(k) +
      '</span></td><td class="text-muted">' +
      esc(v) +
      '</td><td><button class="btn-danger btn-sm" data-action="del-scope" data-id="' +
      esc(k) +
      '">Delete</button></td></tr>';
  });
  h += '</table></div>';
  document.getElementById('scopes-list').innerHTML = h;
}

export async function openAddScopeModal() {
  var html =
    '<div class="form-row"><label>Name</label><forgo-input id="ms-name" placeholder="api:read"></forgo-input></div>' +
    '<div class="form-row"><label>Description</label><forgo-input id="ms-desc" placeholder="Read-only API access"></forgo-input></div>';
  var body = await openFormModal('Define Scope', html, {
    submitLabel: 'Add Scope',
  });
  if (!body) return;
  var name = body.querySelector('#ms-name').value.trim();
  if (!name) {
    msg('Scope name is required', false);
    return;
  }
  var reqBody = {
    name: name,
    description: body.querySelector('#ms-desc').value.trim(),
    domain_id: _detailDomainId,
  };
  var { status, data } = await api('POST', '/admin/api/v1/scopes', reqBody);
  if (status < 300) {
    msg('Scope "' + name + '" created', true);
    loadScopes();
  } else {
    msg(data.error || 'Failed to add scope', false);
  }
}

export async function delScope(name) {
  if (
    !(await ForgoConfirm.show(
      'Delete scope "' +
        name +
        '"? Clients and roles referencing this scope will no longer grant it.',
      { title: 'Delete Scope', danger: true },
    ))
  )
    return;
  const { status, data } = await api(
    'DELETE',
    '/admin/api/v1/scopes/' +
      name +
      '?domain_id=' +
      encodeURIComponent(_detailDomainId),
  );
  if (status < 300) {
    msg('Scope "' + name + '" deleted', true);
    loadScopes();
  } else {
    msg(data.error || 'Failed to delete scope', false);
  }
}
