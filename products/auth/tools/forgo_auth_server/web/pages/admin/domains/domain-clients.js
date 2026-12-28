/**
 * Domain clients — list, add, edit, delete, regenerate secret.
 */
import { api } from '../../../shared/api.js';
import { esc } from '../../../shared/escape.js';
import { _detailDomainId } from '../state.js';
import { msg, openFormModal, showSecretModal } from '../util.js';
import { refreshOverview } from '../overview.js';

export async function loadDomainClients() {
  if (!_detailDomainId) return;
  const { data } = await api('GET', '/admin/api/v1/clients');
  const clients = (data.clients || []).filter(function (c) {
    return c.domain_id === _detailDomainId;
  });
  const el = document.getElementById('domain-clients-list');
  if (!clients.length) {
    el.innerHTML = '<div class="empty">No clients registered yet.</div>';
    return;
  }
  let h = '';
  clients.forEach(function (c) {
    var typeBadge = c.confidential
      ? '<span class="badge badge-confidential">confidential</span>'
      : '<span class="badge badge-public">public</span>';
    var menu = '<forgo-menu>' +
      '<forgo-icon-button icon="dots-vertical" label="Client actions" data-size="sm"></forgo-icon-button>' +
      '<forgo-menu-item icon="pencil" data-action="edit-client" data-id="' + esc(c.client_id) + '">Edit</forgo-menu-item>' +
      (c.confidential ? '<forgo-menu-item icon="key" data-action="regen-client-secret" data-id="' + esc(c.client_id) + '">Regenerate Secret</forgo-menu-item>' : '') +
      '<forgo-menu-item icon="trash" data-variant="danger" data-action="del-domain-client" data-id="' + esc(c.client_id) + '">Delete</forgo-menu-item>' +
      '</forgo-menu>';
    h += '<div class="client-card">' +
      '<div class="client-card-info">' +
        '<div class="client-card-name">' +
          '<a href="/admin/domains/' + esc(_detailDomainId) + '/clients/' + esc(c.client_id) + '" data-action="show-client-detail" data-id="' + esc(c.client_id) + '">' + esc(c.client_id) + '</a> ' +
          typeBadge +
        '</div>' +
        (c.description ? '<div class="client-card-desc">' + esc(c.description) + '</div>' : '') +
      '</div>' +
      '<div class="client-card-actions">' + menu + '</div>' +
    '</div>';
  });
  el.innerHTML = h;
}

/* ── Client type helpers ──────────────────────────────────────────── */

function _clientTypeHtml() {
  return (
    '<div class="form-row"><label>Client Type <forgo-tooltip text="Confidential clients can securely store credentials (server-side apps). Public clients cannot (SPAs, mobile apps). See RFC 6749 \u00a72.1"></forgo-tooltip></label>' +
    '<forgo-segmented id="mc-type" values="Public,Confidential" value="Public"></forgo-segmented></div>'
  );
}

function _clientSecretHtml() {
  return (
    '<div id="mc-secret-section" class="form-row mc-secret-disabled" data-mode="create">' +
    '<label>Client Secret</label>' +
    '<div id="mc-secret-status" class="text-muted text-xs">Not applicable for public clients.</div>' +
    '</div>'
  );
}

function _clientUrisHtml(uris) {
  var rows = '';
  (uris || ['']).forEach(function (u) {
    rows +=
      '<div class="flex gap-2 mb-2 items-center"><forgo-input class="flex-1" placeholder="http://localhost:3000/callback" value="' +
      esc(u) +
      '"></forgo-input>' +
      '<button class="btn-ghost btn-sm" type="button" data-action="mc-remove-uri">&times;</button></div>';
  });
  return (
    '<div class="form-row"><label>Redirect URIs</label>' +
    '<div id="mc-uris">' +
    rows +
    '</div>' +
    '<button class="btn-ghost btn-sm" type="button" data-action="mc-add-uri">+ Add URI</button></div>'
  );
}

function _bindClientTypeToggle(body, opts) {
  var seg = body.querySelector('#mc-type');
  var sec = body.querySelector('#mc-secret-section');
  if (!seg || !sec) return;
  var status = sec.querySelector('#mc-secret-status');
  var mode = sec.dataset.mode || 'create'; /* 'create' or 'edit' */
  var hasSecret = opts && opts.hasSecret;

  function update() {
    var isConf = seg.value === 'Confidential';
    sec.classList.toggle('mc-secret-disabled', !isConf);
    if (!status) return;

    if (mode === 'create') {
      status.textContent = isConf
        ? 'A 256-bit secret will be generated and shown after submission.'
        : 'Not applicable for public clients.';
    } else {
      /* Edit mode */
      if (isConf) {
        status.textContent = hasSecret
          ? 'Secret is set (hashed). Use Regenerate from the client menu to rotate it.'
          : 'No secret set. Save as confidential, then use Regenerate from the client menu.';
      } else {
        status.textContent = hasSecret
          ? 'Switching to public will remove the existing secret.'
          : 'Not applicable for public clients.';
      }
    }
  }
  seg.addEventListener('change', update);
  update();
}

function _collectClientUris(body) {
  return Array.from(body.querySelectorAll('#mc-uris forgo-input'))
    .map(function (el) {
      return el.value.trim();
    })
    .filter(Boolean);
}

/* ── CRUD ─────────────────────────────────────────────────────────── */

export async function openAddClientModal() {
  var html =
    '<div class="form-row"><label>Client ID</label><forgo-input id="mc-id" placeholder="my-app"></forgo-input></div>' +
    '<div class="form-row"><label>Description <span class="text-muted">(optional)</span></label><forgo-input id="mc-desc" placeholder="Brief description of this client"></forgo-input></div>' +
    _clientTypeHtml() +
    _clientSecretHtml() +
    _clientUrisHtml();
  var body = await openFormModal('Register Client', html, {
    submitLabel: 'Add Client',
    onOpen: function (b) {
      _bindClientTypeToggle(b);
    },
  });
  if (!body) return;
  var id = body.querySelector('#mc-id').value.trim();
  if (!id) {
    msg('Client ID is required', false);
    return;
  }
  var isConfidential = body.querySelector('#mc-type').value === 'Confidential';
  var desc = (body.querySelector('#mc-desc') || {}).value || '';
  var reqBody = {
    domain_id: _detailDomainId,
    client_id: id,
    confidential: isConfidential,
    redirect_uri: _collectClientUris(body)[0] || '',
    description: desc.trim(),
  };
  var { status, data } = await api('POST', '/admin/api/v1/clients', reqBody);
  if (status < 300) {
    msg('Client "' + id + '" registered', true);
    if (data.client_secret_generated && data.client_secret) {
      showSecretModal(id, data.client_secret);
    }
    loadDomainClients();
    refreshOverview();
  } else {
    msg(data.error || 'Failed to add client', false);
  }
}

export async function openEditClientModal(clientId) {
  var { status, data } = await api(
    'GET',
    '/admin/api/v1/clients/' + encodeURIComponent(clientId),
  );
  if (status >= 300) {
    msg(data.error || 'Failed to load client', false);
    return;
  }
  var c = data;
  var html =
    '<div class="form-row"><label>Client ID</label><div class="text-mono text-sm">' +
    esc(c.client_id) +
    '</div></div>' +
    '<div class="form-row"><label>Description <span class="text-muted">(optional)</span></label><forgo-input id="mc-desc" value="' +
    esc(c.description || '') +
    '" placeholder="Brief description of this client"></forgo-input></div>' +
    '<div class="form-row"><label>Client Type <forgo-tooltip text="Confidential clients can securely store credentials (server-side apps). Public clients cannot (SPAs, mobile apps). See RFC 6749 \u00a72.1"></forgo-tooltip></label>' +
    '<forgo-segmented id="mc-type" values="Public,Confidential" value="' +
    (c.confidential ? 'Confidential' : 'Public') +
    '"></forgo-segmented></div>' +
    '<div id="mc-secret-section" data-mode="edit" class="form-row' +
    (c.confidential ? '' : ' mc-secret-disabled') +
    '">' +
    '<label>Client Secret</label>' +
    '<div id="mc-secret-status" class="text-muted text-xs"></div>' +
    '</div>' +
    _clientUrisHtml(c.redirect_uri ? [c.redirect_uri] : []);
  var body = await openFormModal('Edit Client: ' + c.client_id, html, {
    submitLabel: 'Save Changes',
    onOpen: function (b) {
      _bindClientTypeToggle(b, { hasSecret: c.has_secret });
    },
  });
  if (!body) return;
  var isConfidential = body.querySelector('#mc-type').value === 'Confidential';
  var editDesc = (body.querySelector('#mc-desc') || {}).value || '';
  var reqBody = {
    confidential: isConfidential,
    redirect_uri: _collectClientUris(body)[0] || '',
    description: editDesc.trim(),
  };
  var { status: s2, data: d2 } = await api(
    'PUT',
    '/admin/api/v1/clients/' + encodeURIComponent(clientId),
    reqBody,
  );
  if (s2 < 300) {
    msg('Client "' + clientId + '" updated', true);
    loadDomainClients();
  } else {
    msg(d2.error || 'Failed to update client', false);
  }
}

export async function delDomainClient(clientId) {
  if (
    !(await ForgoConfirm.show(
      'Delete client "' +
        clientId +
        '"? Active tokens will remain valid until expiry, but no new tokens can be granted.',
      { title: 'Delete Client', danger: true },
    ))
  )
    return;
  var { status, data } = await api(
    'DELETE',
    '/admin/api/v1/clients/' + clientId,
  );
  if (status < 300) {
    msg('Client "' + clientId + '" deleted', true);
    loadDomainClients();
    refreshOverview();
  } else {
    msg(data.error || 'Failed to delete client', false);
  }
}

export async function regenClientSecret(clientId) {
  if (
    !(await ForgoConfirm.show(
      'Regenerate the secret for "' +
        clientId +
        '"? The current secret will be permanently invalidated.',
      { title: 'Regenerate Secret', danger: true },
    ))
  )
    return;
  var { status, data } = await api(
    'PUT',
    '/admin/api/v1/clients/' + encodeURIComponent(clientId),
    { regenerate_secret: true },
  );
  if (status < 300) {
    if (data.client_secret) {
      showSecretModal(clientId, data.client_secret);
    } else {
      msg('Secret regenerated for "' + clientId + '"', true);
    }
    loadDomainClients();
  } else {
    msg(data.error || 'Failed to regenerate secret', false);
  }
}

export async function showClientDetail(clientId, push) {
  if (push === undefined) push = true;
  if (push) {
    history.pushState(
      { tab: 'domain-detail', domainId: _detailDomainId, dsub: 'clients', clientId: clientId },
      '',
      '/admin/domains/' + encodeURIComponent(_detailDomainId) + '/clients/' + encodeURIComponent(clientId)
    );
  }
  document.getElementById('clients-list-view').style.display = 'none';
  var detailView = document.getElementById('client-detail-view');
  detailView.style.display = '';
  var el = document.getElementById('client-detail-content');
  el.innerHTML = '<div class="empty">Loading...</div>';

  var { status, data } = await api('GET', '/admin/api/v1/clients/' + encodeURIComponent(clientId));
  if (status >= 300) {
    el.innerHTML = '<div class="empty">Client not found.</div>';
    return;
  }
  var c = data;

  var h = '<div class="card">';
  h += '<h2 style="margin-bottom:var(--forgo-space-4)">' + esc(c.client_id) + '</h2>';

  if (c.description) {
    h += '<div class="client-detail-field">' +
      '<div class="client-detail-label">Description</div>' +
      '<div class="client-detail-value">' + esc(c.description) + '</div></div>';
  }

  h += '<div class="client-detail-field">' +
    '<div class="client-detail-label">Type</div>' +
    '<div class="client-detail-value">' +
    (c.confidential ? '<span class="badge badge-confidential">confidential</span>' : '<span class="badge badge-public">public</span>') +
    '</div></div>';

  h += '<div class="client-detail-field">' +
    '<div class="client-detail-label">Secret</div>' +
    '<div class="client-detail-value">' +
    (c.confidential
      ? (c.has_secret ? '<span class="badge badge-ok">Set</span> <span class="text-muted text-xs">(hashed, not retrievable)</span>' : '<span class="badge badge-muted">Not set</span>')
      : '<span class="text-muted">N/A (public client)</span>') +
    '</div></div>';

  // Redirect URI
  if (c.redirect_uri) {
    h += '<div class="client-detail-field">' +
      '<div class="client-detail-label">Redirect URI</div>' +
      '<div class="client-detail-uri">' + esc(c.redirect_uri) + '</div></div>';
  }

  // Allowed Scopes
  if (c.allowed_scopes && c.allowed_scopes.length) {
    h += '<div class="client-detail-field">' +
      '<div class="client-detail-label">Allowed Scopes</div>' +
      '<div class="client-detail-value">' +
      c.allowed_scopes.map(function(s) { return '<span class="scope-pill">' + esc(s) + '</span>'; }).join(' ') +
      '</div></div>';
  }

  // Grant Types
  if (c.grant_types && c.grant_types.length) {
    h += '<div class="client-detail-field">' +
      '<div class="client-detail-label">Grant Types</div>' +
      '<div class="client-detail-value">' +
      c.grant_types.map(function(g) { return '<span class="scope-pill">' + esc(g) + '</span>'; }).join(' ') +
      '</div></div>';
  }

  h += '<div class="client-detail-field">' +
    '<div class="client-detail-label">Domain</div>' +
    '<div class="client-detail-value"><a href="/admin/domains/' + esc(c.domain_id) + '">' + esc(c.domain_id) + '</a></div></div>';

  // Actions
  h += '<div class="form-actions mt-4">' +
    '<button class="btn-sm" data-action="edit-client" data-id="' + esc(c.client_id) + '">Edit</button> ' +
    (c.confidential ? '<button class="btn-sm" data-action="regen-client-secret" data-id="' + esc(c.client_id) + '"><forgo-icon name="key" data-size="sm"></forgo-icon> Regenerate Secret</button> ' : '') +
    '<button class="btn-danger btn-sm" data-action="del-domain-client" data-id="' + esc(c.client_id) + '">Delete</button>' +
    '</div>';

  h += '</div>';
  el.innerHTML = h;
}

export function closeClientDetail() {
  document.getElementById('client-detail-view').style.display = 'none';
  document.getElementById('clients-list-view').style.display = '';
  // Push URL back to clients list
  if (_detailDomainId) {
    history.pushState(
      { tab: 'domain-detail', domainId: _detailDomainId, dsub: 'clients' },
      '',
      '/admin/domains/' + encodeURIComponent(_detailDomainId) + '/clients'
    );
  }
}

export function mcAddUri() {
  var container = document.getElementById('mc-uris');
  if (!container) return;
  var row = document.createElement('div');
  row.className = 'flex gap-2 mb-2 items-center';
  row.innerHTML =
    '<forgo-input class="flex-1" placeholder="https://app.com/callback"></forgo-input>' +
    '<button class="btn-ghost btn-sm" type="button" data-action="mc-remove-uri">&times;</button>';
  container.appendChild(row);
}
