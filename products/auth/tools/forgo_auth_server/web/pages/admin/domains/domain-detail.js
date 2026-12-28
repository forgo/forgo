/**
 * Domain detail view — viewing, editing, sub-tab switching.
 */
import { api } from '../../../shared/api.js';
import { esc } from '../../../shared/escape.js';
import {
  _detailDomainId,
  _activeDomainSub,
  _domainSubLoaded,
  domainSubTabs,
  setDetailDomainId,
  setActiveDomainSub,
  resetDomainSubLoaded,
} from '../state.js';
import { msg } from '../util.js';
import { loadDomainClients } from './domain-clients.js';
import { loadScopes } from './domain-scopes.js';
import { loadRoles } from './domain-roles.js';
import { loadDomainLinks } from './domain-links.js';

/* switchTab is injected from the orchestrator to avoid circular deps */
let _switchTab = null;
export function setSwitchTab(fn) { _switchTab = fn; }

export function viewDomain(id, push, sub) {
  if (push === undefined) push = true;
  setDetailDomainId(id);
  resetDomainSubLoaded();
  setActiveDomainSub(sub || 'details');

  document.querySelectorAll('.tab-panel').forEach(function (el) {
    el.classList.remove('active');
  });
  document.querySelectorAll('.nav-item').forEach(function (el) {
    el.classList.toggle('active', el.dataset.tab === 'domains');
  });
  var detail = document.getElementById('tab-domain-detail');
  detail.style.display = '';
  detail.classList.add('active');

  switchDomainSub(sub || 'details', push);
}

export function switchDomainSub(sub, push) {
  if (push === undefined) push = true;
  setActiveDomainSub(sub);
  document.querySelectorAll('#domain-sub-tabs .sub-tab').forEach(function (el) {
    el.classList.toggle('active', el.dataset.dsub === sub);
  });
  document
    .querySelectorAll('#tab-domain-detail > .sub-panel')
    .forEach(function (el) {
      el.classList.toggle('active', el.id === 'dsub-' + sub);
    });
  if (push && _detailDomainId) {
    var url = '/admin/domains/' + encodeURIComponent(_detailDomainId);
    if (sub !== 'details') url += '/' + sub;
    history.pushState(
      { tab: 'domain-detail', domainId: _detailDomainId, dsub: sub },
      '',
      url,
    );
  }
  loadDomainSubData(sub);
}

export function loadDomainSubData(sub) {
  const did = _detailDomainId;
  var key = 'domain_' + did + '_' + sub;
  if (_domainSubLoaded[key]) return;
  _domainSubLoaded[key] = true;
  switch (sub) {
    case 'details':
      loadDomainDetail(did);
      break;
    case 'clients':
      loadDomainClients();
      break;
    case 'scopes':
      loadScopes();
      break;
    case 'roles':
      loadRoles();
      break;
    case 'links':
      loadDomainLinks();
      break;
  }
}

export function closeDomainDetail() {
  setDetailDomainId('');
  resetDomainSubLoaded();
  document.getElementById('tab-domain-detail').style.display = 'none';
  document.getElementById('tab-domain-detail').classList.remove('active');
  if (_switchTab) _switchTab('domains');
}

async function loadDomainDetail(id) {
  const { status, data } = await api('GET', '/admin/api/v1/domains/' + id);
  if (status >= 300) {
    msg(data.error || 'Failed to load domain', false);
    closeDomainDetail();
    return;
  }

  var iconPreview = data.icon_url
    ? '<img src="' +
      esc(data.icon_url) +
      '" alt="Domain icon" style="width:32px;height:32px;border-radius:var(--forgo-radius-sm);object-fit:cover;vertical-align:middle;margin-left:8px">'
    : '';
  let h =
    '<div class="card mb-4">' +
    '<h2 style="margin-bottom:12px">' +
    esc(data.display_name || id) +
    iconPreview +
    '</h2>' +
    '<div class="table-wrap" style="margin-bottom:12px"><table>' +
    '<tr><td class="text-muted" style="width:120px">Domain ID</td><td><code>' +
    esc(data.domain_id) +
    '</code></td></tr>' +
    '</table></div>' +
    '<div class="form-row"><label>Display Name</label>' +
    '<forgo-input id="dm-name" value="' +
    esc(data.display_name || '') +
    '"></forgo-input></div>' +
    '<div class="form-row"><label>Description</label>' +
    '<forgo-input id="dm-desc" value="' +
    esc(data.description || '') +
    '"></forgo-input></div>' +
    '<div class="form-row"><label>Icon URL <span class="text-muted">(optional)</span></label>' +
    '<forgo-input id="dm-icon-url" value="' +
    esc(data.icon_url || '') +
    '" placeholder="https://example.com/icon.png"></forgo-input></div>' +
    '<div class="form-row"><label>Audience URL</label>' +
    '<forgo-input id="dm-url" value="' +
    esc(data.audience_url || '') +
    '"></forgo-input></div>' +
    '<div class="form-row"><label>Default Role</label>' +
    '<forgo-select id="dm-default-role" value="' +
    esc(data.default_role || '') +
    '" placeholder="None"></forgo-select></div>' +
    '<div class="form-row flex gap-2">' +
    '<forgo-checkbox id="dm-discoverable" label="Discoverable" description="Visible to all users in the Explore section"' +
    (data.discoverable ? ' checked' : '') +
    '></forgo-checkbox></div>' +
    '<div class="form-row flex gap-2">' +
    '<forgo-checkbox id="dm-members-only" label="Members only" description="Only users who were given a role here can log in to its clients"' +
    (data.members_only ? ' checked' : '') +
    '></forgo-checkbox></div>' +
    '<div class="form-actions">' +
    '<button class="btn-primary btn-sm" data-action="save-domain-metadata" data-id="' +
    esc(id) +
    '">Save Changes</button></div>' +
    '</div>';
  document.getElementById('domain-detail-header').innerHTML = h;

  var roleSelect = document.getElementById('dm-default-role');
  if (roleSelect && roleSelect.setOptions) {
    api('GET', '/admin/api/v1/roles?domain_id=' + encodeURIComponent(id)).then(
      function (res) {
        var roleOpts = Object.keys(res.data.roles || {});
        roleSelect.setOptions(
          roleOpts.map(function (r) {
            return { value: r, label: r };
          }),
        );
        if (data.default_role) roleSelect.value = data.default_role;
      },
    );
  }
}

export async function saveDomainMetadata(id) {
  var body = {
    display_name: document.getElementById('dm-name').value.trim(),
    description: document.getElementById('dm-desc').value.trim(),
    icon_url: (document.getElementById('dm-icon-url') || {}).value
      ? document.getElementById('dm-icon-url').value.trim()
      : '',
    audience_url: document.getElementById('dm-url').value.trim(),
    default_role: document.getElementById('dm-default-role').value || '',
    discoverable: document.getElementById('dm-discoverable').checked
      ? true
      : false,
    members_only: !!document.getElementById('dm-members-only').checked,
  };
  var { status, data } = await api('PUT', '/admin/api/v1/domains/' + id, body);
  if (status < 300) {
    msg('Domain updated', true);
    _domainSubLoaded['domain_' + id + '_details'] = false;
    loadDomainDetail(id);
  } else {
    msg(data.error || 'Failed to update domain', false);
  }
}
