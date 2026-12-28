/**
 * Admin SPA — thin orchestrator.
 * Imports all page modules, wires up tab switching, event delegation,
 * and the SPA router.
 */

/* ── State & Utilities ────────────────────────────────────────────── */
import {
  loadedTabs,
  validTabs,
  userSubTabs,
  domainSubTabs,
  _activeUserSub,
  _detailDomainId,
  _detailUserId,
  setActiveUserSub,
  setDetailDomainId,
  resetDomainSubLoaded,
} from './pages/admin/state.js';
import { esc } from './shared/escape.js';

/* ── Overview ─────────────────────────────────────────────────────── */
import { loadOverview, refreshOverview } from './pages/admin/overview.js';

/* ── SSE ──────────────────────────────────────────────────────────── */
import { connectSSE } from './pages/admin/sse.js';

/* ── Domains ──────────────────────────────────────────────────────── */
import {
  initDomainsTable,
  toggleDomainExpand,
  openAddDomainModal,
  delDomain,
  mdAddScopeRow,
  mdRemoveScopeRow,
  mdAddRoleRow,
  mdRemoveRoleRow,
} from './pages/admin/domains/domains.js';
import {
  viewDomain,
  switchDomainSub,
  closeDomainDetail,
  saveDomainMetadata,
  setSwitchTab as setDomainSwitchTab,
} from './pages/admin/domains/domain-detail.js';
import {
  openAddClientModal,
  openEditClientModal,
  delDomainClient,
  regenClientSecret,
  mcAddUri,
  showClientDetail,
  closeClientDetail,
} from './pages/admin/domains/domain-clients.js';
import {
  openAddScopeModal,
  delScope,
} from './pages/admin/domains/domain-scopes.js';
import {
  openAddRoleModal,
  delRole,
} from './pages/admin/domains/domain-roles.js';
import {
  saveDomainLinks,
  dmAddLinkRow,
} from './pages/admin/domains/domain-links.js';

/* ── Users ────────────────────────────────────────────────────────── */
import {
  initUsersTable,
  buildUserActions,
  addUser,
  enableUser,
  disableUser,
  approveUser,
  editDisplayName,
  editUsername,
  editEmail,
  sendVerification,
  forceVerifyEmail,
  delUser,
  genTotp,
  clearTotp,
} from './pages/admin/users/users.js';
import {
  showUserDetail,
  closeUserDetail,
  addUserRoleFromDetail,
  removeUserRole,
  revokeUserSessions,
  revokeSession,
  setSwitchTab as setUserSwitchTab,
  setBuildUserActions,
} from './pages/admin/users/user-detail.js';
import { initSessionsTable } from './pages/admin/users/sessions.js';
import {
  initInvitesTable,
  openAddInviteModal,
  delInvite,
} from './pages/admin/users/invites.js';
import {
  initReservedTable,
  initBlockedTable,
  checkUsername,
  initUsernameCreatables,
  submitReserve,
  submitBlock,
  bulkReleaseReserved,
  bulkUnblockBlocked,
} from './pages/admin/users/usernames.js';

/* ── Logs ─────────────────────────────────────────────────────────── */
import { initLogsTable } from './pages/admin/logs.js';

/* ── Shared API (for config reload / logout / session) ────────────── */
import { api } from './shared/api.js';
import { msg } from './pages/admin/util.js';

/* ── Create all DataTable instances ───────────────────────────────── */

const domainsTable = initDomainsTable();
const usersTable = initUsersTable();
const sessionsTable = initSessionsTable();
const invitesTable = initInvitesTable();
const reservedTable = initReservedTable();
const blockedTable = initBlockedTable();
const logsTable = initLogsTable();

/* ── Tab Switching ────────────────────────────────────────────────── */

function switchTab(name, push) {
  if (push === undefined) push = true;
  document.querySelectorAll('.nav-item').forEach((el) => {
    el.classList.toggle('active', el.dataset.tab === name);
  });
  document.querySelectorAll('.tab-panel').forEach((el) => {
    el.classList.toggle('active', el.id === 'tab-' + name);
  });
  if (push) {
    var url = name === 'overview' ? '/admin' : '/admin/' + name;
    if (name === 'users' && _activeUserSub !== 'list')
      url = '/admin/users/' + _activeUserSub;
    history.pushState({ tab: name }, '', url);
  }
  loadTabData(name);
}

function switchUserSub(sub, push) {
  if (push === undefined) push = true;
  setActiveUserSub(sub);
  document.querySelectorAll('#users-sub-tabs .sub-tab').forEach((el) => {
    el.classList.toggle('active', el.dataset.sub === sub);
  });
  document.querySelectorAll('#tab-users .sub-panel').forEach((el) => {
    el.classList.toggle('active', el.id === 'sub-users-' + sub);
  });
  if (push) {
    var url = sub === 'list' ? '/admin/users' : '/admin/users/' + sub;
    history.pushState({ tab: 'users', sub: sub }, '', url);
  }
  loadUserSubData(sub);
}

function loadTabData(tab) {
  if (loadedTabs[tab]) return;
  loadedTabs[tab] = true;
  switch (tab) {
    case 'overview':
      loadOverview();
      break;
    case 'domains':
      domainsTable.load();
      break;
    case 'users':
      loadUserSubData(_activeUserSub);
      break;
    case 'logs':
      logsTable.load();
      break;
  }
}

function loadUserSubData(sub) {
  var key = 'users_' + sub;
  if (loadedTabs[key]) return;
  loadedTabs[key] = true;
  switch (sub) {
    case 'list':
      usersTable.load();
      break;
    case 'sessions':
      sessionsTable.load();
      break;
    case 'invites':
      invitesTable.load();
      break;
    case 'usernames':
      reservedTable.load();
      blockedTable.load();
      initUsernameCreatables();
      break;
  }
}

/* ── Inject switchTab into modules that need it (break circular deps) */

setDomainSwitchTab(switchTab);
setUserSwitchTab(switchTab);
setBuildUserActions(buildUserActions);

/* ── Config / Auth ────────────────────────────────────────────────── */

async function reloadConfig() {
  const { status, data } = await api('POST', '/admin/api/v1/config/reload');
  if (status < 300) {
    msg('Config reloaded', true);
    loadedTabs['domains'] = false;
    loadedTabs['overview'] = false;
    const active = document.querySelector('.nav-item.active');
    if (active) loadTabData(active.dataset.tab);
  } else {
    msg(data.error || 'Failed to reload config', false);
  }
}

async function logout() {
  await fetch('/admin/logout', { method: 'POST', credentials: 'same-origin' });
  window.location.href = '/admin/';
}

/* ── Session State ────────────────────────────────────────────────── */

function _bindThemeToggle() {
  var btn = document.getElementById('theme-toggle-btn');
  if (btn) {
    btn.addEventListener('click', forgoTheme.toggle);
    forgoTheme.apply();
  }
}

async function loadSessionState() {
  try {
    const r = await fetch('/admin/me', { credentials: 'same-origin' });
    const d = await r.json();
    const toggle = document.getElementById('mode-toggle');
    if (toggle) {
      var html = '';
      if (d.is_admin && d.is_user) {
        html =
          '<span class="badge badge-admin">Admin Mode</span> ' +
          '<a href="/account" class="btn-ghost btn-sm no-underline">Switch to User</a>';
      } else if (d.is_admin) {
        html = '<span class="badge badge-admin">Admin Mode</span>';
      }
      html +=
        ' <button id="theme-toggle-btn" class="btn-ghost btn-sm" aria-label="Toggle theme">Light</button>';
      toggle.innerHTML = html;
      _bindThemeToggle();
    }
    const el = document.getElementById('user-indicator');
    if (el && d.is_user && d.username) {
      el.innerHTML =
        '<span class="text-muted text-xs">Signed in as <strong style="color:var(--forgo-color-fg)">@' +
        esc(d.username) +
        '</strong></span>';
    }
  } catch (e) {
    const toggle = document.getElementById('mode-toggle');
    if (toggle && !document.getElementById('theme-toggle-btn')) {
      toggle.innerHTML +=
        '<button id="theme-toggle-btn" class="btn-ghost btn-sm" aria-label="Toggle theme">Light</button>';
      _bindThemeToggle();
    }
  }
}

/* ── SPA Router ───────────────────────────────────────────────────── */

function initRouter() {
  var oldSubs = {
    invites: 'invites',
    usernames: 'usernames',
    sessions: 'sessions',
  };

  var path = location.pathname;

  var userMatch = path.match(/^\/admin\/users\/(usr_[a-zA-Z0-9_]+)$/);
  if (userMatch) {
    showUserDetail(userMatch[1], false);
    return;
  }

  var clientDetailMatch = path.match(/^\/admin\/domains\/([a-z0-9][a-z0-9-]*)\/clients\/([a-z0-9][a-z0-9._-]*)$/);
  if (clientDetailMatch) {
    viewDomain(decodeURIComponent(clientDetailMatch[1]), false, 'clients');
    showClientDetail(decodeURIComponent(clientDetailMatch[2]), false);
    return;
  }

  var domainSubMatch = path.match(
    /^\/admin\/domains\/([a-z0-9][a-z0-9-]*)\/(\w+)$/,
  );
  if (domainSubMatch && domainSubTabs.includes(domainSubMatch[2])) {
    viewDomain(
      decodeURIComponent(domainSubMatch[1]),
      false,
      domainSubMatch[2],
    );
    return;
  }

  var domainMatch = path.match(/^\/admin\/domains\/([a-z0-9][a-z0-9-]*)$/);
  if (domainMatch) {
    viewDomain(decodeURIComponent(domainMatch[1]), false);
    return;
  }

  var userSubMatch = path.match(/^\/admin\/users\/(\w+)$/);
  if (userSubMatch && userSubTabs.includes(userSubMatch[1])) {
    setActiveUserSub(userSubMatch[1]);
    switchTab('users', false);
    switchUserSub(userSubMatch[1], false);
    return;
  }

  var segment = path.replace(/^\/admin\/?/, '').split('/')[0] || 'overview';

  if (segment === 'settings') {
    history.replaceState({ tab: 'domains' }, '', '/admin/domains');
    switchTab('domains', false);
    return;
  }

  if (oldSubs[segment]) {
    setActiveUserSub(oldSubs[segment]);
    history.replaceState(
      { tab: 'users', sub: oldSubs[segment] },
      '',
      '/admin/users/' + oldSubs[segment],
    );
    switchTab('users', false);
    switchUserSub(oldSubs[segment], false);
    return;
  }

  var tab = validTabs.includes(segment) ? segment : 'overview';
  history.replaceState(
    { tab: tab },
    '',
    tab === 'overview' ? '/admin' : '/admin/' + tab,
  );
  switchTab(tab, false);
}

/* ── Event Delegation ─────────────────────────────────────────────── */

document.addEventListener('input', (e) => {
  if (e.target.tagName === 'INPUT') {
    var fgParent = e.target.closest('forgo-input');
    if (fgParent && typeof fgParent.clearError === 'function') {
      fgParent.clearError();
    } else {
      e.target.classList.remove('input-error');
      const err = e.target.parentElement.querySelector('.field-error');
      if (err) err.remove();
    }
  }
});

window.addEventListener('popstate', () => {
  var path = location.pathname;
  var userMatch = path.match(/^\/admin\/users\/(usr_[a-zA-Z0-9_]+)$/);
  if (userMatch) {
    showUserDetail(userMatch[1], false);
    return;
  }
  var clientDetailMatch = path.match(/^\/admin\/domains\/([a-z0-9][a-z0-9-]*)\/clients\/([a-z0-9][a-z0-9._-]*)$/);
  if (clientDetailMatch) {
    viewDomain(decodeURIComponent(clientDetailMatch[1]), false, 'clients');
    showClientDetail(decodeURIComponent(clientDetailMatch[2]), false);
    return;
  }
  var domainSubMatch = path.match(
    /^\/admin\/domains\/([a-z0-9][a-z0-9-]*)\/(\w+)$/,
  );
  if (domainSubMatch && domainSubTabs.includes(domainSubMatch[2])) {
    viewDomain(
      decodeURIComponent(domainSubMatch[1]),
      false,
      domainSubMatch[2],
    );
    return;
  }
  var domainMatch = path.match(/^\/admin\/domains\/([a-z0-9][a-z0-9-]*)$/);
  if (domainMatch) {
    viewDomain(decodeURIComponent(domainMatch[1]), false);
    return;
  }
  var userSubMatch = path.match(/^\/admin\/users\/(\w+)$/);
  if (userSubMatch && userSubTabs.includes(userSubMatch[1])) {
    setActiveUserSub(userSubMatch[1]);
    switchTab('users', false);
    switchUserSub(userSubMatch[1], false);
    return;
  }
  if (_detailDomainId) {
    setDetailDomainId('');
    resetDomainSubLoaded();
    document.getElementById('tab-domain-detail').style.display = 'none';
    document.getElementById('tab-domain-detail').classList.remove('active');
  }
  var segment = path.replace(/^\/admin\/?/, '').split('/')[0] || 'overview';
  var tab = validTabs.includes(segment) ? segment : 'overview';
  if (tab === 'users') {
    setActiveUserSub('list');
    switchTab('users', false);
    switchUserSub('list', false);
  } else {
    switchTab(tab, false);
  }
});

/* ── CSP-safe event delegation ────────────────────────────────────── */

document.querySelectorAll('.nav-item[data-tab]').forEach(function (el) {
  el.addEventListener('click', function (e) {
    e.preventDefault();
    switchTab(el.dataset.tab);
  });
});
document.querySelectorAll('.sub-tab[data-sub]').forEach(function (el) {
  el.addEventListener('click', function (e) {
    e.preventDefault();
    switchUserSub(el.dataset.sub);
  });
});
document.querySelectorAll('#domain-sub-tabs .sub-tab').forEach(function (el) {
  el.addEventListener('click', function (e) {
    e.preventDefault();
    switchDomainSub(el.dataset.dsub);
  });
});

/* Overview stat card SPA navigation */
document.addEventListener('click', function (e) {
  var card = e.target.closest('.stat-card');
  if (!card) return;
  var href = card.getAttribute('href');
  if (!href || !href.startsWith('/admin')) return;
  e.preventDefault();
  var parts = href.split('?');
  var path = parts[0];

  history.pushState(null, '', href);

  var userMatch = path.match(/^\/admin\/users\/(sessions|invites|usernames)$/);
  if (userMatch) {
    loadedTabs['users'] = false;
    switchTab('users', false);
    switchUserSub(userMatch[1], false);
    return;
  }
  var segment = path.replace(/^\/admin\/?/, '').split('/')[0] || 'overview';
  if (validTabs.includes(segment)) {
    if (segment === 'logs') logsTable._urlRestored = false;
    loadedTabs[segment] = false;
    switchTab(segment, false);
  }
});

/* ── Action Map (static actions — no data-id) ─────────────────────── */

var _actionMap = {
  'reload-config': function () { reloadConfig(); },
  'logout': function () { logout(); },
  'open-add-domain': function () { openAddDomainModal(); },
  'open-add-client': function () { openAddClientModal(); },
  'open-add-scope': function () { openAddScopeModal(); },
  'open-add-role': function () { openAddRoleModal(); },
  'md-add-scope-row': function () { mdAddScopeRow(); },
  'md-add-role-row': function () { mdAddRoleRow(); },
  'mc-add-uri': function () { mcAddUri(); },
  'dm-add-link': function () { dmAddLinkRow('', ''); },
  'add-user': function () { addUser(); },
  'open-add-invite': function () { openAddInviteModal(); },
  'gen-totp': function () { genTotp(); },
  'clear-totp': function () { clearTotp(); },
  'check-username': function () { checkUsername(); },
  'submit-reserve': function () { submitReserve(); },
  'submit-block': function () { submitBlock(); },
  'save-domain-links': function () { saveDomainLinks(); },
  'close-domain-detail': function () { closeDomainDetail(); },
  'close-client-detail': function () { closeClientDetail(); },
  'close-user-detail': function () { closeUserDetail(); },
  'bulk-release-reserved': function () { bulkReleaseReserved(); },
  'bulk-unblock-blocked': function () { bulkUnblockBlocked(); },
};

/* Dynamic data-action delegation */
document.addEventListener('click', function (e) {
  var el = e.target.closest('[data-action]');
  if (!el) return;
  var action = el.dataset.action;
  var id = el.dataset.id;
  var id2 = el.dataset.id2;

  if (_actionMap[action]) {
    e.preventDefault();
    _actionMap[action]();
    return;
  }

  e.preventDefault();
  switch (action) {
    case 'del-scope':
      delScope(id);
      break;
    case 'del-role':
      delRole(id);
      break;
    case 'del-domain':
      delDomain(id);
      break;
    case 'del-domain-client':
      delDomainClient(id);
      break;
    case 'edit-client':
      openEditClientModal(id);
      break;
    case 'regen-client-secret':
      regenClientSecret(id);
      break;
    case 'del-user':
      delUser(id);
      break;
    case 'del-invite':
      delInvite(id, id2);
      break;
    case 'approve-user':
      approveUser(id);
      break;
    case 'enable-user':
      enableUser(id);
      break;
    case 'disable-user':
      disableUser(id);
      break;
    case 'edit-display-name':
      editDisplayName(id, id2);
      break;
    case 'edit-username':
      editUsername(id, id2);
      break;
    case 'edit-email':
      editEmail(id);
      break;
    case 'send-verification':
      sendVerification(id);
      break;
    case 'force-verify-email':
      forceVerifyEmail(id);
      break;
    case 'view-domain':
      viewDomain(id);
      break;
    case 'save-domain-metadata':
      saveDomainMetadata(id);
      break;
    case 'md-remove-scope-row':
      mdRemoveScopeRow(el);
      break;
    case 'md-remove-role-row':
      mdRemoveRoleRow(el);
      break;
    case 'mc-remove-uri':
      var r = el.closest('.flex');
      if (r) r.remove();
      break;
    case 'dm-remove-link':
      var rl = el.closest('.flex');
      if (rl) rl.remove();
      break;
    case 'show-client-detail':
      showClientDetail(id);
      break;
    case 'show-user-detail':
      showUserDetail(id);
      break;
    case 'dt-expand':
      toggleDomainExpand(id);
      break;
    case 'revoke-session':
      revokeSession(id, id2);
      break;
    case 'revoke-user-sessions':
      revokeUserSessions(id);
      break;
    case 'remove-user-role':
      removeUserRole(id, id2);
      break;
    case 'add-user-role':
      addUserRoleFromDetail(id);
      break;
  }
});

/* ── Init ─────────────────────────────────────────────────────────── */

initRouter();
connectSSE({ logsTable, usersTable, sessionsTable });
loadSessionState();
