/**
 * Shared mutable state for the admin SPA.
 * Every module that needs cross-cutting state imports from here.
 * Setters are required because ES module exports are live bindings —
 * re-assigning a let from outside the module is not allowed.
 */

export const loadedTabs = {};
export const validTabs = ['overview', 'domains', 'users', 'logs'];
export const userSubTabs = ['list', 'sessions', 'invites', 'usernames'];
export const domainSubTabs = ['details', 'clients', 'scopes', 'roles', 'links'];

export let _activeUserSub = 'list';
export let _activeDomainSub = 'details';
export let _detailDomainId = '';
export let _detailUserId = null;
export let _prevTab = 'users';

export const _userCache = {};
export const _domainSubLoaded = {};

export const STATUS_LABELS = {
  0: 'pending',
  1: 'active',
  2: 'disabled',
  3: 'email unverified',
  4: 'setup required',
};
export const STATUS_BADGE = {
  0: 'badge-pending',
  1: 'badge-public',
  2: 'badge-confidential',
  3: 'badge-pending',
  4: 'badge-pending',
};

/* ── Setters ──────────────────────────────────────────────────────── */

export function setActiveUserSub(v) { _activeUserSub = v; }
export function setActiveDomainSub(v) { _activeDomainSub = v; }
export function setDetailDomainId(v) { _detailDomainId = v; }
export function setDetailUserId(v) { _detailUserId = v; }
export function setPrevTab(v) { _prevTab = v; }

export function resetDomainSubLoaded() {
  Object.keys(_domainSubLoaded).forEach(k => delete _domainSubLoaded[k]);
}

export async function resolveUsers(ids) {
  const { api } = await import('../../shared/api.js');
  var need = ids.filter(function (id) {
    return id.startsWith('usr_') && !_userCache[id];
  });
  if (!need.length) return;
  var unique = Array.from(new Set(need));
  var resp = await api(
    'GET',
    '/admin/api/v1/users/resolve?ids=' + unique.join(','),
  );
  if (resp.data && resp.data.users) {
    Object.keys(resp.data.users).forEach(function (id) {
      _userCache[id] = resp.data.users[id];
    });
  }
}
