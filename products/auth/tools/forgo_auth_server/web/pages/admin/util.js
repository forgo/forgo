/**
 * Shared admin utility functions — UI helpers used across page modules.
 */
import { esc } from '../../shared/escape.js';

/* ── Toast / Message ──────────────────────────────────────────────── */

export function msg(t, ok) {
  if (typeof ForgoToast !== 'undefined') {
    ok ? ForgoToast.ok(t) : ForgoToast.err(t);
  } else {
    const m = document.getElementById('msg');
    m.textContent = t;
    m.className = ok ? 'msg-ok' : 'msg-err';
    m.style.display = 'block';
    setTimeout(() => (m.style.display = 'none'), 3000);
  }
}

/* ── Field validation helpers ─────────────────────────────────────── */

export function clearError(id) {
  const el = document.getElementById(id);
  if (!el) return;
  if (typeof el.clearError === 'function') {
    el.clearError();
  } else {
    el.classList.remove('input-error');
    const err = el.parentElement.querySelector('.field-error');
    if (err) err.remove();
  }
}

export function showError(id, text) {
  const el = document.getElementById(id);
  if (!el) return;
  if (typeof el.setError === 'function') {
    el.setError(text);
  } else {
    el.classList.add('input-error');
    const existing = el.parentElement.querySelector('.field-error');
    if (existing) existing.remove();
    const span = document.createElement('span');
    span.className = 'field-error';
    span.textContent = text;
    el.parentElement.appendChild(span);
  }
}

export function requireField(id, label) {
  clearError(id);
  const val = document.getElementById(id).value.trim();
  if (!val) {
    showError(id, label + ' is required');
    return '';
  }
  return val;
}

/* ── Email / username validation ──────────────────────────────────── */

export function validateEmail(email) {
  if (!email) return 'Email is required';
  if (email.length > 254)
    return 'Email exceeds maximum length (254 characters)';
  if (/[\x00-\x1f\x7f\s]/.test(email))
    return 'Email contains invalid characters';
  var atIdx = email.lastIndexOf('@');
  if (atIdx < 1) return 'Missing @ or empty local part';
  if (atIdx === email.length - 1) return 'Missing domain after @';
  var local = email.substring(0, atIdx);
  var domain = email.substring(atIdx + 1);
  if (local.length > 64) return 'Local part exceeds 64 characters';
  if (!/^[a-zA-Z0-9.!#$%&'*+\/=?^_`{|}~-]+$/.test(local))
    return 'Local part contains invalid characters';
  if (local[0] === '.' || local[local.length - 1] === '.')
    return 'Local part cannot start or end with a dot';
  if (local.indexOf('..') !== -1)
    return 'Local part cannot contain consecutive dots';
  if (domain.length > 253) return 'Domain exceeds 253 characters';
  if (domain.indexOf('.') === -1) return 'Domain must contain at least one dot';
  var labels = domain.split('.');
  for (var i = 0; i < labels.length; i++) {
    var label = labels[i];
    if (label.length === 0) return 'Domain contains an empty label';
    if (label.length > 63) return 'Domain label exceeds 63 characters';
    if (!/^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(label))
      return 'Domain label \u201c' + label + '\u201d is invalid';
  }
  if (/^\d+$/.test(labels[labels.length - 1]))
    return 'Top-level domain cannot be all-numeric';
  return '';
}

export function validateUsername(name) {
  if (!name) return 'Username is required';
  if (name.length > 32) return 'Must be 1\u201332 characters';
  if (!/^[a-z]/.test(name)) return 'Must start with a lowercase letter';
  if (/[^a-z0-9_]/.test(name))
    return 'Only lowercase letters, digits, and underscores';
  if (name.endsWith('_')) return 'Must not end with an underscore';
  if (/__/.test(name)) return 'Must not contain consecutive underscores';
  return '';
}

/* ── User-Agent parser ────────────────────────────────────────────── */

export function parseUA(ua) {
  if (!ua) return '';
  let browser = '',
    ver = '',
    os = '',
    m;
  if (/iPhone/.test(ua)) os = 'iPhone';
  else if (/iPad/.test(ua)) os = 'iPad';
  else if (/Android/.test(ua)) os = 'Android';
  else if (/Macintosh|Mac OS/.test(ua)) os = 'macOS';
  else if (/Windows/.test(ua)) os = 'Windows';
  else if (/CrOS/.test(ua)) os = 'ChromeOS';
  else if (/Linux/.test(ua)) os = 'Linux';
  if ((m = ua.match(/Edg(?:e|A|iOS)?\/(\d+)/))) {
    browser = 'Edge'; ver = m[1];
  } else if ((m = ua.match(/OPR\/(\d+)/))) {
    browser = 'Opera'; ver = m[1];
  } else if ((m = ua.match(/Firefox\/(\d+)/))) {
    browser = 'Firefox'; ver = m[1];
  } else if ((m = ua.match(/Version\/(\d+).*Safari/))) {
    browser = 'Safari'; ver = m[1];
  } else if ((m = ua.match(/Chrome\/(\d+)/))) {
    browser = 'Chrome'; ver = m[1];
  }
  if (!browser) return ua.length > 40 ? ua.slice(0, 40) + '\u2026' : ua;
  return browser + ' ' + ver + (os ? ' \u00b7 ' + os : '');
}

/* ── Modal helpers ────────────────────────────────────────────────── */

export function showSecretModal(clientId, secret) {
  var overlay = document.createElement('div');
  overlay.className = 'forgo-overlay';
  var card = document.createElement('div');
  card.className = 'card forgo-dialog forgo-dialog-wide';
  var h = document.createElement('h3');
  h.textContent = 'Client Secret';
  card.appendChild(h);
  var body = document.createElement('div');
  body.className = 'forgo-dialog-body';
  body.innerHTML =
    '<p>Secret for <strong>' +
    esc(clientId) +
    '</strong>:</p>' +
    '<div class="flex gap-2 items-center mt-2">' +
    '<code class="flex-1 text-sm" style="padding:var(--forgo-space-2) var(--forgo-space-3);background:var(--forgo-color-bg-2);border-radius:var(--forgo-radius-sm);user-select:all;word-break:break-all">' +
    esc(secret) +
    '</code>' +
    '<button class="btn-ghost btn-sm secret-copy-btn" type="button">Copy</button></div>' +
    '<p class="text-xs text-muted mt-2">This secret is hashed on the server and cannot be retrieved again. Copy it now.</p>';
  card.appendChild(body);
  var actions = document.createElement('div');
  actions.className = 'forgo-dialog-actions';
  var done = document.createElement('button');
  done.textContent = 'Done';
  done.className = 'btn-sm btn-primary';
  actions.appendChild(done);
  card.appendChild(actions);
  overlay.appendChild(card);
  document.body.appendChild(overlay);
  var trap = _forgoTrapFocus(overlay, card, done);
  body.querySelector('.secret-copy-btn').addEventListener('click', function () {
    navigator.clipboard.writeText(secret).then(function () {
      ForgoToast.ok('Copied to clipboard');
    });
  });
  function close() {
    if (trap) trap();
    overlay.remove();
  }
  done.addEventListener('click', close);
  overlay.addEventListener('click', function (e) {
    if (e.target === overlay) close();
  });
  document.addEventListener('keydown', function handler(e) {
    if (e.key === 'Escape') {
      document.removeEventListener('keydown', handler);
      close();
    }
  });
}

export function openFormModal(title, bodyHtml, opts) {
  opts = opts || {};
  return new Promise(function (resolve) {
    var overlay = document.createElement('div');
    overlay.className = 'forgo-overlay';
    var card = document.createElement('div');
    card.className = 'card forgo-dialog forgo-dialog-wide';
    var h = document.createElement('h3');
    h.textContent = title;
    card.appendChild(h);
    var body = document.createElement('div');
    body.className = 'forgo-dialog-body';
    body.innerHTML = bodyHtml;
    card.appendChild(body);
    var actions = document.createElement('div');
    actions.className = 'forgo-dialog-actions';
    var cancel = document.createElement('button');
    cancel.textContent = 'Cancel';
    cancel.className = 'btn-sm';
    cancel.addEventListener('click', function () {
      done(null);
    });
    actions.appendChild(cancel);
    var submit = document.createElement('button');
    submit.textContent = opts.submitLabel || 'Create';
    submit.className = opts.danger ? 'btn-sm btn-danger' : 'btn-sm btn-primary';
    submit.addEventListener('click', function () {
      done(body);
    });
    actions.appendChild(submit);
    card.appendChild(actions);
    overlay.appendChild(card);
    overlay.addEventListener('click', function (e) {
      if (e.target === overlay) done(null);
    });
    var keyHandler = function (e) {
      if (e.key === 'Escape') done(null);
    };
    document.addEventListener('keydown', keyHandler);
    document.body.appendChild(overlay);
    var trap = _forgoTrapFocus(overlay, card, cancel);
    if (opts.onOpen) opts.onOpen(body);

    function done(result) {
      document.removeEventListener('keydown', keyHandler);
      if (trap) trap();
      overlay.remove();
      resolve(result);
    }
  });
}
