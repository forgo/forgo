/* account.js — account page logic */

var validTabs = ['overview', 'domains', 'security'];
function switchTab(name, push) {
  if (push === undefined) push = true;
  document.querySelectorAll('.nav-item').forEach(function(el) {
    el.classList.toggle('active', el.dataset.tab === name);
  });
  document.querySelectorAll('.tab-panel').forEach(function(el) {
    el.classList.toggle('active', el.id === name);
  });
  if (push) {
    history.pushState({tab: name}, '', name === 'overview' ? '/account' : '/account/' + name);
  }
}
function initRouter() {
  /* Migrate old hash bookmarks */
  if (location.hash && location.pathname.replace(/\/$/, '') === '/account') {
    var h = location.hash.replace('#', '');
    if (validTabs.indexOf(h) !== -1) {
      history.replaceState(null, '', h === 'overview' ? '/account' : '/account/' + h);
    }
  }
  var segment = location.pathname.replace(/^\/account\/?/, '').split('/')[0] || 'overview';
  var tab = validTabs.indexOf(segment) !== -1 ? segment : 'overview';
  history.replaceState({tab: tab}, '', tab === 'overview' ? '/account' : '/account/' + tab);
  switchTab(tab, false);
}
window.addEventListener('popstate', function() {
  var segment = location.pathname.replace(/^\/account\/?/, '').split('/')[0] || 'overview';
  var tab = validTabs.indexOf(segment) !== -1 ? segment : 'overview';
  switchTab(tab, false);
});
/* CSP-safe nav binding */
document.querySelectorAll('.nav-item[data-tab]').forEach(function(el) {
  el.addEventListener('click', function(e) { e.preventDefault(); switchTab(el.dataset.tab); });
});
initRouter();
function renderDomains(domains) {
  var products = document.querySelector('#domains .user-products');
  var explore = document.querySelector('#domains .explore-domains');
  var exploreHeading = document.querySelector('#domains .explore-heading');
  if (!products) return;

  var myDomains = (domains || []).filter(function(d) { return d.user_has_role; });
  var exploreDomains = (domains || []).filter(function(d) { return d.discoverable && !d.user_has_role; });

  /* Render Your Products */
  if (!myDomains.length) {
    products.innerHTML = '<div class="empty">No products yet.</div>';
  } else {
    products.innerHTML = myDomains.map(function(d) {
      var name = d.display_name || d.domain_id;
      var links = (d.links || []).map(function(l) {
        return '<a href="' + esc(l.url) + '" target="_blank" rel="noopener" class="domain-link">' +
          esc(l.label) + '</a>';
      }).join('');
      return '<div class="card domain-card"><strong>' + esc(name) + '</strong>' +
        (d.description ? '<div class="text-muted text-sm" style="margin-top:4px">' + esc(d.description) + '</div>' : '') +
        (links ? '<div class="domain-links">' + links + '</div>' : '') +
        '</div>';
    }).join('');
  }

  /* Render Explore */
  if (!explore || !exploreHeading) return;
  if (!exploreDomains.length) {
    explore.innerHTML = '';
    exploreHeading.style.display = 'none';
  } else {
    exploreHeading.style.display = '';
    explore.innerHTML = exploreDomains.map(function(d) {
      var name = d.display_name || d.domain_id;
      var btn = d.default_role
        ? '<button class="btn-primary btn-sm" data-action="join-domain" data-id="' +
          esc(d.domain_id) + '">Get Started</button>'
        : '';
      return '<div class="card domain-card"><div class="domain-card-row">' +
        '<div><strong>' + esc(name) + '</strong>' +
        (d.description ? '<div class="text-muted text-sm" style="margin-top:4px">' + esc(d.description) + '</div>' : '') +
        '</div>' + btn + '</div></div>';
    }).join('');
  }
}
/* Join domain handler */
document.addEventListener('click', function(e) {
  var btn = e.target.closest('[data-action="join-domain"]');
  if (!btn) return;
  e.preventDefault();
  var domainId = btn.dataset.id;
  btn.disabled = true;
  btn.textContent = 'Joining\u2026';
  fetch('/account/domains/' + encodeURIComponent(domainId) + '/join', {
    method: 'POST',
    credentials: 'same-origin'
  }).then(function(r) { return r.json(); }).then(function(d) {
    if (!d.ok) {
      btn.disabled = false;
      btn.textContent = 'Get Started';
    }
    /* SSE will push updated domains list automatically */
  }).catch(function() {
    btn.disabled = false;
    btn.textContent = 'Get Started';
  });
});
/* Delete account confirmation */
document.addEventListener('click', function(e) {
  var btn = e.target.closest('[data-action="acct-delete"]');
  if (!btn) return;
  e.preventDefault();
  ForgoConfirm.show('Permanently delete your account? This cannot be undone.', {
    title: 'Delete Account', danger: true
  }).then(function(ok) { if (ok) btn.form.submit(); });
});
/* Mode toggle + theme toggle */
(async function() {
  var el = document.getElementById('mode-toggle');
  function appendThemeBtn() {
    if (!el) return;
    var btn = document.createElement('button');
    btn.id = 'theme-toggle-btn';
    btn.className = 'btn-ghost btn-sm';
    btn.setAttribute('aria-label', 'Toggle theme');
    btn.addEventListener('click', forgoTheme.toggle);
    el.appendChild(document.createTextNode(' '));
    el.appendChild(btn);
    forgoTheme.apply();
  }
  try {
    var r = await fetch('/admin/me', {credentials: 'same-origin'});
    var d = await r.json();
    if (d.is_admin && d.is_user) {
      el.innerHTML = '<span class="badge badge-user">User Mode</span> ' +
        '<a href="/admin/" class="btn-ghost btn-sm no-underline">Switch to Admin</a>';
    } else if (d.is_user) {
      el.innerHTML = '<span class="badge badge-user">User Mode</span>';
    }
    appendThemeBtn();
  } catch(e) {
    appendThemeBtn();
  }
})();
/* SSE live updates */
(function() {
  /* The list doesn't need the stream: there may be too many already */
  fetch('/account/domains.json', {credentials: 'same-origin'})
    .then(function(r) { if (r.ok) return r.json(); })
    .then(function(d) { if (d) renderDomains(d.domains || []); })
    .catch(function() {});
  var src = new EventSource('/account/events');
  src.addEventListener('domains', function(e) {
    try {
      var d = JSON.parse(e.data);
      renderDomains(d.domains || []);
    } catch(e) {}
  });
  src.addEventListener('kick', function(e) {
    try {
      var d = JSON.parse(e.data);
      window.location = '/kicked?reason=' + encodeURIComponent(d.reason);
    } catch(err) {
      window.location = '/kicked';
    }
  });
})();
/* Username availability check */
(function() {
  var input = document.getElementById('username-input');
  var statusEl = document.getElementById('username-status');
  var warningEl = document.getElementById('username-warning');
  var submitBtn = document.getElementById('username-submit');
  if (!input) return;
  var current = input.getAttribute('value') || '';
  var timer = null;
  input.addEventListener('input', function() {
    clearTimeout(timer);
    var val = input.value.trim();
    if (!val || val === current) {
      statusEl.textContent = '';
      warningEl.style.display = 'none';
      submitBtn.disabled = false;
      return;
    }
    warningEl.style.display = '';
    timer = setTimeout(function() {
      fetch('/username/check?q=' + encodeURIComponent(val), {credentials:'same-origin'})
        .then(function(r) { return r.json(); })
        .then(function(d) {
          if (input.value.trim() !== val) return;
          if (d.status === 'available') {
            statusEl.innerHTML = '<span style="color:var(--ok)">Available</span>';
            submitBtn.disabled = false;
          } else {
            statusEl.innerHTML = '<span style="color:var(--forgo-color-danger)">' +
              esc(d.reason || 'Unavailable') + '</span>';
            submitBtn.disabled = true;
          }
        })
        .catch(function() { statusEl.textContent = ''; });
    }, 300);
  });
})();
