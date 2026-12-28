/* invite.js — invite page logic */

(function() {
  var usernameField = document.getElementById('username');
  var reservedName = usernameField ? usernameField.value : '';
  var _checkTimer = null;
  function checkUsernameAvail() {
    clearTimeout(_checkTimer);
    _checkTimer = setTimeout(function() {
      var input = document.getElementById('username');
      var hint = document.getElementById('username-hint');
      var btn = document.getElementById('invite-submit');
      if (!input || input.readOnly) return;
      var name = input.value.trim();
      if (!name) { hint.textContent = ''; hint.className = ''; btn.disabled = false; return; }
      fetch('/username/check?q=' + encodeURIComponent(name))
        .then(function(r) { return r.json(); })
        .then(function(d) {
          if (input.value.trim() !== name) return; /* stale */
          if (d.status === 'available') {
            hint.className = 'field-hint field-hint-ok';
            hint.textContent = '@' + name + ' is available';
            btn.disabled = false;
          } else if (d.status === 'unavailable') {
            hint.className = 'field-hint field-hint-err';
            hint.textContent = '@' + name + ' is taken';
            btn.disabled = true;
          } else if (d.status === 'not_allowed') {
            hint.className = 'field-hint field-hint-err';
            hint.textContent = '@' + name + ' is not allowed';
            btn.disabled = true;
          } else if (d.status === 'invalid') {
            hint.className = 'field-hint field-hint-err';
            hint.textContent = d.reason || 'Invalid username';
            btn.disabled = true;
          }
        })
        .catch(function() {});
    }, 300);
  }
  if (usernameField) usernameField.addEventListener('input', checkUsernameAvail);

  /* Poll invite status every 5 seconds */
  var code = location.pathname.replace('/invite/', '');
  var form = document.querySelector('form');
  var statusUrl = '/invite/' + code + '/status';
  if (reservedName) statusUrl += '?u=' + encodeURIComponent(reservedName);
  var polling = setInterval(function() {
    fetch(statusUrl)
      .then(function(r) { return r.ok ? r.json() : null; })
      .then(function(d) {
        if (!d) return; /* busy, or too many requests: ask again later */
        var usernameInput = document.getElementById('username');
        if (d.valid === false) {
          clearInterval(polling);
          var reasons = {
            deleted: 'This invite was deleted by an admin.',
            used: 'This invite has already been used.',
            expired: 'This invite has expired.'
          };
          var box = form.parentNode;
          box.innerHTML = '<div class="invite-banner err">' +
            (reasons[d.reason] || 'This invite is no longer valid.') + '</div>';
        } else if (d.username_status === 'released') {
          /* Reservation was released — unlock username field, keep polling */
          if (usernameInput && usernameInput.readOnly) {
            usernameInput.readOnly = false;
            usernameInput.style.color = '';
            usernameInput.style.cursor = '';
            usernameInput.value = '';
            usernameInput.placeholder = 'Choose a username';
            var label = form.querySelector('label[for=username]');
            if (label) label.textContent = 'Choose a Username';
            var hint = document.getElementById('username-hint');
            if (hint) {
              if (d.username_taken) {
                hint.className = 'field-hint field-hint-muted';
                hint.textContent = '@' + reservedName + ' is no longer available';
              } else {
                hint.className = 'field-hint field-hint-ok';
                hint.textContent = '@' + reservedName + ' was freed \u2014 choose any username';
              }
            }
            /* Stop passing expected username — field is now free-choice */
            statusUrl = '/invite/' + code + '/status';
          }
        } else if (d.username_status === 'taken') {
          /* Reservation still active but username was taken — fatal */
          if (usernameInput && usernameInput.readOnly) {
            clearInterval(polling);
            var box = form.parentNode;
            box.innerHTML = '<div class="invite-banner err">' +
              'The username @' + reservedName + ' was taken by someone else. ' +
              'Please contact the person who sent you this invite.</div>';
          }
        }
        /* Re-validate current input on each poll (catches stale hints) */
        if (usernameInput && !usernameInput.readOnly && usernameInput.value.trim()) {
          checkUsernameAvail();
        }
      })
      .catch(function() { /* network error, retry next interval */ });
  }, 5000);
})();
