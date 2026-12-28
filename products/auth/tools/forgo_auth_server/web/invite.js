/* invite.js — invite page logic */

(function() {
  var input = document.getElementById('username');
  var field = document.getElementById('username-field');
  var button = document.getElementById('invite-submit');
  var card = document.getElementById('invite');
  var locked = input.hasAttribute('readonly');
  var reservedName = input.getAttribute('value') || '';
  /* A reserved name isn't checked: it is taken, by this invite */
  var names = forgoNameCheck(input, field, button, function (name) { return locked || !name; });

  /* The invite is over: say why in place of the form */
  function over(why) {
    clearInterval(polling);
    var alert = document.createElement('forgo-alert');
    alert.setAttribute('intent', 'danger');
    alert.setAttribute('live', '');
    alert.textContent = why;
    card.replaceWith(alert);
  }

  /* Poll invite status every 5 seconds */
  var code = location.pathname.replace('/invite/', '');
  var statusUrl = '/invite/' + code + '/status';
  if (reservedName) statusUrl += '?u=' + encodeURIComponent(reservedName);
  var polling = setInterval(function() {
    fetch(statusUrl)
      .then(function(r) { return r.ok ? r.json() : null; })
      .then(function(d) {
        if (!d) return; /* busy, or too many requests: ask again later */
        if (d.valid === false) {
          var reasons = {
            deleted: 'This invite was deleted by an admin.',
            used: 'This invite has already been used.',
            expired: 'This invite has expired.'
          };
          over(reasons[d.reason] || 'This invite is no longer valid.');
        } else if (d.username_status === 'released' && locked) {
          /* The reservation was given up: any name may be chosen now */
          locked = false;
          input.removeAttribute('readonly');
          input.value = '';
          field.setAttribute('label', 'Choose a Username');
          names.say('@' + reservedName + (d.username_taken
            ? ' is no longer available'
            : ' was freed \u2014 choose any username'));
          statusUrl = '/invite/' + code + '/status';
        } else if (d.username_status === 'taken' && locked) {
          over('The username @' + reservedName + ' was taken by someone else. ' +
            'Please contact the person who sent you this invite.');
        } else if (!locked && input.value.trim()) {
          names.check(); /* what was free may be taken by now */
        }
      })
      .catch(function() { /* network error, retry next interval */ });
  }, 5000);
})();
