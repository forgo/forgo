/* name-check.js — says whether a username is free, as it is typed */
function forgoNameCheck(input, field, button, unchecked) {
  var timer = null;

  /* Only one of the two shows */
  function say(hint, error) {
    field.setAttribute('hint', hint || '');
    if (error) field.setAttribute('error', error);
    else field.removeAttribute('error');
    button.toggleAttribute('disabled', !!error);
  }

  function check() {
    clearTimeout(timer);
    timer = setTimeout(function () {
      var name = input.value.trim();
      if (unchecked(name)) { say(''); return; }
      fetch('/username/check?q=' + encodeURIComponent(name))
        .then(function (r) { return r.json(); })
        .then(function (d) {
          if (input.value.trim() !== name) return; /* stale */
          if (d.status === 'available') say('@' + name + ' is available');
          else if (d.status === 'unavailable') say('', '@' + name + ' is taken');
          else if (d.status === 'not_allowed') say('', '@' + name + ' is not allowed');
          else if (d.status === 'invalid') say('', d.reason || 'Invalid username');
        })
        .catch(function () {});
    }, 300);
  }
  input.addEventListener('input', check);
  return { say: say, check: check };
}
