/* login_totp.js — email fallback link handler (CSP-safe) */
(function () {
  var link = document.getElementById('email-fallback-link');
  if (!link) return;
  link.addEventListener('click', function (e) {
    e.preventDefault();
    document.getElementById('totp-form').style.display = 'none';
    document.getElementById('email-form').style.display = 'block';
    fetch('/login/email-code?username=' + encodeURIComponent(link.dataset.username) + '&send=1')
      .then(function (r) {
        if (!r.ok) document.getElementById('email-note').textContent =
          'The email can\u2019t be sent at the moment. Please try again in a minute.';
      });
  });
})();
