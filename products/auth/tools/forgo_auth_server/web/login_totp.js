/* login_totp.js — a code by email instead of the authenticator's */
(function () {
  var link = document.getElementById('email-fallback-link');
  if (!link) return;
  link.addEventListener('click', function (e) {
    e.preventDefault();
    var how = document.getElementById('login-how');
    document.getElementById('totp-form').hidden = true;
    document.getElementById('email-form').hidden = false;
    how.textContent = 'A code was sent to your email.';
    document.getElementById('email_code').focus();
    fetch('/login/email-code?username=' + encodeURIComponent(link.dataset.username) + '&send=1')
      .then(function (r) {
        if (!r.ok) how.textContent =
          'The email can\u2019t be sent at the moment. Please try again in a minute.';
      });
  });
})();
