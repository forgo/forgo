/* totp_setup.js — render QR code from data attribute (CSP-safe) */
(function () {
  var el = document.getElementById('totp-qr');
  if (el && el.dataset.otpauth) {
    el.innerHTML = QR.toSVG(el.dataset.otpauth, 6);
  }
})();
