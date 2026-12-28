/* totp_setup.js — first the code to scan, then the one from the app */
(function () {
  var byId = document.getElementById.bind(document);
  byId('totp-qr').innerHTML = QR.toSVG(byId('totp-qr').dataset.otpauth, 6);

  function step(n) {
    byId('steps').setAttribute('current', n);
    byId('scan').hidden = n !== 1;
    byId('confirm').hidden = n !== 2;
    if (n === 2) byId('totp_code').focus();
  }
  byId('scanned').addEventListener('click', function () { step(2); });
  byId('again').addEventListener('click', function (e) { e.preventDefault(); step(1); });
})();
