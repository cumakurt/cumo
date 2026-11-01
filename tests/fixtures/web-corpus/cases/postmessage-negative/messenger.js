// SPDX-License-Identifier: AGPL-3.0-only
// Synthetic fixture: message handler checks event.origin (negative control).
var EXPECTED_ORIGIN = 'https://app.fixture.test';
window.addEventListener('message', function (event) {
  if (event.origin !== EXPECTED_ORIGIN) return;
  var payload = event.data;
  if (payload && payload.type === 'fixture-update') {
    document.title = String(payload.value || 'updated');
  }
});
