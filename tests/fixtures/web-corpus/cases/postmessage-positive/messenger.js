// SPDX-License-Identifier: AGPL-3.0-only
// Synthetic fixture: message handler ignores event.origin (positive control).
window.addEventListener('message', function (event) {
  var payload = event.data;
  if (payload && payload.type === 'fixture-update') {
    document.title = String(payload.value || 'updated');
  }
});
