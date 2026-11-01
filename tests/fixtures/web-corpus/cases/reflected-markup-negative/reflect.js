// SPDX-License-Identifier: AGPL-3.0-only
// Synthetic fixture: query parameter is written as text (negative control).
(function () {
  var params = new URLSearchParams(location.search);
  var typed = params.get('q') || '';
  var result = document.getElementById('result');
  if (!result) return;
  result.textContent = 'Results for: ' + typed;
})();
