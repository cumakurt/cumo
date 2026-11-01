// SPDX-License-Identifier: AGPL-3.0-only
// Synthetic fixture: query parameter is written as markup (positive control).
(function () {
  var params = new URLSearchParams(location.search);
  var typed = params.get('q') || '';
  var result = document.getElementById('result');
  if (!result) return;
  // Deliberately unsafe reflection for the positive corpus case.
  result.innerHTML = '<p>Results for: ' + typed + '</p>';
})();
