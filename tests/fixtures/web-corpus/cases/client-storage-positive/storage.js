// SPDX-License-Identifier: AGPL-3.0-only
// Synthetic fixture: a session-like key is written to localStorage.
(function () {
  try {
    localStorage.setItem('fixture_session_marker', 'SYNTHETIC_SAMPLE');
  } catch (err) {
    // Storage may be unavailable in the fixture harness.
  }
})();
