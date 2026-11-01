// SPDX-License-Identifier: AGPL-3.0-only
// Synthetic fixture: registers a service worker script (positive control).
if (navigator.serviceWorker) {
  navigator.serviceWorker.register('/sw.js').catch(function () {});
}
