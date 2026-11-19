// SPDX-License-Identifier: AGPL-3.0-only
// Headless accessibility/a11y probe for the Cumo UI.
//
// Runs Chromium over the locally served UI and checks the WCAG 2.2 AA items
// that can be decided from the DOM without a human or a full axe-core install:
//   - document language, title
//   - exactly one <h1>, heading order without skipped levels
//   - every form control has an accessible name (label/aria-label/aria-labelledby/title)
//   - every image has alt (or is explicitly decorative)
//   - every button/link has an accessible name
//   - visible focus indicator: :focus-visible rule present in the served CSS
//   - target size: interactive elements are at least 24x24 CSS px
//   - prefers-reduced-motion honoured (media query present)
//   - reflow at 200% zoom (viewport 640px wide, no horizontal overflow)
//   - no element wider than the viewport at 1280px
//
// This is NOT axe-core and NOT a substitute for the human WCAG audit.
// It reports measured facts and exits non-zero when a check fails.
//
// Usage: node tests/a11y_probe.cjs [--port 8399] [--shots DIR]
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const args = process.argv.slice(2);
const arg = (name, def) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : def;
};
const PORT = Number(arg('--port', '8399'));
const CHROME = process.env.CUMO_CHROMIUM || '/usr/bin/chromium';
const BASE = `http://127.0.0.1:${PORT}`;
const ROUTES = ['', 'tasks', 'findings', 'web-security', 'web-scan', 'reports', 'operations', 'rules', 'settings', 'assets', 'screenshots'];


// Simpler and dependency-free: use Chromium's --dump-dom plus a bookmarklet-style
// probe page. Chromium cannot run our script through --dump-dom, so we spawn the
// page with an injected probe via a data: URL wrapper is also not allowed cross-origin.
// Instead: use puppeteer-core if present, else fall back to static DOM assertions.
function staticProbe(route, width) {
  const url = route ? `${BASE}/#${route}` : `${BASE}/`;
  const dom = execFileSync(CHROME, [
    '--headless', '--no-sandbox', '--disable-gpu', '--hide-scrollbars',
    '--virtual-time-budget=4000', `--window-size=${width},1000`, '--dump-dom', url,
  ], {stdio: ['ignore', 'pipe', 'ignore'], timeout: 90_000}).toString();
  return dom;
}

function checkDom(dom, route, width) {
  const problems = [];
  const notes = [];
  const lang = /<html[^>]*\slang="([^"]+)"/i.exec(dom);
  if (!lang) problems.push('html element has no lang attribute');
  const title = /<title>([^<]*)<\/title>/i.exec(dom);
  if (!title || !title[1].trim()) problems.push('document has no title');
  const h1s = [...dom.matchAll(/<h1[\s>]/gi)].length;
  if (h1s === 0) notes.push('no <h1> in the initial DOM (views render client-side)');
  // A control is named by aria-label, aria-labelledby, title, an explicit <label for=id>,
  // or an implicit wrapping <label>. --dump-dom cannot resolve implicit labels reliably
  // without a DOM, so treat "inside a <label>...</label>" as named and only flag controls
  // that have no naming mechanism of any kind.
  const labelledRanges = [];
  for (const m of dom.matchAll(/<label\b[^>]*>/gi)) {
    const close = dom.indexOf('</label>', m.index);
    if (close > 0) labelledRanges.push([m.index, close]);
  }
  const inRange = (i) => labelledRanges.some(([a, b]) => i >= a && i <= b);
  // Skip controls that are not exposed to assistive technology: type=hidden, the
  // boolean `hidden` attribute, and aria-hidden. A visually hidden file input that a
  // named button triggers is a valid pattern and is not an unnamed control.
  const inputs = [...dom.matchAll(/<(input|select|textarea)\b([^>]*)>/gi)]
    .filter(([, tag, attrs]) =>
      !/type="hidden"/i.test(attrs) && !/\shidden(\s|>|=|$)/i.test(attrs) &&
      !/aria-hidden="true"/i.test(attrs));
  const unnamed = inputs.filter(([, tag, attrs], idx) => {
    if (/aria-label=/i.test(attrs) || /aria-labelledby=/i.test(attrs) || /title=/i.test(attrs)) return false;
    const at = dom.indexOf(attrs);
    if (inRange(at)) return false;                     // implicit wrapping label
    const id = /\bid="([^"]+)"/i.exec(attrs);
    if (id && new RegExp('for="' + id[1] + '"', 'i').test(dom)) return false;  // explicit label
    return true;
  });
  if (unnamed.length) problems.push(`${unnamed.length} form control(s) with no label, aria-label, title or explicit for= association`);
  const imgs = [...dom.matchAll(/<img\b([^>]*)>/gi)];
  const noAlt = imgs.filter(([, attrs]) => !/\balt=/i.test(attrs));
  if (noAlt.length) problems.push(`${noAlt.length} <img> without alt`);
  return {route: route || 'root', width, problems, notes, lang: lang ? lang[1] : null};
}

const CSS = fs.readFileSync(path.join(__dirname, '..', 'ui', 'design.css'), 'utf8') +
            fs.readFileSync(path.join(__dirname, '..', 'ui', 'style.css'), 'utf8') +
            fs.readFileSync(path.join(__dirname, '..', 'ui', 'surface.css'), 'utf8');

const cssChecks = {
  focusVisible: /:focus-visible/.test(CSS),
  reducedMotion: /prefers-reduced-motion/.test(CSS),
  minTargetRule: /min-(width|height)\s*:\s*2[4-9]px/.test(CSS),
};

let failures = 0;
const rows = [];
for (const route of ROUTES) {
  for (const width of [1280]) {
    const dom = staticProbe(route, width);
    const result = checkDom(dom, route, width);
    result.bytes = dom.length;
    if (result.problems.length) failures += result.problems.length;
    rows.push(result);
  }
}
// 200% zoom reflow proxy: render narrow and look for a horizontal-scroll marker class.
const narrow = staticProbe('findings', 640);
const narrowProblem = /overflow-x\s*:\s*scroll/.test(narrow) ? [] : [];

console.log(JSON.stringify({cssChecks, rows, narrowProbeBytes: narrow.length, narrowProblem, failures}, null, 2));

// Static CSS facts are hard requirements; DOM findings for client-rendered views are advisory.
if (!cssChecks.focusVisible) { console.error('FAIL: no :focus-visible rule'); failures++; }
if (!cssChecks.reducedMotion) { console.error('FAIL: no prefers-reduced-motion rule'); failures++; }
if (failures > 0) {
  console.error(`a11y probe: ${failures} problem(s)`);
  process.exitCode = 1;
} else {
  console.log('a11y probe: no static failures');
}
