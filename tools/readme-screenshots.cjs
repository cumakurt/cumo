// SPDX-License-Identifier: AGPL-3.0-only
// Capture README gallery screenshots from synthetic fixture data.
// Does not start scans or contact remote hosts. Serves local UI files only.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const root = path.resolve(__dirname, '..');
const outDir = path.join(root, 'docs', 'readme');
const fixture = JSON.parse(
  fs.readFileSync(path.join(outDir, 'synthetic-state.json'), 'utf8')
);
const playwrightPath =
  process.env.CUMO_PLAYWRIGHT_MODULE ||
  '/tmp/cumo-pw/node_modules/playwright-core';
const { chromium } = require(playwrightPath);

const mime = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.webp': 'image/webp',
  '.json': 'application/json',
  '.woff2': 'font/woff2',
};

function serveUi(req, res) {
  const url = new URL(req.url, 'http://127.0.0.1');
  const pathname = url.pathname;
  if (pathname === '/api/state' || pathname.startsWith('/api/state')) {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(fixture));
    return;
  }
  if (pathname.startsWith('/api/')) {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{}');
    return;
  }
  if (pathname === '/icon-catalog.js') {
    const brands = fs.readFileSync(path.join(root, 'ui/catalog/brands.json'), 'utf8');
    res.writeHead(200, { 'content-type': 'application/javascript' });
    res.end(`const technologyIconCatalog=${brands};`);
    return;
  }
  const relative = pathname === '/' ? 'index.html' : pathname.slice(1);
  const file = path.join(root, 'ui', relative);
  if (!file.startsWith(path.join(root, 'ui')) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
    res.writeHead(404).end('missing');
    return;
  }
  res.writeHead(200, { 'content-type': mime[path.extname(file)] || 'application/octet-stream' });
  fs.createReadStream(file).pipe(res);
}

async function capture(page, name, hash, waitText) {
  await page.goto(`http://127.0.0.1:${page.port}/#${hash}`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { name: waitText, exact: true }).waitFor({ timeout: 15000 });
  await page.waitForTimeout(350);
  const target = path.join(outDir, `${name}.png`);
  await page.screenshot({ path: target, fullPage: true });
  console.log('wrote', path.relative(root, target));
}

(async () => {
  fs.mkdirSync(outDir, { recursive: true });
  const server = http.createServer(serveUi);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;

  const browser = await chromium.launch({
    executablePath: process.env.CUMO_CHROMIUM || '/usr/bin/chromium',
    headless: true,
    chromiumSandbox: true,
  });
  try {
    const page = await browser.newPage({
      viewport: { width: 1440, height: 960 },
      deviceScaleFactor: 1,
    });
    page.port = port;
    page.on('pageerror', (error) => console.error('pageerror', error.message));

    await capture(page, 'overview', 'overview', 'Operation overview');
    await capture(page, 'tasks', 'tasks', 'Scan tasks');
    await capture(page, 'assets', 'assets', 'Asset inventory');
    await capture(page, 'findings', 'findings', 'Findings & exposure');
    await capture(page, 'web-scan', 'web-scan', 'Web scan');
    await capture(page, 'web-security', 'web-security', 'Web security');
    await capture(page, 'smb-scan', 'smb-scan', 'SMB scan');
    await capture(page, 'reports', 'reports', 'Reports & exports');

    fixture.settings.theme = 'dark';
    await page.reload();
    await capture(page, 'overview-dark', 'overview', 'Operation overview');

    fixture.settings.theme = 'light';
    fixture.settings.language = 'tr';
    await page.reload();
    await capture(page, 'overview-tr', 'overview', 'Operasyon özeti');
  } finally {
    await browser.close();
    server.close();
  }
  console.log('README screenshots ready in docs/readme/');
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
