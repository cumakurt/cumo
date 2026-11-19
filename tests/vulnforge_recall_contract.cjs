// SPDX-License-Identifier: AGPL-3.0-only
// Offline contract for tools/vulnforge-recall.cjs.
//
// The scorer decides whether a vulnerability was detected, so its matching rules
// are part of the measurement. These cases pin the four statuses that matter:
// a matching family on the same path is a detection, a different family on the
// same path is not, a request-body-only record is a transport gap and a
// credential-bound record is an authentication gap.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const root = path.resolve(__dirname, '..');
const tool = path.join(root, 'tools', 'vulnforge-recall.cjs');
const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'cumo-vulnforge-'));
const truthPath = path.join(directory, 'truth.json');
const exportPath = path.join(directory, 'export.json');
const outPath = path.join(directory, 'report.json');

const truth = [
  { id: 'SQLI-001', type: 'error-based', service: 'php-web', url: '/php/sqli/products.php', method: 'GET', parameter_location: 'query' },
  { id: 'XSS-001', type: 'reflected', service: 'php-web', url: '/php/xss/reflected.php', method: 'GET', parameter_location: 'query' },
  { id: 'SQLI-006', type: 'second-order', service: 'php-web', url: '/php/sqli/second_order.php', method: 'POST', parameter_location: 'body' },
  { id: 'API-001', type: 'bola', service: 'node-api', url: '/api/v1/orders/3', method: 'GET', parameter_location: 'path' },
  { id: 'CMDI-001', type: 'os-command', service: 'php-web', url: '/php/cmdi/ping.php', method: 'GET', parameter_location: 'query' },
];

const exportValue = {
  tasks: [
    {
      findings: [
        { finding_type: 'web_sql_error_signature', severity: 'medium', rule_id: 'web-sql-error-signature-1', title: 'SQL error signature', evidence: 'GET http://127.0.0.1:18000/php/sqli/products.php?id=1', http_exchange: { method: 'GET', path: '/php/sqli/products.php?id=1' } },
        // Same path as the reflected XSS record, but a header-policy observation
        // cannot answer that class and must not be counted as a detection.
        { finding_type: 'web_policy_indicator', severity: 'low', rule_id: 'web-native-http-cookie-policy-1', title: 'Cookie policy', evidence: 'http://127.0.0.1:18000/php/xss/reflected.php' },
        // A confirmed command injection is reported at another path and must not
        // satisfy the CMDI record.
        { finding_type: 'web_command_signature', severity: 'high', rule_id: 'web-command-signature-1', title: 'Command signature', evidence: 'http://127.0.0.1:18000/php/other/ping.php' },
      ],
      assets: [
        {
          services: [
            {
              fingerprint: {
                web_scans: [
                  {
                    sql: { rows: [{ path: '/php/sqli/products.php' }] },
                    markup: { rows: [{ path: '/php/cmdi/ping.php' }] },
                    command: { rows: [{ path: '/php/cmdi/ping.php' }] },
                  },
                ],
              },
            },
          ],
        },
      ],
    },
  ],
};

fs.writeFileSync(truthPath, JSON.stringify(truth));
fs.writeFileSync(exportPath, JSON.stringify(exportValue));
const run = spawnSync(process.execPath, [tool, '--truth', truthPath, '--export', exportPath, '--out', outPath], { encoding: 'utf8' });
assert.equal(run.status, 0, run.stderr);
const report = JSON.parse(fs.readFileSync(outPath, 'utf8'));
const status = id => report.rows.find(row => row.id === id).status;
assert.equal(status('SQLI-001'), 'detected');
assert.equal(status('XSS-001'), 'family-not-run');
assert.equal(status('SQLI-006'), 'not-reachable-request-body');
assert.equal(status('API-001'), 'not-reachable-authentication');
assert.equal(status('CMDI-001'), 'family-ran-no-finding');
assert.equal(report.detected, 1);
assert.equal(report.truth_records, 5);
assert.equal(report.recall, 0.2);
assert.equal(report.by_service['php-web'].detected, 1);

// A missing or malformed input must fail loudly instead of printing zero recall.
const missing = spawnSync(process.execPath, [tool, '--truth', truthPath], { encoding: 'utf8' });
assert.equal(missing.status, 2);
assert.match(missing.stderr, /export path is required/);

process.stdout.write('VulnForge recall contract passed: family-aware matching, transport and authentication gaps.\n');
