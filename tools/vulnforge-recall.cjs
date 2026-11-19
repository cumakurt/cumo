#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// VulnForge recall report: compare one Cumo workspace export with the lab's
// machine-readable ground truth.
//
// The scorer is deliberately read-only and offline: it never contacts the lab,
// the scanner or any network. Both inputs are operator-supplied files, so the
// numbers cannot be produced without a real scan and a real truth document.
//
// Usage:
//   node tools/vulnforge-recall.cjs --truth lab/truth/vulns.json \
//     --export cumo-export.json [--out report.json] [--verbose]
//
// A truth record is only counted as detected when the finding refers to the
// same path AND belongs to a family that can legitimately answer that
// vulnerability class. A header-policy observation on a SQL injection path is
// therefore not a detection.
'use strict';
const fs = require('node:fs');
const path = require('node:path');

const MAX_BYTES = 64 * 1024 * 1024;

function fail(message, code = 2) {
  process.stderr.write(`vulnforge-recall: ${message}\n`);
  process.exit(code);
}

function readJson(file, label) {
  if (!file) fail(`${label} path is required`);
  const resolved = path.resolve(file);
  const stat = fs.statSync(resolved, { throwIfNoEntry: false });
  if (!stat || !stat.isFile()) fail(`${label} is not a file: ${file}`);
  if (stat.size > MAX_BYTES) fail(`${label} exceeds ${MAX_BYTES} bytes: ${file}`);
  try {
    return JSON.parse(fs.readFileSync(resolved, 'utf8'));
  } catch (error) {
    fail(`${label} is not valid JSON: ${error.message}`);
  }
}

// Finding families the native engine can produce, keyed by finding_type.
// Anything not listed here is treated as unable to answer a vulnerability class.
const TYPE_FAMILIES = {
  web_sql_error_signature: 'sql',
  web_sql_differential: 'sql',
  web_reflected_markup: 'xss',
  web_xss_execution: 'xss',
  web_stored_xss: 'xss',
  web_traversal_signature: 'traversal',
  web_template_evaluated: 'template',
  web_nosql_error_signature: 'nosql',
  web_ssrf_fingerprint: 'ssrf',
  web_command_signature: 'command',
  web_ldap_signature: 'ldap',
  web_xpath_signature: 'xpath',
  web_xxe_expansion: 'xxe',
  web_crlf_injection: 'crlf',
  web_open_redirect: 'redirect',
  web_sensitive_discovery: 'sensitive',
  web_policy_indicator: 'policy',
  exposure_observation: 'policy',
  web_authorization_expectation: 'authorization',
  web_bfla_expectation: 'authorization',
};

// Ground-truth types whose answer requires POST bodies, JSON, multipart or a
// credential/session the launcher does not create. They are reported separately
// so a transport gap is never confused with a missing detector.
const BODY_ONLY_LOCATIONS = new Set(['body', 'json', 'multipart', 'cookie']);
const AUTH_TYPES = new Set([
  'bola',
  'bfla',
  'mass-assignment',
  'jwt-none-alg',
  'broken-authentication',
  'auth-bypass',
  'session-fixation',
  'user-enumeration',
  'insufficient-logout',
  'missing-token',
  'idor',
  'scope-escalation',
  'saml-unsigned',
  'missing-state',
  'missing-pkce',
  'implicit-flow',
  'open-redirect-uri',
]);

// Which Cumo families can legitimately answer a truth type.
const TYPE_FAMILIES_FOR_TRUTH = {
  'error-based': ['sql'],
  'union-based': ['sql'],
  'boolean-blind': ['sql'],
  'time-based-blind': ['sql'],
  'order-by-injection': ['sql'],
  'second-order': ['sql'],
  'header-injection': ['sql'],
  reflected: ['xss'],
  stored: ['xss'],
  dom: ['xss'],
  'os-command': ['command'],
  'blind-time': ['command'],
  'path-traversal': ['traversal'],
  ssti: ['template'],
  'el-injection': ['template'],
  'nosql-injection': ['nosql'],
  ssrf: ['ssrf'],
  'ssrf-blind': ['ssrf'],
  ldap: ['ldap'],
  xpath: ['xpath'],
  xxe: ['xxe'],
  'open-redirect': ['redirect'],
  'cors-wildcard': ['policy'],
  'cors-misconfig': ['policy'],
  'verbose-error': ['policy'],
  'info-disclosure': ['policy'],
  'robots-disclosure': ['sensitive', 'policy'],
  'source-map-exposure': ['sensitive'],
  'hardcoded-secret': ['sensitive'],
  'soft-404': ['sensitive'],
  'backup-file': ['sensitive'],
  'vcs-exposure': ['sensitive'],
  'directory-listing': ['sensitive'],
  'banner-disclosure': ['policy'],
  'cms-version-disclosure': ['sensitive', 'policy'],
  'actuator-exposure': ['sensitive', 'policy'],
  'debug-console': ['sensitive', 'policy'],
  'insecure-cookie': ['policy'],
  'weak-crypto': ['policy'],
  'weak-password-hash': ['policy'],
  'missing-rate-limit': ['policy'],
  'api-key-in-url': ['policy', 'sensitive'],
  'excessive-data-exposure': ['policy'],
  'prototype-pollution': ['nosql'],
  'insecure-deserialization': ['xxe'],
  'debug.console': ['policy'],
  'default-credentials': ['authorization'],
  // Classes with no first-party detector: the report must say so explicitly
  // instead of silently counting them as misses of an existing family.
  'auth-bypass': ['authorization'],
  bfla: ['authorization'],
  bola: ['authorization'],
  'broken-authentication': ['authorization'],
  idor: ['authorization'],
  'jwt-none-alg': ['authorization'],
  'missing-token': ['authorization'],
  'session-fixation': ['authorization'],
  'user-enumeration': ['authorization'],
  'insufficient-logout': ['authorization'],
  'scope-escalation': ['authorization'],
  'saml-unsigned': ['authorization'],
  'missing-state': ['redirect'],
  'missing-pkce': ['authorization'],
  'implicit-flow': ['redirect'],
  'open-redirect-uri': ['redirect'],
  'unsafe-yaml': ['xxe'],
  'unrestricted-upload': ['sensitive'],
  'jndi-lookup': ['ssrf'],
  'introspection-enabled': [],
  'field-suggestion': [],
  'query-batching': [],
  'depth-dos': [],
  'hidden-panel': ['sensitive'],
  'infinite-pagination': [],
  'unbounded-pagination': [],
  'shadow-endpoint': ['sensitive'],
  'cswsh': ['policy'],
  'sse-data-leak': ['policy'],
  'otp-bruteforce': [],
  'race-condition': [],
  'negative-amount': [],
  redos: [],
  'weak-random': ['policy'],
  'outdated-component': ['sensitive'],
  'default-credentials': ['authorization'],
  logic: ['policy'],
  config: ['policy'],
  passive: ['policy'],
  sca: ['policy'],
};

function normalizePath(value) {
  if (!value) return null;
  let text = String(value).trim();
  if (!text) return null;
  if (/^https?:\/\//i.test(text)) {
    try {
      text = new URL(text).pathname;
    } catch {
      return null;
    }
  }
  text = text.split('#')[0].split('?')[0];
  if (!text.startsWith('/')) return null;
  if (text.length > 1 && text.endsWith('/') && !text.endsWith('//')) text = text.slice(0, -1);
  return text || '/';
}

function findingPath(finding) {
  const exchange = finding && typeof finding.http_exchange === 'object' ? finding.http_exchange : null;
  const fromExchange = normalizePath(exchange && exchange.path);
  if (fromExchange) return fromExchange;
  const evidence = String((finding && finding.evidence) || '');
  for (const token of evidence.split(/\s+/)) {
    if (!/^https?:\/\//i.test(token)) continue;
    const normalized = normalizePath(token.replace(/[,;)\]]+$/, ''));
    if (normalized) return normalized;
  }
  return null;
}

function tasksOf(value) {
  if (!value) return [];
  if (Array.isArray(value)) return value;
  if (Array.isArray(value.tasks)) return value.tasks;
  if (value.workspace && Array.isArray(value.workspace.tasks)) return value.workspace.tasks;
  return [];
}

// Every probe family row in the web-scan reports carries the path it assessed,
// including rows the scan could not confirm. Those rows are what makes a
// "family implemented but this instance missed" answer possible.
function probeRows(task) {
  const rows = [];
  for (const asset of task.assets || []) {
    for (const service of asset.services || []) {
      const fingerprint = service.fingerprint || {};
      for (const report of fingerprint.web_scans || []) {
        for (const [key, section] of Object.entries(report)) {
          if (!section || typeof section !== 'object' || !Array.isArray(section.rows)) continue;
          if (!['sql', 'sql_diff', 'markup', 'traversal', 'template', 'nosql', 'ssrf', 'command', 'ldap', 'xpath', 'crlf', 'redirect', 'verification'].includes(key)) continue;
          for (const row of section.rows) {
            if (row && row.path) rows.push({ family: key, path: row.path });
          }
        }
      }
    }
  }
  return rows;
}

function main() {
  const args = process.argv.slice(2);
  const option = name => {
    const index = args.indexOf(name);
    return index >= 0 ? args[index + 1] : null;
  };
  const verbose = args.includes('--verbose');
  const truthValue = readJson(option('--truth'), 'truth');
  const exportValue = readJson(option('--export'), 'export');
  if (!Array.isArray(truthValue)) fail('truth must be an array of vulnerability records');
  const tasks = tasksOf(exportValue);

  const detected = new Map(); // path -> [{family, rule, title, severity}]
  const probed = new Map(); // path -> Set(family)
  for (const task of tasks) {
    for (const finding of task.findings || []) {
      const location = findingPath(finding);
      if (!location) continue;
      const family = TYPE_FAMILIES[finding.finding_type] || 'other';
      if (!detected.has(location)) detected.set(location, []);
      detected.get(location).push({
        family,
        type: finding.finding_type,
        rule: finding.rule_id,
        title: finding.title,
        severity: finding.severity,
      });
    }
    for (const row of probeRows(task)) {
      const location = normalizePath(row.path);
      if (!location) continue;
      if (!probed.has(location)) probed.set(location, new Set());
      probed.get(location).add(row.family);
    }
  }

  const rows = truthValue.map(entry => {
    const location = normalizePath(entry.url);
    const familyNeeded = TYPE_FAMILIES_FOR_TRUTH[entry.type] || null;
    const findings = detected.get(location) || [];
    const families = new Set(findings.map(finding => finding.family));
    const reached = probed.get(location) || new Set();
    let status;
    if (familyNeeded && familyNeeded.some(family => families.has(family))) status = 'detected';
    else if (BODY_ONLY_LOCATIONS.has(entry.parameter_location)) status = 'not-reachable-request-body';
    else if (AUTH_TYPES.has(entry.type)) status = 'not-reachable-authentication';
    else if (!familyNeeded) status = 'no-comparable-family';
    else if (familyNeeded.some(family => reached.has(family))) status = 'family-ran-no-finding';
    else status = 'family-not-run';
    return {
      id: entry.id,
      type: entry.type,
      service: entry.service,
      url: entry.url,
      method: entry.method,
      parameter_location: entry.parameter_location,
      status,
      families: [...families].sort(),
    };
  });

  const counts = {};
  for (const row of rows) counts[row.status] = (counts[row.status] || 0) + 1;
  const byService = {};
  for (const row of rows) {
    const bucket = (byService[row.service] ||= { detected: 0, total: 0 });
    bucket.total += 1;
    if (row.status === 'detected') bucket.detected += 1;
  }
  const report = {
    truth_records: rows.length,
    detected: counts.detected || 0,
    recall: rows.length ? Number(((counts.detected || 0) / rows.length).toFixed(3)) : 0,
    counts,
    by_service: byService,
    rows,
  };
  const out = option('--out');
  if (out) fs.writeFileSync(path.resolve(out), `${JSON.stringify(report, null, 2)}\n`);
  process.stdout.write(
    `vulnforge-recall: ${report.detected}/${report.truth_records} detected (${report.recall})\n`
  );
  for (const [status, count] of Object.entries(counts).sort()) {
    process.stdout.write(`  ${status.padEnd(30)} ${count}\n`);
  }
  for (const [service, bucket] of Object.entries(byService).sort()) {
    process.stdout.write(`  ${service.padEnd(12)} ${bucket.detected}/${bucket.total}\n`);
  }
  if (verbose) {
    for (const row of rows) {
      process.stdout.write(`  ${row.status.padEnd(30)} ${row.id} ${row.method} ${row.url}\n`);
    }
  }
}

main();
