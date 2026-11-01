// SPDX-License-Identifier: AGPL-3.0-only
// Offline contract tests for the M13 comparison harness. The harness must
// refuse to invent results and must never contact a network or scan a target.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { compare, normalizeFindings } = require('../tools/compare-scanners.cjs');

const script = path.resolve(__dirname, '../tools/compare-scanners.cjs');

function run(args, options = {}) {
  return spawnSync(process.execPath, [script, ...args], {
    encoding: 'utf8',
    timeout: 20000,
    ...options,
  });
}

function write(dir, name, value) {
  const file = path.join(dir, name);
  fs.writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value));
  return file;
}

function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cumo-compare-'));
  try {
    // Pure comparison: agreement counts and per-family breakdown.
    const left = normalizeFindings(
      [
        { family: 'reflected_markup', location: '/a', name: 'q', expected: 'positive' },
        { family: 'reflected_markup', location: '/b', name: 'q', expected: 'negative' },
        { family: 'sql_error_signature', location: '/c', name: 'q', expected: 'positive' },
      ],
      'left'
    );
    const right = normalizeFindings(
      [
        { family: 'reflected_markup', location: '/a', name: 'q' },
        { family: 'reflected_markup', location: '/b', name: 'q' },
      ],
      'right'
    );
    const metrics = compare(left, right);
    assert.equal(metrics.total.left, 3);
    assert.equal(metrics.total.right, 2);
    assert.equal(metrics.total.matched, 2);
    assert.equal(metrics.total.only_left, 1);
    assert.equal(metrics.total.only_right, 0);
    assert.equal(metrics.families.sql_error_signature.only_left, 1);
    // Recall/precision are computed only when every finding declares expected.
    assert.equal(metrics.corpus.positives, 2);
    assert.equal(metrics.corpus.negatives, 1);
    assert.equal(metrics.corpus.true_positives, 1);
    assert.equal(metrics.corpus.false_positives, 1);
    assert.equal(metrics.corpus.recall, 0.5);
    assert.equal(metrics.corpus.precision, 0.5);

    // Without declared expectations the ratios must stay explicitly unknown.
    const noExpected = compare(
      normalizeFindings([{ family: 'x', location: '/a', name: 'q' }], 'left'),
      normalizeFindings([], 'right')
    );
    assert.equal(noExpected.corpus, null);
    assert.match(noExpected.corpus_note, /not computed/);

    // End-to-end: real files, offline, deterministic.
    const leftFile = write(dir, 'left.json', [
      { family: 'reflected_markup', location: '/a', name: 'q', expected: 'positive' },
    ]);
    const rightFile = write(dir, 'right.json', [
      { family: 'reflected_markup', location: '/a', name: 'q' },
    ]);
    const ok = run(['--left', leftFile, '--right', rightFile]);
    assert.equal(ok.status, 0, ok.stderr);
    const report = JSON.parse(ok.stdout);
    assert.equal(report.version, 1);
    assert.equal(report.metrics.total.matched, 1);
    assert.equal(report.metrics.corpus.recall, 1);

    // Missing input is an explicit refusal, never a fabricated empty result.
    const missing = run(['--left', leftFile]);
    assert.equal(missing.status, 2);
    assert.match(`${missing.stdout}${missing.stderr}`, /right path is required|Usage/);

    const absent = run(['--left', path.join(dir, 'nope.json'), '--right', rightFile]);
    assert.equal(absent.status, 2);
    assert.match(absent.stderr, /not a file/);

    // Malformed and non-finding JSON are refused.
    const bad = write(dir, 'bad.json', '{not json');
    const badRun = run(['--left', bad, '--right', rightFile]);
    assert.equal(badRun.status, 2);
    assert.match(badRun.stderr, /not valid JSON/);
    const noFindings = write(dir, 'nofindings.json', { hello: 'world' });
    const noFindingsRun = run(['--left', noFindings, '--right', rightFile]);
    assert.equal(noFindingsRun.status, 2);
    assert.match(noFindingsRun.stderr, /findings/);

    // The harness must never reach for the network or a scanner binary.
    const source = fs.readFileSync(script, 'utf8');
    for (const forbidden of ['curl', 'wget', 'npm install', 'child_process', 'http://', 'https://', 'acunetix']) {
      assert.ok(!source.includes(forbidden), `harness must not reference ${forbidden}`);
    }
    assert.ok(!/require\(['"]node:http/.test(source));
    assert.ok(!/require\(['"]node:https/.test(source));

    process.stdout.write(
      'Compare-scanners contracts passed: agreement/recall metrics only with declared expectations, explicit refusals for missing/malformed input, deterministic offline output and no network or scanner invocation.\n'
    );
    return 0;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

process.exit(main());