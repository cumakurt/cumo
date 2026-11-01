// SPDX-License-Identifier: AGPL-3.0-only
// Contract for tools/validate.sh: summary/exit lines and offline self-containment.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const script = path.join(root, 'tools', 'validate.sh');
const source = fs.readFileSync(script, 'utf8');

assert.ok(source.startsWith('#!/usr/bin/env bash'), 'validate.sh must be a bash script');
assert.ok(/^set -euo pipefail$/m.test(source), 'validate.sh must use set -euo pipefail');

for (const forbidden of [
  'curl ',
  'wget ',
  'npm install',
  'npm ci',
  'yarn ',
  'pip install',
  'git clone',
  'ssh ',
  'nc ',
  'openssl s_client',
]) {
  assert.ok(!source.includes(forbidden), `validate.sh must not invoke ${JSON.stringify(forbidden.trim())}`);
}
const body = source.split('\n').slice(1).join('\n');
for (const outside of ['$HOME', '~/', '/etc/', '/proc/', '/sys/', '/var/', '/usr/', '/root/']) {
  assert.ok(!body.includes(outside), `validate.sh must not reference outside-repo path ${outside}`);
}
assert.ok(!source.includes('../'), 'validate.sh must not use parent-relative paths');

const fastEnv = {
  ...process.env,
  VALIDATE_SKIP_CARGO: '1',
  VALIDATE_SKIP_CLIPPY: '1',
  VALIDATE_SKIP_NODE: '1',
  VALIDATE_SKIP_WEB_FIXTURES: '1',
};
delete fastEnv.CUMO_WEB_FRAMEWORK_FIXTURES;
delete fastEnv.VALIDATE_FORCE_FAIL;

function contractLines(output) {
  const lines = output.split('\n').filter((line) => line.length > 0);
  return {
    ok: lines.filter((line) => line === 'VALIDATE_OK').length,
    failed: lines.filter((line) => line === 'VALIDATE_FAILED').length,
    last: lines.at(-1) ?? '',
  };
}

const pass = spawnSync('bash', [script], { cwd: root, env: fastEnv, encoding: 'utf8' });
assert.equal(pass.status, 0, `expected success\nstdout:\n${pass.stdout}\nstderr:\n${pass.stderr}`);
const passContract = contractLines(pass.stdout);
assert.equal(passContract.ok, 1, 'success run must print exactly one VALIDATE_OK');
assert.equal(passContract.failed, 0, 'success run must not print VALIDATE_FAILED');
assert.equal(passContract.last, 'VALIDATE_OK', 'VALIDATE_OK must be the final line');
assert.match(pass.stdout, /\[validate\]/, 'success run must print per-step summary lines');

const fail = spawnSync('bash', [script], {
  cwd: root,
  env: { ...fastEnv, VALIDATE_FORCE_FAIL: 'poc-rules' },
  encoding: 'utf8',
});
assert.notEqual(fail.status, 0, `expected forced failure\nstdout:\n${fail.stdout}\nstderr:\n${fail.stderr}`);
const failContract = contractLines(fail.stdout);
assert.equal(failContract.failed, 1, 'failure run must print exactly one VALIDATE_FAILED');
assert.equal(failContract.ok, 0, 'failure run must not print VALIDATE_OK');
assert.equal(failContract.last, 'VALIDATE_FAILED', 'VALIDATE_FAILED must be the final line');
assert.match(fail.stdout, /poc-rules\s+FAIL/, 'forced step must report its summary line');

console.log('Validation runner contracts passed: VALIDATE_OK/VALIDATE_FAILED exit summary, skip/force-fail injection and offline self-containment (no curl/wget/npm-install, no outside-repo reads).');