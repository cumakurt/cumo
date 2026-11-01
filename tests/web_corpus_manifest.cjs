// SPDX-License-Identifier: AGPL-3.0-only
// Contract for the pinned modern-web fixture corpus and its offline builder.
// Builds into a temp dir, validates the manifest schema and content hashes,
// checks positive/negative family coverage, rejects credential-like markers,
// and asserts the builder never fetches and only reads tests/fixtures/web-corpus.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const corpusDir = path.join(root, 'tests', 'fixtures', 'web-corpus');
const manifestPath = path.join(corpusDir, 'manifest.json');
const builderPath = path.join(root, 'tools', 'build-web-corpus-fixtures.cjs');

function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function isPlaceholderValue(value) {
  return /^(?:|PLACEHOLDER|SAMPLE|SYNTHETIC(?:_SAMPLE)?|EXAMPLE|CHANGEME|REDACTED|DUMMY|XXX+|TODO|YOUR_[A-Z0-9_]+|<[A-Z0-9_-]+>)$/i.test(value);
}

function findCredentialMarkers(text, label) {
  const hits = [];
  const pattern = /(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?token)\s*[=:]\s*["']?([^\s"'`;,&]{6,})/gi;
  let match;
  while ((match = pattern.exec(text)) !== null) {
    const value = match[1].replace(/["']+$/, '');
    if (!isPlaceholderValue(value)) {
      hits.push(label + ': ' + match[0]);
    }
  }
  return hits;
}

// (e) Offline guarantee: the builder must not fetch or shell out, and must
// read only the checked-in corpus.
const builderSource = fs.readFileSync(builderPath, 'utf8');
for (const forbidden of [
  'fetch(',
  'XMLHttpRequest',
  'require("node:http")',
  "require('node:http')",
  'require("node:https")',
  "require('node:https')",
  'require("node:net")',
  "require('node:net')",
  'require("node:dgram")',
  "require('node:dgram')",
  'require("node:child_process")',
  "require('node:child_process')",
  'curl ',
  'wget ',
  'npm install',
  'npm ci',
  'http://',
  'https://',
]) {
  assert.ok(!builderSource.includes(forbidden), 'builder must not use ' + JSON.stringify(forbidden.trim()));
}
assert.ok(
  builderSource.includes("path.resolve(__dirname, '../tests/fixtures/web-corpus')"),
  'builder must read only tests/fixtures/web-corpus as its source root'
);
assert.ok(builderSource.includes('refusing to write outside the output directory'), 'builder must refuse writes outside the output directory');

// (a) Build the corpus into a temp directory.
const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cumo-web-corpus-'));
const built = spawnSync(process.execPath, [builderPath, outDir], { encoding: 'utf8' });
assert.equal(built.status, 0, `builder failed\nstdout:\n${built.stdout}\nstderr:\n${built.stderr}`);

const corpusJsonPath = path.join(outDir, 'corpus.json');
assert.ok(fs.existsSync(corpusJsonPath), 'builder must write corpus.json');
const corpus = JSON.parse(fs.readFileSync(corpusJsonPath, 'utf8'));
assert.equal(corpus.schema, 'cumo.web_corpus_build/1');
assert.equal(corpus.source, 'tests/fixtures/web-corpus');

// (b) Manifest schema, file existence and SHA-256 integrity.
assert.ok(fs.existsSync(manifestPath), 'corpus manifest must exist');
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
assert.equal(manifest.schema, 'cumo.web_corpus/1');
assert.ok(Number.isInteger(manifest.corpus_version) && manifest.corpus_version >= 1, 'corpus_version must be a positive integer');
assert.ok(Array.isArray(manifest.cases) && manifest.cases.length >= 12, 'corpus must publish at least 12 cases');

const seenIds = new Set();
const polarityByFamily = new Map();
const polarityByTopic = new Map();
const credentialHits = [];

function recordPolarity(map, key, polarity) {
  if (!map.has(key)) map.set(key, new Set());
  map.get(key).add(polarity);
}

for (const entry of manifest.cases) {
  assert.equal(typeof entry.id, 'string');
  assert.ok(entry.id.length > 0, 'case id must be non-empty');
  assert.ok(!seenIds.has(entry.id), 'case ids must be unique: ' + entry.id);
  seenIds.add(entry.id);
  assert.ok(/^(?:WSTG-[A-Z0-9-]+)$/.test(entry.family), 'case ' + entry.id + ' must name a WSTG family');
  assert.ok(typeof entry.topic === 'string' && entry.topic.length > 0, 'case ' + entry.id + ' must name a topic');
  assert.ok(entry.polarity === 'positive' || entry.polarity === 'negative', 'case ' + entry.id + ' polarity must be positive or negative');
  assert.ok(typeof entry.expected === 'string' && entry.expected.length > 0, 'case ' + entry.id + ' must declare an expected observation');
  assert.ok(Array.isArray(entry.files) && entry.files.length > 0, 'case ' + entry.id + ' must list files');
  recordPolarity(polarityByFamily, entry.family, entry.polarity);
  recordPolarity(polarityByTopic, entry.topic, entry.polarity);

  for (const name of entry.files) {
    assert.equal(typeof name, 'string');
    assert.ok(!name.includes('..') && !path.isAbsolute(name), 'case file names must stay inside the case directory');
    const rel = path.posix.join('cases', entry.id, name);
    const srcAbs = path.join(corpusDir, ...rel.split('/'));
    assert.ok(fs.existsSync(srcAbs), 'missing source case file: ' + rel);
    const srcBytes = fs.readFileSync(srcAbs);
    const builtAbs = path.join(outDir, ...rel.split('/'));
    assert.ok(fs.existsSync(builtAbs), 'missing built case file: ' + rel);
    const builtBytes = fs.readFileSync(builtAbs);
    assert.equal(sha256(builtBytes), sha256(srcBytes), 'built file must match source bytes: ' + rel);
    const record = (corpus.files || []).find((row) => row.path === rel);
    assert.ok(record, 'corpus.json must list ' + rel);
    assert.equal(record.sha256, sha256(srcBytes), 'corpus.json hash must match source: ' + rel);
    assert.equal(record.bytes, srcBytes.length);
    credentialHits.push(...findCredentialMarkers(srcBytes.toString('utf8'), rel));
    credentialHits.push(...findCredentialMarkers(builtBytes.toString('utf8'), 'built:' + rel));
  }
}

assert.equal(corpus.cases.length, manifest.cases.length, 'corpus.json must mirror every manifest case');
for (const builtCase of corpus.cases) {
  const sourceCase = manifest.cases.find((entry) => entry.id === builtCase.id);
  assert.ok(sourceCase, 'corpus.json case must exist in the manifest: ' + builtCase.id);
  assert.equal(builtCase.family, sourceCase.family);
  assert.equal(builtCase.polarity, sourceCase.polarity);
  assert.equal(builtCase.expected, sourceCase.expected);
  assert.equal(builtCase.files.length, sourceCase.files.length);
}

// Also scan the manifest itself for credential-like markers.
credentialHits.push(...findCredentialMarkers(JSON.stringify(manifest), 'manifest.json'));

// (c) At least one positive and one negative per claimed family and topic.
for (const [family, polarities] of polarityByFamily) {
  assert.ok(polarities.has('positive'), 'family ' + family + ' must include a positive case');
  assert.ok(polarities.has('negative'), 'family ' + family + ' must include a negative case');
}
for (const [topic, polarities] of polarityByTopic) {
  assert.ok(polarities.has('positive'), 'topic ' + topic + ' must include a positive case');
  assert.ok(polarities.has('negative'), 'topic ' + topic + ' must include a negative case');
}

const topics = [...polarityByTopic.keys()].sort();
const requiredTopics = [
  'client-storage',
  'cookie-policy',
  'cors-config',
  'csp-presence',
  'postmessage-origin',
  'reflected-markup',
  'robots-sitemap',
  'security-headers',
  'service-worker',
  'soft-404',
  'source-map',
  'sql-error-signature',
];
for (const topic of requiredTopics) {
  assert.ok(polarityByTopic.has(topic), 'corpus must cover topic ' + topic);
}

// (d) No credential-like markers with non-placeholder values.
assert.deepEqual(credentialHits, [], 'fixtures must not embed credential-like assignments');

// Extra builder contract: an empty or missing output argument fails cleanly.
const missingArg = spawnSync(process.execPath, [builderPath], { encoding: 'utf8' });
assert.notEqual(missingArg.status, 0, 'builder must require an output directory argument');

fs.rmSync(outDir, { recursive: true, force: true });

console.log(
  'Web corpus manifest contracts passed: ' +
    manifest.cases.length +
    ' cases across ' +
    polarityByFamily.size +
    ' WSTG families and topics [' +
    topics.join(', ') +
    '], SHA-256 integrity, positive/negative coverage, no credential-like markers, offline builder restricted to tests/fixtures/web-corpus.'
);