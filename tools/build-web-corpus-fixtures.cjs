// SPDX-License-Identifier: AGPL-3.0-only
// Deterministic offline builder for the pinned modern-web fixture corpus.
// Usage: node tools/build-web-corpus-fixtures.cjs <output-dir>
//
// Reads only tests/fixtures/web-corpus, copies its files into <output-dir>,
// and writes corpus.json with case metadata and SHA-256 content hashes.
// Never fetches, never executes fixture code, and never writes outside the
// requested output directory.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const sourceRoot = path.resolve(__dirname, '../tests/fixtures/web-corpus');
const manifestPath = path.join(sourceRoot, 'manifest.json');

function fail(message) {
  console.error('build-web-corpus-fixtures: ' + message);
  process.exit(1);
}

function resolveInside(root, relative) {
  const rootAbs = path.resolve(root);
  const abs = path.resolve(rootAbs, relative);
  if (abs !== rootAbs && !abs.startsWith(rootAbs + path.sep)) {
    fail('refusing to write outside the output directory: ' + relative);
  }
  return abs;
}

function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function listFiles(dir, prefix) {
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const files = [];
  for (const entry of entries) {
    const rel = prefix ? prefix + '/' + entry.name : entry.name;
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...listFiles(abs, rel));
    } else if (entry.isFile()) {
      files.push(rel);
    }
  }
  return files;
}

function main() {
  const outputArg = process.argv[2];
  if (!outputArg) {
    fail('output directory argument is required');
  }
  if (!fs.existsSync(manifestPath)) {
    fail('missing corpus manifest at tests/fixtures/web-corpus/manifest.json');
  }

  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  } catch (error) {
    fail('manifest.json is not valid JSON: ' + error.message);
  }
  if (!manifest || typeof manifest !== 'object' || !Array.isArray(manifest.cases)) {
    fail('manifest.json must contain a cases array');
  }

  const outRoot = path.resolve(outputArg);
  fs.mkdirSync(outRoot, { recursive: true, mode: 0o700 });

  // Validate case file lists before any write.
  const caseFileRecords = [];
  const seenPaths = new Set();
  for (const entry of manifest.cases) {
    if (!entry || typeof entry.id !== 'string' || !Array.isArray(entry.files)) {
      fail('every manifest case needs a string id and a files array');
    }
    const files = [];
    for (const name of entry.files) {
      if (typeof name !== 'string' || name.length === 0) {
        fail('case ' + entry.id + ' lists an empty file name');
      }
      if (name.includes('..') || path.isAbsolute(name)) {
        fail('case ' + entry.id + ' lists a path outside its case directory: ' + name);
      }
      const rel = 'cases/' + entry.id + '/' + name;
      const srcAbs = resolveInside(sourceRoot, rel);
      if (!fs.existsSync(srcAbs)) {
        fail('missing case file: ' + rel);
      }
      const bytes = fs.readFileSync(srcAbs);
      files.push({ path: rel, sha256: sha256(bytes), bytes: bytes.length });
      seenPaths.add(rel);
    }
    caseFileRecords.push({
      id: entry.id,
      family: entry.family,
      topic: entry.topic,
      polarity: entry.polarity,
      expected: entry.expected,
      files,
    });
  }

  // Copy every corpus file (manifest included) in stable path order.
  const sourceFiles = listFiles(sourceRoot, '');
  const fileRecords = [];
  for (const rel of sourceFiles) {
    const srcAbs = resolveInside(sourceRoot, rel);
    const bytes = fs.readFileSync(srcAbs);
    const dstAbs = resolveInside(outRoot, rel);
    fs.mkdirSync(path.dirname(dstAbs), { recursive: true, mode: 0o700 });
    fs.writeFileSync(dstAbs, bytes, { mode: 0o600 });
    fileRecords.push({ path: rel, sha256: sha256(bytes), bytes: bytes.length });
  }

  const corpus = {
    schema: 'cumo.web_corpus_build/1',
    corpus_version: manifest.corpus_version ?? 1,
    source: 'tests/fixtures/web-corpus',
    generator: 'tools/build-web-corpus-fixtures.cjs',
    case_count: caseFileRecords.length,
    file_count: fileRecords.length,
    cases: caseFileRecords,
    files: fileRecords,
  };
  const corpusPath = resolveInside(outRoot, 'corpus.json');
  fs.writeFileSync(corpusPath, JSON.stringify(corpus, null, 2) + '\n', { mode: 0o600 });
  console.log('web-corpus: ' + caseFileRecords.length + ' cases, ' + fileRecords.length + ' files -> ' + outRoot);
}

main();