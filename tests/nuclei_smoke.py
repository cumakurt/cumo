#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Validate the real Nuclei CLI offline; --loopback adds a synthetic HTTP fixture.
No public or lab targets are contacted. Does not install or modify global settings.
"""
import argparse
import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading

parser = argparse.ArgumentParser()
parser.add_argument('engine', type=Path)
parser.add_argument('--loopback', action='store_true')
args = parser.parse_args()
engine = str(args.engine.resolve())
with tempfile.TemporaryDirectory(prefix='cumo-nuclei-smoke-') as directory:
    root = Path(directory)
    config = root / 'config.yaml'
    config.write_text('{}\n')
    template = root / 'fixture.yaml'
    template.write_text('''id: cumo-local-fixture
info:
  name: Cumo synthetic fixture
  author: cumo
  severity: info
http:
  - method: GET
    path:
      - '{{BaseURL}}/cumo-fixture'
    matchers:
      - type: word
        words:
          - cumo-local-fixture-only
''')
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': directory,
           'XDG_CONFIG_HOME': directory, 'DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD': 'true'}
    base = [engine, '-config', str(config), '-t', str(template), '-duc', '-ni', '-nc']
    help_result = subprocess.run([engine, '-h'], env=env, cwd=directory, text=True, capture_output=True, timeout=20, check=True)
    for flag in ['-jsonl', '-omit-raw', '-omit-template', '-disable-redirects', '-stats-json', '-no-stdin', '-system-chrome', '-dast', '-disable-unsigned-templates']:
        assert flag in help_result.stdout, flag
    validated = subprocess.run(base + ['-validate'], env=env, cwd=directory, text=True, capture_output=True, timeout=30)
    assert validated.returncode == 0, validated.stderr
    assert 'All templates validated successfully' in validated.stdout + validated.stderr
    print('Real Nuclei CLI and fixture validation passed; no target scan performed.')
    if args.loopback:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'cumo-local-fixture-only' if self.path == '/cumo-fixture' else b'fixture')
            def log_message(self, *unused):
                pass
        try:
            server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        except PermissionError as error:
            raise SystemExit(f'LOOPBACK BLOCKED: {error}')
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = subprocess.run(base + ['-u', f'http://127.0.0.1:{server.server_port}', '-jsonl', '-or', '-ot', '-dr', '-stats', '-sj', '-si', '1', '-type', 'http,ssl', '-no-stdin'], env=env, cwd=directory, text=True, capture_output=True, timeout=45)
            assert result.returncode == 0, result.stderr
            records = [json.loads(line) for line in result.stdout.splitlines() if line.startswith('{')]
            assert any(r.get('template-id') == 'cumo-local-fixture' and r.get('matcher-status') is True for r in records)
            assert all('response' not in r and 'request' not in r for r in records)
            print('Actual Nuclei loopback match and raw-response omission passed.')
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
