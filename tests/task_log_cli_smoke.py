# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the compiled task-log API through stdio without starting scan workers."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

binary = Path(os.environ.get('CUMO_TEST_BINARY', str(Path(__file__).resolve().parents[1] / 'target/release/cumo'))).resolve()
with tempfile.TemporaryDirectory(prefix='cumo-task-log-cli-') as directory:
    process = subprocess.Popen([str(binary), '--data-dir', directory, '--stdio'],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True)
    def request(method, path, body=None):
        process.stdin.write(json.dumps({'method': method, 'path': path, 'body': body}) + '\n')
        process.stdin.flush()
        result = json.loads(process.stdout.readline())
        assert result['ok'], result
        return result['result']
    try:
        task = request('POST', '/api/tasks', {'name': 'Log smoke', 'targets': '127.0.0.1', 'ports': '80', 'nuclei': False})
        route = f"/api/tasks/{task['id']}/logs"
        first = request('GET', route)
        assert first['task']['status'] == 'queued'
        assert len(first['entries']) == 1 and first['reset'] is True
        cursor = f"{route}?after={first['cursor']}&generation={first['generation']}"
        assert request('GET', cursor)['entries'] == []
        request('POST', f"/api/tasks/{task['id']}/stop", {})
        stopped = request('GET', cursor)
        assert stopped['task']['status'] == 'stopped' and len(stopped['entries']) == 1
        assert stopped['reset'] is False
    finally:
        process.stdin.close()
        process.wait(timeout=10)
        assert process.returncode == 0, process.stderr.read()
print('Task-log release smoke passed: creation, incremental polling and stop event; no network scans started.')
