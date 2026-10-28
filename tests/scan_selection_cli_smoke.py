# SPDX-License-Identifier: AGPL-3.0-only
"""Default profile API round trip in stdio mode; no scan workers or target traffic."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
binary = Path(os.environ.get('CUMO_TEST_BINARY', root / 'target/release/cumo')).resolve()
source = (root / 'ui/app.js').read_text()
tcp = re.search(r"const presets=\{Default:'([^']+)'", source).group(1)
udp = re.search(r"const DEFAULT_UDP_PORTS='([^']+)'", source).group(1)
with tempfile.TemporaryDirectory(prefix='cumo-profile-api-') as directory:
    def start():
        return subprocess.Popen([str(binary), '--data-dir', directory, '--stdio'],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)

    process = start()

    def request(method, path, body=None, success=True):
        process.stdin.write(json.dumps({'method': method, 'path': path, 'body': body}) + '\n')
        process.stdin.flush()
        response = json.loads(process.stdout.readline())
        assert response['ok'] is success, response
        return response['result'] if success else response['error']

    def close():
        process.stdin.close()
        process.wait(timeout=10)
        assert process.returncode == 0, process.stderr.read()

    try:
        body = {'name': 'Default profile fixture', 'targets': '192.0.2.1', 'ports': tcp,
                'nuclei': False, 'assessments': False,
                'advanced': {'tcp': True, 'udp': True, 'udp_ports': udp, 'host_liveness': False}}
        preview = request('POST', '/api/scan/preview', body)
        assert preview['progress_units'] == 1064, preview
        assert preview['resolved'] is False and preview['queued'] is False
        assert request('GET', '/api/state')['tasks'] == []
        task = request('POST', '/api/tasks', body)
        saved = request('GET', '/api/state')['tasks'][0]
        assert saved['ports'] == tcp and saved['advanced']['udp_ports'] == udp
        assert saved['advanced']['tcp'] and saved['advanced']['udp']
        assert saved['deep_analysis'] is True
        # Unsupported off switches cannot alter the backend identification invariant.
        for field in ['http_detection', 'https_detection', 'rdp_detection', 'vnc_detection']:
            error = request('POST', '/api/tasks', {**body, 'advanced': {**body['advanced'], field: False}}, False)
            assert 'unknown field' in error, error
        incompatible = {**body['advanced'], 'tcp': False, 'extended_checks': True, 'discovery_profile': 'etcd'}
        assert 'TCP' in request('POST', '/api/scan/preview', {**body, 'advanced': incompatible}, False)
        error = request('POST', '/api/tasks', {**body, 'ad_discovery': True,
                                             'advanced': {**body['advanced'], 'host_liveness': True}}, False)
        assert 'host-liveness' in error, error
        close()
        process = start()
        restored = request('GET', '/api/state')['tasks'][0]
        assert restored['id'] == task['id'] and restored['advanced'] == saved['advanced']
        assert restored['ports'] == tcp
        print('Default profile CLI passed: 1000 TCP + 64 UDP preview/enqueue, backend conflict rejection, immutable detection and restart persistence; no workers.')
    finally:
        if process.poll() is None:
            close()
