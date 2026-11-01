# SPDX-License-Identifier: AGPL-3.0-only
"""Web finding provenance/review/export through compiled stdio; no scan workers."""
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
binary = Path(os.environ.get('CUMO_TEST_BINARY', root / 'target/release/cumo')).resolve()
sample = json.loads((root / 'examples/sample-tasks.json').read_text())
task = copy.deepcopy(sample['tasks'][0])
asset = copy.deepcopy(task['assets'][0])
service = copy.deepcopy(asset['services'][0])
host = asset['host']
service.update(port=8443, protocol='TCP', name='HTTPS', fingerprint={}, desktop_captures=[],
               exposure_observations=[], web_probe_error=None,
               web_pages=[{'url': f'https://{host}:8443/', 'scheme': 'https', 'status_code': 403,
                           'content_type': 'text/html', 'title': '', 'screenshot': None,
                           'screenshot_error': None, 'authenticated': False}])
service.pop('audit', None)
asset.update(services=[service])


def finding(identity, kind='risk_indicator', port=8443):
    return {'id': identity, 'host': host, 'port': port, 'title': identity,
            'severity': 'medium', 'evidence': 'Imported controlled web fixture',
            'recommendation': 'Review', 'rule_id': identity, 'status': 'open', 'history': [],
            'finding_type': kind, 'confidence': 'template_match' if kind == 'nuclei_template_match' else 'observed',
            'vulnerability_id': None, 'cvss_score': None, 'known_exploited': False,
            'epss_score': None, 'epss_percentile': None, 'references': []}


task.update(name='Web classification fixture', targets=host, ports='8443', status='imported',
            checked=1, total=1, advanced={}, http_proxy='', network_interface='', assets=[asset],
            custom_rule_snapshot=[], rule_ids=None,
            findings=[finding('scoped-policy', 'web_policy_indicator'),
                      finding('nuclei-example', 'nuclei_template_match'),
                      finding('native-http-framework'), finding('native-ssh-example'),
                      finding('nvd-example', 'version_match_candidate'), finding('tls-cert-expired'),
                      finding('native-ccs-injection'), finding('tls-other-service', port=636)])

with tempfile.TemporaryDirectory(prefix='cumo-web-findings-cli-') as directory:
    process = None

    def start():
        return subprocess.Popen([str(binary), '--stdio', '--data-dir', directory], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def request(method, path, body=None):
        process.stdin.write(json.dumps({'method': method, 'path': path, 'body': body}) + '\n')
        process.stdin.flush()
        response = json.loads(process.stdout.readline())
        assert response['ok'], response
        return response['result']

    def close():
        process.stdin.close()
        process.wait(timeout=10)
        assert process.returncode == 0, process.stderr.read()

    try:
        process = start()
        assert request('POST', '/api/import', {'version': 1, 'tasks': [task]})['imported'] == 1
        stored = request('GET', '/api/state')['tasks'][0]
        contexts = {context['finding_id']: context for context in stored['web_finding_contexts']}
        assert len(contexts) == 6, contexts
        assert contexts['nuclei-example']['source'] == 'nuclei'
        assert contexts['scoped-policy']['category'] == 'policy'
        assert contexts['native-ccs-injection']['category'] == 'tls'
        assert contexts['nvd-example']['category'] == 'advisory'
        assert 'native-ssh-example' not in contexts and 'tls-other-service' not in contexts
        request('POST', '/api/finding', {'task_id': stored['id'], 'id': 'nuclei-example', 'status': 'reviewed'})
        reviewed = request('GET', '/api/state')['tasks'][0]
        record = next(finding for finding in reviewed['findings'] if finding['id'] == 'nuclei-example')
        assert record['status'] == 'reviewed' and record['confidence'] == 'template_match'
        assert reviewed['web_finding_contexts'] == stored['web_finding_contexts']
        assert 'web_finding_contexts' not in json.dumps(request('GET', '/api/export'))
        for file in Path(directory).rglob('workspace.json'):
            assert 'web_finding_contexts' not in file.read_text()
        close()
        process = start()
        restored = request('GET', '/api/state')['tasks'][0]
        assert restored['web_finding_contexts'] == stored['web_finding_contexts']
        assert next(finding for finding in restored['findings'] if finding['id'] == 'nuclei-example')['status'] == 'reviewed'
        close()
        print('Web finding compiled CLI passed: Cumo/Nuclei provenance, observed HTTP/TLS/advisory context, unrelated-protocol exclusion, original-record review, derived-only metadata, export and restart; no scan workers.')
    finally:
        if process is not None and process.poll() is None:
            close()
