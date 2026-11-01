# SPDX-License-Identifier: AGPL-3.0-only
"""Native engine configuration round trip; stdio never starts scan workers."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
binary = Path(os.environ.get('CUMO_TEST_BINARY', root / 'target/release/cumo')).resolve()
with tempfile.TemporaryDirectory(prefix='cumo-web-engine-cli-') as directory:
    def start():
        return subprocess.Popen([str(binary), '--stdio', '--data-dir', directory],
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
        config = {'enabled': True, 'max_pages': 8, 'max_requests': 16,
                  'max_depth': 1, 'max_bytes': 262144, 'max_seconds': 10,
                  'discover_robots':True,'discover_sitemap':True,'soft404_checks':True,
                  'allow_paths':['/robots.txt','/sitemap.xml','/app'],'deny_paths':['/app/private'],'redact_path_keys':['ticket'],'redact_identifiers':True,
                  'max_query_variants':2,'max_template_variants':3,'max_retries':1,'resume':None,'api_catalogs':[],'api_get_discovery':False,'api_get_paths':[],'max_api_operations':64,'browser':{'enabled':False,'max_states':4,'max_interactions':4,'max_events':128,'settle_ms':300,'max_resource_bytes':262144,'max_memory_mib':1536,'max_cpu_seconds':10}}
        contract = request('POST','/api/native/web-api/preview',{'format':'openapi','path':'/app/openapi.json','document':json.dumps({'openapi':'3.1.0','paths':{'/app/users/{id}':{'get':{'parameters':[{'name':'id','in':'path','required':True,'schema':{'type':'integer','example':712345}}]},'post':{}}}})})
        assert contract['network_requests']==0 and not contract['task_created']
        assert len(contract['catalog']['operations'])==2 and '712345' not in json.dumps(contract)
        assert request('GET','/api/state')['tasks']==[]
        config['browser'].update(enabled=True,max_states=3,max_interactions=1,max_resource_bytes=1048576,max_cpu_seconds=8)
        config['max_bytes']=4194304
        config.update(api_catalogs=[contract['catalog']],api_get_discovery=True,api_get_paths=['/app/users/42'],max_api_operations=32)
        body = {'name': 'First-party web engine', 'targets': 'https://127.0.0.1/app/',
                'ports': '443', 'assessments': True, 'nuclei': False,
                'advanced': {'web_scanner': config}}
        preview = request('POST', '/api/scan/preview', body)
        assert not preview['queued'] and not preview['resolved']
        task = request('POST', '/api/tasks', body)
        saved = request('GET', '/api/state')['tasks'][0]
        assert saved['id'] == task['id'] and saved['advanced']['web_scanner'] == config
        assert saved['nuclei'] is None and saved['advanced']['extended_checks'] is False
        assert 'vulnerability assessment' in request('POST', '/api/tasks', {**body, 'assessments': False}, False)
        assert 'TCP' in request('POST', '/api/tasks', {**body, 'advanced': {'tcp': False, 'web_scanner': config}}, False)
        for invalid in [{**config, 'max_pages': 33}, {**config, 'max_requests': 1}, {**config, 'max_query_variants': 9}, {**config, 'max_retries': 3}]:
            assert 'limits' in request('POST', '/api/scan/preview', {**body, 'advanced': {'web_scanner': invalid}}, False)
        assert 'unknown field' in request('POST', '/api/tasks', {**body, 'advanced': {'web_scanner': {**config, 'javascript': True}}}, False)
        assert 'Browser limits' in request('POST','/api/scan/preview',{**body,'advanced':{'web_scanner':{**config,'browser':{**config['browser'],'max_states':9}}}},False)
        workflow = json.loads(json.dumps(config))
        workflow['browser'].update(profile='workflow', max_states=32, max_interactions=32)
        workflow['max_requests'] = 256
        workflow_body = {**body, 'name': 'Workflow profile', 'advanced': {'web_scanner': workflow}}
        assert not request('POST', '/api/scan/preview', workflow_body)['resolved']
        workflow_id = request('POST', '/api/tasks', workflow_body)['id']
        for invalid in [
            {**workflow, 'max_requests': 257},
            {**workflow, 'browser': {**workflow['browser'], 'profile': 'bounded'}},
            {**workflow, 'browser': {**workflow['browser'], 'enabled': False}},
            {**workflow, 'browser': {**workflow['browser'], 'max_states': 33}},
        ]:
            request('POST', '/api/scan/preview', {**body, 'advanced': {'web_scanner': invalid}}, False)
        denied_robots={**config,'allow_paths':['/app']}
        assert 'API limits' in request('POST','/api/scan/preview',{**body,'advanced':{'web_scanner':{**config,'max_api_operations':129}}},False)
        assert 'robots.txt' in request('POST','/api/scan/preview',{**body,'advanced':{'web_scanner':denied_robots}},False)
        close()
        process = start()
        restored_tasks = request('GET', '/api/state')['tasks']
        restored = next(task for task in restored_tasks if task['id'] == saved['id'])
        workflow_restored = next(task for task in restored_tasks if task['id'] == workflow_id)
        assert workflow_restored['advanced']['web_scanner'] == workflow
        assert restored['advanced']['web_scanner'] == config and restored['nuclei'] is None
        print('Native web release smoke passed: Nuclei-off configuration, preview/enqueue/restart, offline API inventory/import + isolated browser configuration/budgets + metadata/query/path/redaction/retry persistence, strict limits and unsupported-capability rejection; no workers.')
    finally:
        if process.poll() is None:
            close()
