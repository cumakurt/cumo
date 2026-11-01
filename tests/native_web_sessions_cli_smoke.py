# SPDX-License-Identifier: AGPL-3.0-only
"""Compiled stdio API with a controlled loopback identity peer; no scan workers."""
import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
from urllib.parse import parse_qs

root = Path(__file__).resolve().parents[1]
binary = Path(os.environ.get('CUMO_TEST_BINARY', root / 'target/release/cumo')).resolve()
records = []
browser_posts = []
csrf_generation = 0
csrf_lock = threading.Lock()


class Identity(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        global csrf_generation
        authorization = self.headers.get('Authorization', '')
        cookie = self.headers.get('Cookie', '')
        records.append((self.path, authorization, cookie))
        if self.path == '/app/login':
            with csrf_lock:
                csrf_generation += 1
                csrf = f'CLI_CSRF_{csrf_generation}_PRIVATE_SAMPLE'
            self.respond(200,
                         "<form id='login' method='post' action='/app/login-commit'>"
                         "<input id='user' name='user'><input id='password' name='password' type='password'>"
                         f"<input name='csrf' type='hidden' value='{csrf}'>"
                         "<button type='submit'>Sign in</button></form>",
                         'text/html', f'login_csrf={csrf}; Path=/app; SameSite=Strict')
            return
        if self.path == '/app/browser-me':
            allowed = 'browser_session=CLI_BROWSER_COOKIE_SAMPLE' in cookie.split('; ')
            self.respond(200 if allowed else 401,
                         'identity:browser_admin' if allowed else 'denied', 'text/plain')
            return
        allowed = authorization == 'Bearer CLI_PRIVATE_SAMPLE'
        body = ('identity:admin' if self.path == '/app/me' else 'role content') if allowed else 'denied'
        self.respond(200 if allowed else 401, body, 'application/json')

    def do_POST(self):
        authorization = self.headers.get('Authorization', '')
        cookie = self.headers.get('Cookie', '')
        records.append((self.path, authorization, cookie))
        length = int(self.headers.get('Content-Length', '0'))
        assert 0 < length <= 8192
        body = self.rfile.read(length).decode('utf-8')
        browser_posts.append((self.path, body, cookie))
        assert self.path == '/app/login-commit'
        assert authorization == ''
        assert self.headers.get('Content-Type') == 'application/x-www-form-urlencoded'
        assert self.headers.get('Origin') == f'http://127.0.0.1:{self.server.server_port}'
        fields = parse_qs(body, keep_blank_values=True, strict_parsing=True)
        with csrf_lock:
            csrf = f'CLI_CSRF_{csrf_generation}_PRIVATE_SAMPLE'
        assert fields == {'user': ['CLI_BROWSER_USER_SAMPLE'],
                          'password': ['CLI_BROWSER_PASSWORD_SAMPLE'], 'csrf': [csrf]}
        assert cookie == f'login_csrf={csrf}'
        self.respond(200, '<h1>Ready</h1>', 'text/html',
                     'browser_session=CLI_BROWSER_COOKIE_SAMPLE; Path=/app; HttpOnly; SameSite=Strict')

    def respond(self, status, body, content_type, cookie=None):
        payload = body.encode()
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        if cookie:
            self.send_header('Set-Cookie', cookie)
        self.send_header('Content-Length', str(len(payload)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(payload)
        self.close_connection = True

    def log_message(self, *_):
        pass


server = ThreadingHTTPServer(('127.0.0.1', 0), Identity)
worker = threading.Thread(target=server.serve_forever, daemon=True)
worker.start()
port = server.server_port
try:
    with tempfile.TemporaryDirectory(prefix='cumo-session-cli-') as directory:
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
            example = json.loads((root / 'examples/sample-tasks.json').read_text())
            task = copy.deepcopy(example['tasks'][0])
            service = copy.deepcopy(task['assets'][0]['services'][0])
            service.update(port=port, protocol='tcp', name='http', basis='Controlled fixture',
                           evidence='Controlled loopback identity', fingerprint={}, desktop_captures=[],
                           exposure_observations=[], web_probe_error=None)
            service['web_pages'] = [{'url': f'http://127.0.0.1:{port}/', 'scheme': 'http',
                                     'status_code': 200, 'content_type': 'application/json',
                                     'title': '', 'screenshot': None, 'screenshot_error': None,
                                     'authenticated': False}]
            task.update(targets='127.0.0.1', exclusions='', ports=str(port), status='imported',
                        checked=0, total=1, findings=[], advanced={}, http_proxy='', network_interface='',
                        custom_rule_snapshot=[], rule_ids=None,
                        assets=[{'host': '127.0.0.1', 'services': [service]}])
            assert request('POST', '/api/import', {'version': 1, 'tasks': [task]})['imported'] == 1
            task_id = request('GET', '/api/state')['tasks'][0]['id']
            config = {'task_id': task_id, 'host': '127.0.0.1', 'port': port, 'scheme': 'http',
                      'root': '/app', 'ttl_seconds': 300,
                      'role': {'name': 'admin', 'authorization': 'Bearer CLI_PRIVATE_SAMPLE',
                               'cookie': 'cli_session=CLI_COOKIE_SAMPLE'},
                      'browser_storage': [{'area': 'local', 'key': 'access_token', 'value': {'source': 'literal', 'value': 'CLI_STORAGE_SAMPLE'}}],
                      'browser_journey': {'initial': {'path': '/app/', 'element': {'selector': '#ready'}}, 'steps': [{'action': {'type': 'fill', 'element': {'selector': '#search'}, 'value': {'source': 'literal', 'value': 'CLI_JOURNEY_PRIVATE'}}, 'expect': {'path': '/app/', 'element': {'selector': '#ready'}}}]},
                      'assertion': {'path': '/app/me', 'status': 200, 'contains': 'identity:admin'}}
            created = request('POST', '/api/native/web-sessions/create', config)
            assert created['session']['state'] == 'ready' and created['network_requests'] == 1
            assert created['session']['browser_journey_steps'] == 1
            session_id = created['session']['id']
            sessions = request('GET', '/api/native/web-sessions')['sessions']
            assert len(sessions) == 1 and sessions[0]['id'] == session_id
            role_config = {'task_id': task_id, 'host': '127.0.0.1', 'port': port, 'scheme': 'http',
                           'roles': [{'name': 'admin', 'session_id': session_id}],
                           'routes': [{'path': '/app/data', 'denied_roles': ['anonymous']}]}
            report = request('POST', '/api/detection/web/assess', role_config)
            assert report['transport'] == 'native-pinned-verified-v1' and report['requests'] == 3
            assert [check['outcome'] for check in report['checks']] == ['checked', 'observed']
            assert report['checks'][1]['session_id'] == session_id
            assert 'No explicit refresh' in request('POST', '/api/native/web-sessions/refresh', {'id': session_id}, False)
            assert request('GET', '/api/native/web-sessions')['sessions'][0]['state'] == 'ready'
            for content in [json.dumps(request('GET', '/api/export')), json.dumps(request('GET', '/api/state')),
                            *(file.read_text() for file in Path(directory).rglob('workspace.json'))]:
                for marker in ['CLI_PRIVATE_SAMPLE', 'CLI_COOKIE_SAMPLE', 'CLI_STORAGE_SAMPLE', 'CLI_JOURNEY_PRIVATE', 'identity:admin', 'role content']:
                    assert marker not in content
            assert all(path.startswith('/app/') for path, _, _ in records)
            assert all(cookie == 'cli_session=CLI_COOKIE_SAMPLE' for _, auth, cookie in records if auth)
            native_config = {'enabled': True, 'sessions': [{'id': session_id, 'role': 'admin'}]}
            native_task = {'name': 'Scoped session discovery', 'targets': f'http://127.0.0.1:{port}/app/',
                           'ports': str(port), 'assessments': True, 'nuclei': False,
                           'advanced': {'web_scanner': native_config}}
            assert not request('POST', '/api/scan/preview', native_task)['resolved']
            for invalid in [
                {**native_task, 'ports': f'{port},1'},
                {**native_task, 'advanced': {'udp': True, 'web_scanner': native_config}},
                {**native_task, 'advanced': {'web_scanner': {**native_config, 'browser': {'enabled': True, 'max_states': 1}}}},
            ]:
                request('POST', '/api/scan/preview', invalid, False)
            browser_task = copy.deepcopy(native_task)
            browser_task['advanced']['web_scanner']['browser'] = {'enabled': True}
            assert not request('POST', '/api/scan/preview', browser_task)['resolved']
            browser_id = request('POST', '/api/tasks', browser_task)['id']
            queued_id = request('POST', '/api/tasks', native_task)['id']
            queued = next(task for task in request('GET', '/api/state')['tasks'] if task['id'] == queued_id)
            assert queued['advanced']['web_scanner']['sessions'] == native_config['sessions']
            assert 'CLI_PRIVATE_SAMPLE' not in json.dumps(queued)
            close()
            process = start()
            assert request('GET', '/api/native/web-sessions')['sessions'] == []
            restored = next(task for task in request('GET', '/api/state')['tasks'] if task['id'] == queued_id)
            assert restored['advanced']['web_scanner']['sessions'] == native_config['sessions']
            browser_restored = next(task for task in request('GET', '/api/state')['tasks'] if task['id'] == browser_id)
            assert browser_restored['advanced']['web_scanner']['browser']['enabled']
            assert browser_restored['advanced']['web_scanner']['sessions'] == native_config['sessions']
            request('POST', f'/api/tasks/{browser_id}/delete', {})
            request('POST', f'/api/tasks/{queued_id}/delete', {})
            before = len(records)
            report = request('POST', '/api/detection/web/assess', role_config)
            assert report['requests'] == 1 and len(records) == before + 1
            assert report['checks'][1]['outcome'] == 'not_tested' and report['checks'][1]['status_code'] is None
            invalid = {**config, 'scheme': 'https'}
            assert 'not observed' in request('POST', '/api/native/web-sessions/create', invalid, False)
            created = request('POST', '/api/native/web-sessions/create', config)
            session_id = created['session']['id']
            assert request('POST', '/api/native/web-sessions/revoke', {'id': session_id})['session']['state'] == 'revoked'
            browser_config = {
                'task_id': task_id, 'host': '127.0.0.1', 'port': port, 'scheme': 'http',
                'root': '/app', 'ttl_seconds': 300, 'role': {'name': 'browser_admin'},
                'assertion': {'path': '/app/browser-me', 'status': 200, 'contains': 'identity:browser_admin'},
                'browser_login': {'start': '/app/login', 'steps': [
                    {'type': 'fill', 'element': {'selector': '#user'},
                     'value': {'source': 'literal', 'value': 'CLI_BROWSER_USER_SAMPLE'}},
                    {'type': 'fill', 'element': {'selector': '#password'},
                     'value': {'source': 'literal', 'value': 'CLI_BROWSER_PASSWORD_SAMPLE'}},
                    {'type': 'submit', 'element': {'selector': '#login'},
                     'permit': {'path': '/app/login-commit', 'encoding': 'form',
                                'fields': {'user': None, 'password': None, 'csrf': None}}},
                ]},
            }
            before = len(records)
            for invalid in ['start', 'permit-path', 'empty-fields', 'encoding']:
                rejected = copy.deepcopy(browser_config)
                if invalid == 'start':
                    rejected['browser_login']['start'] = '/outside/login'
                elif invalid == 'permit-path':
                    rejected['browser_login']['steps'][2]['permit']['path'] = '/outside/commit'
                elif invalid == 'empty-fields':
                    rejected['browser_login']['steps'][2]['permit']['fields'] = {}
                else:
                    rejected['browser_login']['steps'][2]['permit']['encoding'] = 'multipart'
                request('POST', '/api/native/web-sessions/create', rejected, False)
                assert len(records) == before and not browser_posts
            created = request('POST', '/api/native/web-sessions/create', browser_config)
            browser_session = created['session']
            assert browser_session['state'] == 'ready', browser_session
            assert browser_session['browser_login_steps'] == 3
            assert created['network_requests'] == 3 and len(records) == before + 3
            assert len(browser_posts) == 1
            assert records[-1][0] == '/app/browser-me'
            assert 'browser_session=CLI_BROWSER_COOKIE_SAMPLE' in records[-1][2]
            sessions = request('GET', '/api/native/web-sessions')['sessions']
            assert any(session['id'] == browser_session['id'] and session['browser_login_steps'] == 3
                       for session in sessions)
            for content in [json.dumps(sessions), json.dumps(request('GET', '/api/export')),
                            json.dumps(request('GET', '/api/state')),
                            *(file.read_text() for file in Path(directory).rglob('workspace.json'))]:
                for marker in ['CLI_BROWSER_USER_SAMPLE', 'CLI_BROWSER_PASSWORD_SAMPLE', 'CLI_CSRF_',
                               'CLI_BROWSER_COOKIE_SAMPLE', 'identity:browser_admin', '#password',
                               '/app/login-commit']:
                    assert marker not in content
            assert request('POST', '/api/native/web-sessions/revoke',
                           {'id': browser_session['id']})['session']['state'] == 'revoked'
            close()
            process = start()
            assert request('GET', '/api/native/web-sessions')['sessions'] == []
            close()
            print('Native session release smoke passed: observed identity assertion, live role references, scoped native-task preview/enqueue/restart and conflict rejection, isolated browser form login with current CSRF and native cookie rotation, invalid browser paths/permissions rejected before I/O, runtime-only headers/cookies/programs, no-secret export/state/disk, missing-session outcomes, explicit refresh/revoke and unobserved-scheme rejection; no scan workers.')
        finally:
            if process.poll() is None:
                close()
finally:
    server.shutdown()
    server.server_close()
    worker.join(timeout=5)
