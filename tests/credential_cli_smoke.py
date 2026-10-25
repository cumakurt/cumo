# SPDX-License-Identifier: AGPL-3.0-only
# Exercise the real CLI without starting network workers. Standard library only.
from pathlib import Path
import json,subprocess,tempfile,os
root=Path(__file__).resolve().parents[1]
binary=Path(os.environ.get('CUMO_TEST_BINARY',str(root/'target/release/cumo'))).resolve()
assert root.joinpath('ui/app.js').read_bytes()in binary.read_bytes()
with tempfile.TemporaryDirectory(prefix='cumo-credential-release-')as directory:
 value='synthetic-fixture-only\n';secret=Path(directory)/'askpass';secret.write_text(value);secret.chmod(0o600);expected="fixture@fixture.invalid's password: "
 env={**os.environ,'CUMO_ASKPASS_FILE':str(secret),'CUMO_ASKPASS_PROMPT':expected}
 for arguments in [[expected],['--ssh-askpass',expected]]:
  positive=subprocess.run([str(binary),*arguments],env=env,text=True,capture_output=True);assert positive.returncode==0 and positive.stdout==value,(positive.returncode,positive.stderr)
 for prompt in ['Enter new password: ','Retype new password: ',"other@fixture.invalid's password: "]:
  negative=subprocess.run([str(binary),prompt],env=env,text=True,capture_output=True);assert negative.returncode!=0 and value.strip()not in negative.stdout+negative.stderr
 secret.write_text('x'*1026);oversized=subprocess.run([str(binary),expected],env=env,text=True,capture_output=True);assert oversized.returncode!=0 and not oversized.stdout
 requests=[{'method':'GET','path':'/api/state','body':None},{'method':'POST','path':'/api/tasks','body':{'name':'Offline audit settings','targets':'127.0.0.1','ports':'15672','audit':{'enabled':True}}},{'method':'GET','path':'/api/export','body':None}]
 app=subprocess.run([str(binary),'--data-dir',str(Path(directory)/'workspace'),'--stdio'],input=''.join(json.dumps(r)+'\n'for r in requests),text=True,capture_output=True,check=True)
 result=[json.loads(line)for line in app.stdout.splitlines()];assert all(r['ok']for r in result)
 nuclei=result[0]['result']['settings']['nuclei'];assert nuclei['enabled'] and nuclei['binary_path']=='/usr/local/cumo/nuclei/nuclei';assert 'nuclei_status' in result[0]['result'];assert result[2]['result']['tasks'][0]['nuclei']['enabled']
 profiles=result[0]['result']['factory_credentials'];assert len(profiles['profiles'])==8 and 'calvin'not in json.dumps(profiles)
 task=result[2]['result']['tasks'][0];assert task['audit']['enabled'] and task['audit']['factory_defaults'];assert task['status']=='queued' and not task['assets']
print('Release smoke passed: native/explicit askpass invocation, password-change/unexpected prompt rejection, bounded input, eight redacted factory profiles, opt-in queued audit. No network authentication performed.')
